// SPDX-License-Identifier: Apache-2.0

use crate::evidence::{
    artifact_entry_exists, artifact_stem, create_new_file, elapsed_millis, sha256_file,
    summarize_output, unix_seconds, write_new_file,
};
use serde::Serialize;
use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::thread;
use std::time::{Duration, Instant};

pub const DEFAULT_LAUNCH_TIMEOUT_SECONDS: u64 = 30;

#[derive(Debug)]
pub struct LaunchOptions {
    pub artifact: PathBuf,
    pub work_dir: PathBuf,
    pub timeout_seconds: u64,
    pub expected_stdout: Option<String>,
}

pub struct LaunchOutcome {
    pub success: bool,
    pub artifact_path: PathBuf,
    pub manifest_path: PathBuf,
    pub failure_kind: Option<String>,
    pub message: Option<String>,
}

#[derive(Serialize)]
struct LaunchManifest {
    schema_version: u32,
    generated_at_unix_seconds: u64,
    lucia_version: &'static str,
    artifact: ArtifactProvenance,
    command: CommandProvenance,
    expectation: ExpectationProvenance,
    logs: LogProvenance,
    result: ResultProvenance,
}

#[derive(Serialize)]
struct ArtifactProvenance {
    path: String,
    sha256: Option<String>,
    size_bytes: Option<u64>,
}

#[derive(Serialize)]
struct CommandProvenance {
    program: String,
    args: Vec<String>,
    uses_shell: bool,
    elevation_requested: bool,
}

#[derive(Serialize)]
struct ExpectationProvenance {
    expected_stdout: Option<String>,
    expected_exit_code: i32,
}

#[derive(Serialize)]
struct LogProvenance {
    stdout_path: String,
    stderr_path: String,
}

#[derive(Serialize)]
struct ResultProvenance {
    status: &'static str,
    outcome: &'static str,
    failure_kind: Option<String>,
    exit_code: Option<i32>,
    timed_out: bool,
    timeout_seconds: u64,
    elapsed_ms: u64,
    message: Option<String>,
}

enum CaptureOutcome {
    Completed { status: ExitStatus },
    Timeout { status: Option<ExitStatus> },
    LaunchFailed { error: io::Error },
}

pub fn launch(options: &LaunchOptions) -> Result<LaunchOutcome, String> {
    let artifact_path = prepare_artifact_path(&options.artifact)?;
    let work_dir_path = prepare_work_dir(&options.work_dir)?;
    let stem = artifact_stem(&artifact_path, "artifact");
    let manifest_path = work_dir_path.join(format!("{stem}.launch-manifest.json"));
    let stdout_path = work_dir_path.join(format!("{stem}.launch.stdout.txt"));
    let stderr_path = work_dir_path.join(format!("{stem}.launch.stderr.txt"));

    for path in [&manifest_path, &stdout_path, &stderr_path] {
        let exists = artifact_entry_exists(path).map_err(|error| {
            format!(
                "failed to inspect launch artifact '{}': {error}",
                path.display()
            )
        })?;
        if exists {
            return Err(format!(
                "launch artifact '{}' already exists; use a clean work directory",
                path.display()
            ));
        }
    }

    let artifact_hash = sha256_file(&artifact_path)
        .map_err(|error| format!("failed to hash launch artifact: {error}"))?;
    let artifact_size = fs::metadata(&artifact_path)
        .map_err(|error| format!("failed to inspect launch artifact: {error}"))?
        .len();

    let stdout_log = create_new_file(&stdout_path)
        .map_err(|error| format!("failed to create launch stdout log: {error}"))?;
    let stderr_log = create_new_file(&stderr_path)
        .map_err(|error| format!("failed to create launch stderr log: {error}"))?;

    let started = Instant::now();
    let capture = run_capture(
        &artifact_path,
        Duration::from_secs(options.timeout_seconds),
        stdout_log,
        stderr_log,
    );
    let elapsed_ms = elapsed_millis(started.elapsed());

    let mut failure_kind = None;
    let mut message = None;
    let outcome;
    let mut timed_out = false;
    let mut exit_code = None;

    match capture {
        CaptureOutcome::Completed { status } => {
            outcome = "completed";
            exit_code = status.code();
        }
        CaptureOutcome::Timeout { status } => {
            outcome = "timeout";
            timed_out = true;
            exit_code = status.as_ref().and_then(|status| status.code());
            failure_kind = Some("timeout".to_owned());
            message = Some(format!(
                "artifact exceeded the {} second launch timeout and was terminated",
                options.timeout_seconds
            ));
        }
        CaptureOutcome::LaunchFailed { error } => {
            outcome = "launch_failure";
            failure_kind = Some("spawn_failed".to_owned());
            message = Some(format!(
                "failed to launch artifact without elevation or a shell: {error}"
            ));
        }
    }

    let log_diagnostics = collect_log_diagnostics(
        &stdout_path,
        &stderr_path,
        options.expected_stdout.as_deref(),
    );

    if let Some(log_read_error) = log_diagnostics.read_error {
        if failure_kind.is_none() {
            failure_kind = Some("log_read_failed".to_owned());
            message = Some(log_read_error);
        }
    } else if failure_kind.is_none() {
        if exit_code != Some(0) {
            failure_kind = Some("exit_nonzero".to_owned());
            message = Some(format!(
                "artifact exited with code {}: {}",
                exit_code.map_or_else(|| "unknown".to_owned(), |code| code.to_string()),
                summarize_output(&log_diagnostics.stderr_prefix, "no stderr output")
            ));
        } else if options.expected_stdout.is_some()
            && log_diagnostics.stdout_matches_expected != Some(true)
        {
            failure_kind = Some("stdout_mismatch".to_owned());
            message = Some(format!(
                "artifact stdout did not match expected output; first line was '{}'",
                summarize_output(&log_diagnostics.stdout_prefix, "no stdout output")
            ));
        }
    }

    if failure_kind.is_none() {
        match sha256_file(&artifact_path) {
            Ok(current_hash) if current_hash != artifact_hash => {
                failure_kind = Some("artifact_changed".to_owned());
                message = Some("launch artifact changed while it was running".to_owned());
            }
            Ok(_) => {}
            Err(error) => {
                failure_kind = Some("artifact_rehash_failed".to_owned());
                message = Some(format!(
                    "failed to rehash launch artifact after exit: {error}"
                ));
            }
        }
    }

    let success = failure_kind.is_none();
    let manifest = LaunchManifest {
        schema_version: 1,
        generated_at_unix_seconds: unix_seconds(),
        lucia_version: env!("CARGO_PKG_VERSION"),
        artifact: ArtifactProvenance {
            path: artifact_path.to_string_lossy().into_owned(),
            sha256: Some(artifact_hash),
            size_bytes: Some(artifact_size),
        },
        command: CommandProvenance {
            program: artifact_path.to_string_lossy().into_owned(),
            args: Vec::new(),
            uses_shell: false,
            elevation_requested: false,
        },
        expectation: ExpectationProvenance {
            expected_stdout: options.expected_stdout.clone(),
            expected_exit_code: 0,
        },
        logs: LogProvenance {
            stdout_path: stdout_path.to_string_lossy().into_owned(),
            stderr_path: stderr_path.to_string_lossy().into_owned(),
        },
        result: ResultProvenance {
            status: if success { "success" } else { "failure" },
            outcome,
            failure_kind: failure_kind.clone(),
            exit_code,
            timed_out,
            timeout_seconds: options.timeout_seconds,
            elapsed_ms,
            message: message.clone(),
        },
    };

    let manifest_json = serde_json::to_string_pretty(&manifest)
        .map_err(|error| format!("failed to serialize launch manifest: {error}"))?;
    write_new_file(&manifest_path, format!("{manifest_json}\n").as_bytes())
        .map_err(|error| format!("failed to write launch manifest: {error}"))?;

    Ok(LaunchOutcome {
        success,
        artifact_path,
        manifest_path,
        failure_kind,
        message,
    })
}

const LOG_DIAGNOSTIC_PREFIX_BYTES: u64 = 8 * 1024;

struct LogDiagnostics {
    stdout_prefix: Vec<u8>,
    stderr_prefix: Vec<u8>,
    stdout_matches_expected: Option<bool>,
    read_error: Option<String>,
}

fn collect_log_diagnostics(
    stdout_path: &Path,
    stderr_path: &Path,
    expected_stdout: Option<&str>,
) -> LogDiagnostics {
    let mut read_error = None;
    let stdout_prefix = read_log_prefix(stdout_path).unwrap_or_else(|error| {
        read_error.get_or_insert_with(|| format!("failed to read launch stdout log: {error}"));
        Vec::new()
    });
    let stderr_prefix = read_log_prefix(stderr_path).unwrap_or_else(|error| {
        read_error.get_or_insert_with(|| format!("failed to read launch stderr log: {error}"));
        Vec::new()
    });
    let stdout_matches_expected = expected_stdout.map(|expected| {
        file_contents_equal(stdout_path, expected.as_bytes()).unwrap_or_else(|error| {
            read_error
                .get_or_insert_with(|| format!("failed to compare launch stdout log: {error}"));
            false
        })
    });

    LogDiagnostics {
        stdout_prefix,
        stderr_prefix,
        stdout_matches_expected,
        read_error,
    }
}

fn read_log_prefix(path: &Path) -> io::Result<Vec<u8>> {
    let mut contents = Vec::new();
    fs::File::open(path)?
        .take(LOG_DIAGNOSTIC_PREFIX_BYTES)
        .read_to_end(&mut contents)?;
    Ok(contents)
}

fn file_contents_equal(path: &Path, expected: &[u8]) -> io::Result<bool> {
    let mut file = fs::File::open(path)?;
    let mut buffer = [0_u8; 8 * 1024];
    let mut offset = 0;

    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            return Ok(offset == expected.len());
        }

        let remaining = expected.len().saturating_sub(offset);
        let comparable = read.min(remaining);
        if buffer[..comparable] != expected[offset..offset + comparable] {
            return Ok(false);
        }
        offset += comparable;
        if comparable < read {
            return Ok(false);
        }
    }
}

fn run_capture(
    program: &Path,
    timeout: Duration,
    stdout_log: fs::File,
    stderr_log: fs::File,
) -> CaptureOutcome {
    let containment = match ProcessContainment::new() {
        Ok(containment) => containment,
        Err(error) => return CaptureOutcome::LaunchFailed { error },
    };
    let mut child = match Command::new(program)
        .stdin(Stdio::null())
        .stdout(Stdio::from(stdout_log))
        .stderr(Stdio::from(stderr_log))
        .spawn()
    {
        Ok(child) => child,
        Err(error) => return CaptureOutcome::LaunchFailed { error },
    };
    if let Err(error) = containment.assign(&child) {
        let _ = child.kill();
        let _ = child.wait();
        return CaptureOutcome::LaunchFailed { error };
    }

    let started = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                drop(containment);
                return CaptureOutcome::Completed { status };
            }
            Ok(None) => {}
            Err(error) => {
                containment.terminate(&mut child);
                let _ = child.wait();
                return CaptureOutcome::LaunchFailed { error };
            }
        }
        if started.elapsed() >= timeout {
            containment.terminate(&mut child);
            let status = child.wait().ok();
            return CaptureOutcome::Timeout { status };
        }
        thread::sleep(Duration::from_millis(1));
    }
}

struct ProcessContainment {
    #[cfg(windows)]
    job: process_job::JobObject,
}

impl ProcessContainment {
    fn new() -> io::Result<Self> {
        #[cfg(windows)]
        {
            Ok(Self {
                job: process_job::JobObject::new_kill_on_close()?,
            })
        }
        #[cfg(not(windows))]
        {
            Ok(Self {})
        }
    }

    fn assign(&self, child: &std::process::Child) -> io::Result<()> {
        #[cfg(windows)]
        {
            self.job.assign(child)
        }
        #[cfg(not(windows))]
        {
            let _ = child;
            Ok(())
        }
    }

    fn terminate(self, child: &mut std::process::Child) {
        #[cfg(windows)]
        {
            let _ = child;
            drop(self);
        }
        #[cfg(not(windows))]
        {
            let _ = child.kill();
        }
    }
}

#[cfg(windows)]
mod process_job {
    use std::io;
    use std::os::windows::io::AsRawHandle;
    use windows::Win32::Foundation::{CloseHandle, HANDLE};
    use windows::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
        SetInformationJobObject,
    };
    use windows::core::PCWSTR;

    pub struct JobObject(HANDLE);

    impl JobObject {
        pub fn new_kill_on_close() -> io::Result<Self> {
            let handle = unsafe {
                // Safety: null attributes and name request an unnamed job object with default security.
                CreateJobObjectW(None, PCWSTR::null())
            }
            .map_err(|error| {
                io::Error::other(format!("failed to create launch job object: {error}"))
            })?;
            let job = Self(handle);
            let mut information = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
            information.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            unsafe {
                // Safety: `information` is a valid extended-limit struct for the duration of the call.
                SetInformationJobObject(
                    job.0,
                    JobObjectExtendedLimitInformation,
                    (&raw const information).cast(),
                    size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
                )
            }
            .map_err(|error| {
                io::Error::other(format!("failed to configure launch job object: {error}"))
            })?;
            Ok(job)
        }

        pub fn assign(&self, child: &std::process::Child) -> io::Result<()> {
            unsafe {
                // Safety: both handles are live kernel handles owned by this process.
                AssignProcessToJobObject(self.0, HANDLE(child.as_raw_handle()))
            }
            .map_err(|error| {
                io::Error::other(format!(
                    "failed to assign artifact to launch job object: {error}"
                ))
            })
        }
    }

    impl Drop for JobObject {
        fn drop(&mut self) {
            unsafe {
                // Safety: this is the sole owned copy of the job handle.
                let _ = CloseHandle(self.0);
            }
        }
    }
}

fn prepare_artifact_path(artifact: &Path) -> Result<PathBuf, String> {
    let metadata = fs::metadata(artifact).map_err(|error| {
        if error.kind() == io::ErrorKind::NotFound {
            format!("launch artifact '{}' does not exist", artifact.display())
        } else {
            format!(
                "failed to inspect launch artifact '{}': {error}",
                artifact.display()
            )
        }
    })?;
    if !metadata.is_file() {
        return Err(format!(
            "launch artifact '{}' is not a regular file",
            artifact.display()
        ));
    }
    if metadata.len() == 0 {
        return Err(format!("launch artifact '{}' is empty", artifact.display()));
    }
    std::path::absolute(artifact).map_err(|error| {
        format!(
            "failed to resolve launch artifact '{}': {error}",
            artifact.display()
        )
    })
}

fn prepare_work_dir(work_dir: &Path) -> Result<PathBuf, String> {
    let metadata = fs::metadata(work_dir).map_err(|error| {
        if error.kind() == io::ErrorKind::NotFound {
            format!("work directory '{}' does not exist", work_dir.display())
        } else {
            format!(
                "failed to inspect work directory '{}': {error}",
                work_dir.display()
            )
        }
    })?;
    if !metadata.is_dir() {
        return Err(format!(
            "work directory '{}' is not a directory",
            work_dir.display()
        ));
    }
    std::path::absolute(work_dir).map_err(|error| {
        format!(
            "failed to resolve work directory '{}': {error}",
            work_dir.display()
        )
    })
}
