// SPDX-License-Identifier: Apache-2.0

use crate::evidence::{
    artifact_entry_exists, artifact_stem, create_new_file, elapsed_millis, sha256_file,
    summarize_output, unix_seconds, write_new_file,
};
use serde::Serialize;
use std::fs;
use std::io;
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

    let mut stdout_bytes = Vec::new();
    let mut stderr_bytes = Vec::new();
    let mut log_read_failure = None;
    match fs::read(&stdout_path) {
        Ok(contents) => stdout_bytes = contents,
        Err(error) => {
            log_read_failure = Some(format!("failed to read launch stdout log: {error}"));
        }
    }
    match fs::read(&stderr_path) {
        Ok(contents) => stderr_bytes = contents,
        Err(error) => {
            if log_read_failure.is_none() {
                log_read_failure = Some(format!("failed to read launch stderr log: {error}"));
            }
        }
    }

    if let Some(log_read_error) = log_read_failure {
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
                summarize_output(&stderr_bytes, "no stderr output")
            ));
        } else if let Some(expected_stdout) = &options.expected_stdout
            && stdout_bytes != expected_stdout.as_bytes()
        {
            failure_kind = Some("stdout_mismatch".to_owned());
            message = Some(format!(
                "artifact stdout did not match expected output; first line was '{}'",
                summarize_output(&stdout_bytes, "no stdout output")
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

fn run_capture(
    program: &Path,
    timeout: Duration,
    stdout_log: fs::File,
    stderr_log: fs::File,
) -> CaptureOutcome {
    let mut child = match Command::new(program)
        .stdin(Stdio::null())
        .stdout(Stdio::from(stdout_log))
        .stderr(Stdio::from(stderr_log))
        .spawn()
    {
        Ok(child) => child,
        Err(error) => return CaptureOutcome::LaunchFailed { error },
    };

    let started = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return CaptureOutcome::Completed { status },
            Ok(None) => {}
            Err(error) => {
                terminate_process_tree(&mut child);
                let _ = child.wait();
                return CaptureOutcome::LaunchFailed { error };
            }
        }
        if started.elapsed() >= timeout {
            terminate_process_tree(&mut child);
            let status = child.wait().ok();
            return CaptureOutcome::Timeout { status };
        }
        thread::sleep(Duration::from_millis(1));
    }
}

fn terminate_process_tree(child: &mut std::process::Child) {
    #[cfg(windows)]
    {
        let pid = child.id().to_string();
        let terminated_tree = Command::new("taskkill")
            .args(["/PID", pid.as_str(), "/T", "/F"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|status| status.success());
        if !terminated_tree {
            let _ = child.kill();
        }
    }
    #[cfg(not(windows))]
    {
        let _ = child.kill();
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
