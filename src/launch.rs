// SPDX-License-Identifier: Apache-2.0

use crate::evidence::{
    artifact_entry_exists, artifact_stem, create_new_file, elapsed_millis, sha256_file,
    summarize_output, unix_seconds, write_new_file,
};
use process_wrap::std::{ChildWrapper, CommandWrap};
#[cfg(windows)]
use process_wrap::std::{JobObject, KillOnDrop};
use serde::Serialize;
use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::process::{ExitStatus, Stdio};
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
    let (prepared, stdout_log, stderr_log) = prepare_launch(options)?;
    let started = Instant::now();
    let capture = run_capture(
        &prepared.artifact_path,
        Duration::from_secs(options.timeout_seconds),
        stdout_log,
        stderr_log,
    );
    let elapsed_ms = elapsed_millis(started.elapsed());

    let mut assessment = assess_capture(capture, options.timeout_seconds);
    apply_log_assessment(
        &mut assessment,
        &prepared.stdout_path,
        &prepared.stderr_path,
        options,
    );
    apply_integrity_assessment(
        &mut assessment,
        &prepared.artifact_path,
        &prepared.artifact_hash,
    );
    assessment.success = assessment.failure_kind.is_none();
    assessment.elapsed_ms = elapsed_ms;
    write_launch_manifest(prepared.manifest_input(), options, &assessment)?;

    Ok(LaunchOutcome {
        success: assessment.success,
        artifact_path: prepared.artifact_path,
        manifest_path: prepared.manifest_path,
        failure_kind: assessment.failure_kind,
        message: assessment.message,
    })
}

struct PreparedLaunch {
    artifact_path: PathBuf,
    manifest_path: PathBuf,
    stdout_path: PathBuf,
    stderr_path: PathBuf,
    artifact_hash: String,
    artifact_size: u64,
}

impl PreparedLaunch {
    fn manifest_input(&self) -> ManifestInput<'_> {
        ManifestInput {
            manifest_path: &self.manifest_path,
            artifact_path: &self.artifact_path,
            artifact_hash: &self.artifact_hash,
            artifact_size: self.artifact_size,
            stdout_path: &self.stdout_path,
            stderr_path: &self.stderr_path,
        }
    }
}

fn prepare_launch(options: &LaunchOptions) -> Result<(PreparedLaunch, fs::File, fs::File), String> {
    let artifact_path = prepare_artifact_path(&options.artifact)?;
    let work_dir_path = prepare_work_dir(&options.work_dir)?;
    let stem = artifact_stem(&artifact_path, "artifact");
    let manifest_path = work_dir_path.join(format!("{stem}.launch-manifest.json"));
    let stdout_path = work_dir_path.join(format!("{stem}.launch.stdout.txt"));
    let stderr_path = work_dir_path.join(format!("{stem}.launch.stderr.txt"));
    reject_existing_outputs([&manifest_path, &stdout_path, &stderr_path])?;
    prepare_launch_evidence(artifact_path, manifest_path, stdout_path, stderr_path)
}

fn prepare_launch_evidence(
    artifact_path: PathBuf,
    manifest_path: PathBuf,
    stdout_path: PathBuf,
    stderr_path: PathBuf,
) -> Result<(PreparedLaunch, fs::File, fs::File), String> {
    let artifact_hash = sha256_file(&artifact_path)
        .map_err(|error| format!("failed to hash launch artifact: {error}"))?;
    let artifact_size = fs::metadata(&artifact_path)
        .map_err(|error| format!("failed to inspect launch artifact: {error}"))?
        .len();
    let stdout_log = create_new_file(&stdout_path)
        .map_err(|error| format!("failed to create launch stdout log: {error}"))?;
    let stderr_log = create_new_file(&stderr_path)
        .map_err(|error| format!("failed to create launch stderr log: {error}"))?;
    let prepared = PreparedLaunch {
        artifact_path,
        manifest_path,
        stdout_path,
        stderr_path,
        artifact_hash,
        artifact_size,
    };
    Ok((prepared, stdout_log, stderr_log))
}

struct ManifestInput<'a> {
    manifest_path: &'a Path,
    artifact_path: &'a Path,
    artifact_hash: &'a str,
    artifact_size: u64,
    stdout_path: &'a Path,
    stderr_path: &'a Path,
}

fn write_launch_manifest(
    input: ManifestInput<'_>,
    options: &LaunchOptions,
    assessment: &LaunchAssessment,
) -> Result<(), String> {
    let manifest = build_launch_manifest(&input, options, assessment);
    write_manifest_json(input.manifest_path, &manifest)
}

fn build_launch_manifest(
    input: &ManifestInput<'_>,
    options: &LaunchOptions,
    assessment: &LaunchAssessment,
) -> LaunchManifest {
    LaunchManifest {
        schema_version: 1,
        generated_at_unix_seconds: unix_seconds(),
        lucia_version: env!("CARGO_PKG_VERSION"),
        artifact: ArtifactProvenance {
            path: input.artifact_path.to_string_lossy().into_owned(),
            sha256: Some(input.artifact_hash.to_owned()),
            size_bytes: Some(input.artifact_size),
        },
        command: CommandProvenance {
            program: input.artifact_path.to_string_lossy().into_owned(),
            args: Vec::new(),
            uses_shell: false,
            elevation_requested: false,
        },
        expectation: ExpectationProvenance {
            expected_stdout: options.expected_stdout.clone(),
            expected_exit_code: 0,
        },
        logs: LogProvenance {
            stdout_path: input.stdout_path.to_string_lossy().into_owned(),
            stderr_path: input.stderr_path.to_string_lossy().into_owned(),
        },
        result: ResultProvenance {
            status: if assessment.success {
                "success"
            } else {
                "failure"
            },
            outcome: assessment.outcome,
            failure_kind: assessment.failure_kind.clone(),
            exit_code: assessment.exit_code,
            timed_out: assessment.timed_out,
            timeout_seconds: options.timeout_seconds,
            elapsed_ms: assessment.elapsed_ms,
            message: assessment.message.clone(),
        },
    }
}

fn write_manifest_json(path: &Path, manifest: &LaunchManifest) -> Result<(), String> {
    let manifest_json = serde_json::to_string_pretty(manifest)
        .map_err(|error| format!("failed to serialize launch manifest: {error}"))?;
    write_new_file(
        path,
        format!(
            "{manifest_json}
"
        )
        .as_bytes(),
    )
    .map_err(|error| format!("failed to write launch manifest: {error}"))
}

fn reject_existing_outputs(paths: [&PathBuf; 3]) -> Result<(), String> {
    for path in paths {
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
    Ok(())
}

struct LaunchAssessment {
    outcome: &'static str,
    failure_kind: Option<String>,
    message: Option<String>,
    exit_code: Option<i32>,
    timed_out: bool,
    success: bool,
    elapsed_ms: u64,
}

fn assess_capture(capture: CaptureOutcome, timeout_seconds: u64) -> LaunchAssessment {
    match capture {
        CaptureOutcome::Completed { status } => LaunchAssessment {
            outcome: "completed",
            failure_kind: None,
            message: None,
            exit_code: status.code(),
            timed_out: false,
            success: false,
            elapsed_ms: 0,
        },
        CaptureOutcome::Timeout { status } => LaunchAssessment {
            outcome: "timeout",
            failure_kind: Some("timeout".to_owned()),
            message: Some(format!(
                "artifact exceeded the {timeout_seconds} second launch timeout and was terminated"
            )),
            exit_code: status.as_ref().and_then(ExitStatus::code),
            timed_out: true,
            success: false,
            elapsed_ms: 0,
        },
        CaptureOutcome::LaunchFailed { error } => LaunchAssessment {
            outcome: "launch_failure",
            failure_kind: Some("spawn_failed".to_owned()),
            message: Some(format!(
                "failed to launch artifact without elevation or a shell: {error}"
            )),
            exit_code: None,
            timed_out: false,
            success: false,
            elapsed_ms: 0,
        },
    }
}

fn apply_log_assessment(
    assessment: &mut LaunchAssessment,
    stdout_path: &Path,
    stderr_path: &Path,
    options: &LaunchOptions,
) {
    if assessment.failure_kind.is_some() {
        return;
    }
    let diagnostics =
        collect_log_diagnostics(stdout_path, stderr_path, options.expected_stdout.as_deref());
    if let Some(error) = diagnostics.read_error {
        assessment.failure_kind = Some("log_read_failed".to_owned());
        assessment.message = Some(error);
    } else if assessment.exit_code != Some(0) {
        assessment.failure_kind = Some("exit_nonzero".to_owned());
        assessment.message = Some(format!(
            "artifact exited with code {}: {}",
            assessment
                .exit_code
                .map_or_else(|| "unknown".to_owned(), |code| code.to_string()),
            summarize_output(&diagnostics.stderr_prefix, "no stderr output")
        ));
    } else if options.expected_stdout.is_some() && diagnostics.stdout_matches_expected != Some(true)
    {
        assessment.failure_kind = Some("stdout_mismatch".to_owned());
        assessment.message = Some(format!(
            "artifact stdout did not match expected output; first line was '{}'",
            summarize_output(&diagnostics.stdout_prefix, "no stdout output")
        ));
    }
}

fn apply_integrity_assessment(
    assessment: &mut LaunchAssessment,
    artifact_path: &Path,
    artifact_hash: &str,
) {
    if assessment.failure_kind.is_some() {
        return;
    }
    match sha256_file(artifact_path) {
        Ok(current_hash) if current_hash != artifact_hash => {
            assessment.failure_kind = Some("artifact_changed".to_owned());
            assessment.message = Some("launch artifact changed while it was running".to_owned());
        }
        Ok(_) => {}
        Err(error) => {
            assessment.failure_kind = Some("artifact_rehash_failed".to_owned());
            assessment.message = Some(format!(
                "failed to rehash launch artifact after exit: {error}"
            ));
        }
    }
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
    let mut command = CommandWrap::with_new(program, |command| {
        command
            .stdin(Stdio::null())
            .stdout(Stdio::from(stdout_log))
            .stderr(Stdio::from(stderr_log));
    });
    #[cfg(windows)]
    command.wrap(JobObject).wrap(KillOnDrop);
    let mut child = match command.spawn() {
        Ok(child) => child,
        Err(error) => return CaptureOutcome::LaunchFailed { error },
    };

    let started = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return CaptureOutcome::Completed { status },
            Ok(None) => {}
            Err(error) => {
                terminate_process_tree(child.as_mut());
                let _ = child.wait();
                return CaptureOutcome::LaunchFailed { error };
            }
        }
        if started.elapsed() >= timeout {
            terminate_process_tree(child.as_mut());
            let status = child.wait().ok();
            return CaptureOutcome::Timeout { status };
        }
        thread::sleep(Duration::from_millis(1));
    }
}

fn terminate_process_tree(child: &mut dyn ChildWrapper) {
    let _ = child.start_kill();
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
