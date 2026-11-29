// SPDX-License-Identifier: Apache-2.0

use serde::Serialize;
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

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

struct CapturedProcess {
    status: Option<ExitStatus>,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    timed_out: bool,
}

pub fn launch(options: &LaunchOptions) -> Result<LaunchOutcome, String> {
    let artifact_path = prepare_artifact_path(&options.artifact)?;
    let work_dir_path = prepare_work_dir(&options.work_dir)?;
    let stem = artifact_stem(&artifact_path);
    let manifest_path = work_dir_path.join(format!("{stem}.launch-manifest.json"));
    let stdout_path = work_dir_path.join(format!("{stem}.launch.stdout.txt"));
    let stderr_path = work_dir_path.join(format!("{stem}.launch.stderr.txt"));

    for path in [&manifest_path, &stdout_path, &stderr_path] {
        if artifact_entry_exists(path) {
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

    let mut failure_kind = None;
    let mut message = None;
    let mut exit_code = None;
    let mut outcome = "launch_failure";
    let mut timed_out = false;
    let mut stdout_bytes = Vec::new();
    let mut stderr_bytes = Vec::new();

    let started = Instant::now();
    let capture = run_capture(&artifact_path, Duration::from_secs(options.timeout_seconds));
    let elapsed_ms = elapsed_millis(started.elapsed());

    match capture {
        Ok(capture) => {
            timed_out = capture.timed_out;
            exit_code = capture.status.as_ref().and_then(|status| status.code());
            stdout_bytes = capture.stdout;
            stderr_bytes = capture.stderr;

            if timed_out {
                outcome = "timeout";
                failure_kind = Some("timeout".to_owned());
                message = Some(format!(
                    "artifact exceeded the {} second launch timeout and was terminated",
                    options.timeout_seconds
                ));
            } else {
                outcome = "completed";
                if exit_code != Some(0) {
                    failure_kind = Some("exit_nonzero".to_owned());
                    message = Some(format!(
                        "artifact exited with code {}: {}",
                        exit_code.map_or_else(|| "unknown".to_owned(), |code| code.to_string()),
                        summarize_output(&stderr_bytes)
                    ));
                } else if let Some(expected_stdout) = &options.expected_stdout
                    && stdout_bytes != expected_stdout.as_bytes()
                {
                    failure_kind = Some("stdout_mismatch".to_owned());
                    message = Some(format!(
                        "artifact stdout did not match expected output; first line was '{}'",
                        summarize_output(&stdout_bytes)
                    ));
                }
            }
        }
        Err(error) => {
            failure_kind = Some("spawn_failed".to_owned());
            message = Some(format!(
                "failed to launch artifact without elevation or a shell: {error}"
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

    write_new_file(&stdout_path, &stdout_bytes)
        .map_err(|error| format!("failed to write launch stdout log: {error}"))?;
    write_new_file(&stderr_path, &stderr_bytes)
        .map_err(|error| format!("failed to write launch stderr log: {error}"))?;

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

fn run_capture(program: &Path, timeout: Duration) -> io::Result<CapturedProcess> {
    let mut child = Command::new(program)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;

    let mut stdout_pipe = child
        .stdout
        .take()
        .ok_or_else(|| io::Error::other("child stdout pipe missing"))?;
    let mut stderr_pipe = child
        .stderr
        .take()
        .ok_or_else(|| io::Error::other("child stderr pipe missing"))?;
    let stdout_reader = thread::spawn(move || {
        let mut output = Vec::new();
        stdout_pipe.read_to_end(&mut output).map(|_| output)
    });
    let stderr_reader = thread::spawn(move || {
        let mut output = Vec::new();
        stderr_pipe.read_to_end(&mut output).map(|_| output)
    });

    let started = Instant::now();
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(CapturedProcess {
                status: Some(status),
                stdout: join_reader(stdout_reader)?,
                stderr: join_reader(stderr_reader)?,
                timed_out: false,
            });
        }
        if started.elapsed() >= timeout {
            let _ = child.kill();
            let status = child.wait().ok();
            return Ok(CapturedProcess {
                status,
                stdout: join_reader(stdout_reader)?,
                stderr: join_reader(stderr_reader)?,
                timed_out: true,
            });
        }
        thread::sleep(Duration::from_millis(10));
    }
}

fn join_reader(reader: thread::JoinHandle<io::Result<Vec<u8>>>) -> io::Result<Vec<u8>> {
    reader
        .join()
        .map_err(|_| io::Error::other("process output reader thread panicked"))?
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

fn artifact_entry_exists(path: &Path) -> bool {
    match fs::symlink_metadata(path) {
        Ok(_) => true,
        Err(error) if error.kind() == io::ErrorKind::NotFound => false,
        Err(_) => true,
    }
}

fn artifact_stem(artifact: &Path) -> String {
    artifact
        .file_stem()
        .and_then(|stem| stem.to_str())
        .filter(|stem| !stem.is_empty())
        .unwrap_or("artifact")
        .to_owned()
}

fn write_new_file(path: &Path, contents: &[u8]) -> io::Result<()> {
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)?;
    file.write_all(contents)
}

fn sha256_file(path: &Path) -> io::Result<String> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buffer = [0_u8; 64 * 1024];
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    Ok(format!("{:x}", hasher.finalize()))
}

fn summarize_output(output: &[u8]) -> String {
    let text = String::from_utf8_lossy(output);
    let first_line = text.lines().next().unwrap_or("no stderr output").trim();
    if first_line.is_empty() {
        "no output".to_owned()
    } else {
        first_line.chars().take(240).collect()
    }
}

fn elapsed_millis(elapsed: Duration) -> u64 {
    elapsed.as_millis().min(u128::from(u64::MAX)) as u64
}

fn unix_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_secs())
}
