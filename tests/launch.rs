// SPDX-License-Identifier: Apache-2.0

mod common;

use common::{TestDir, stderr_text, work_dir};
use serde_json::Value;
use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::thread;
use std::time::Duration;

const EXPECTED_STDOUT: &str = "Transferring control to ELF entry point\n";

fn copy_artifact(test_dir: &TestDir) -> PathBuf {
    let artifact = test_dir.path().join("fixture input.converted.exe");
    fs::copy(
        Path::new(env!("CARGO_BIN_EXE_lucia-launch-fixture")),
        &artifact,
    )
    .expect("launch fixture should copy");
    artifact
}

fn manifest_path(work_dir: &Path) -> PathBuf {
    work_dir.join("fixture input.converted.launch-manifest.json")
}

fn stdout_path(work_dir: &Path) -> PathBuf {
    work_dir.join("fixture input.converted.launch.stdout.txt")
}

fn stderr_path(work_dir: &Path) -> PathBuf {
    work_dir.join("fixture input.converted.launch.stderr.txt")
}

fn run_launch(
    artifact: &Path,
    work_dir: &Path,
    extra_args: &[&str],
    envs: &[(&str, &str)],
) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_lucia-portkit"));
    command.args([
        OsString::from("launch"),
        OsString::from("--artifact"),
        artifact.as_os_str().to_owned(),
        OsString::from("--work-dir"),
        work_dir.as_os_str().to_owned(),
    ]);
    command.args(extra_args.iter().map(OsString::from));
    for (name, value) in envs {
        command.env(name, value);
    }
    command.output().expect("CLI process should run")
}

fn manifest_json(work_dir: &Path) -> Value {
    serde_json::from_str(
        &fs::read_to_string(manifest_path(work_dir)).expect("manifest should be readable"),
    )
    .expect("manifest should be valid JSON")
}

#[test]
fn windows_smoke_launch_captures_fixture_output_and_success() {
    let test_dir = TestDir::new("launch", "smoke");
    let artifact = copy_artifact(&test_dir);
    let work_dir = work_dir(&test_dir);

    let output = run_launch(
        &artifact,
        &work_dir,
        &["--expect-stdout", EXPECTED_STDOUT],
        &[],
    );

    assert!(
        output.status.success(),
        "expected success; stderr: {}",
        stderr_text(&output)
    );
    assert_eq!(
        fs::read_to_string(stdout_path(&work_dir)).expect("stdout log should be readable"),
        EXPECTED_STDOUT
    );
    assert_eq!(
        fs::read_to_string(stderr_path(&work_dir)).expect("stderr log should be readable"),
        ""
    );

    let manifest = manifest_json(&work_dir);
    assert_eq!(manifest["schema_version"], 1);
    assert!(manifest["artifact"]["size_bytes"].as_u64().unwrap() > 0);
    assert_eq!(manifest["command"]["uses_shell"], false);
    assert_eq!(manifest["command"]["elevation_requested"], false);
    assert_eq!(manifest["result"]["status"], "success");
    assert_eq!(manifest["result"]["outcome"], "completed");
    assert_eq!(manifest["result"]["exit_code"], 0);
    assert_eq!(manifest["result"]["timed_out"], false);
    assert!(manifest["result"]["elapsed_ms"].as_u64().is_some());
    assert_eq!(
        manifest["artifact"]["sha256"].as_str().map(str::len),
        Some(64)
    );
}

#[test]
fn nonzero_exit_is_completed_failure_with_actionable_diagnostics() {
    let test_dir = TestDir::new("launch", "nonzero exit");
    let artifact = copy_artifact(&test_dir);
    let work_dir = work_dir(&test_dir);

    let output = run_launch(
        &artifact,
        &work_dir,
        &[],
        &[("LUCIA_LAUNCH_FIXTURE_EXIT", "7")],
    );

    assert!(!output.status.success());
    assert!(
        stderr_text(&output).contains("artifact exited with code 7"),
        "unexpected stderr: {}",
        stderr_text(&output)
    );
    assert_eq!(
        fs::read_to_string(stderr_path(&work_dir)).expect("stderr log should be readable"),
        "fixture exiting with status 7\n"
    );

    let manifest = manifest_json(&work_dir);
    assert_eq!(manifest["result"]["status"], "failure");
    assert_eq!(manifest["result"]["outcome"], "completed");
    assert_eq!(manifest["result"]["failure_kind"], "exit_nonzero");
    assert_eq!(manifest["result"]["exit_code"], 7);
    assert_eq!(manifest["result"]["timed_out"], false);
}

#[test]
fn invalid_executable_is_launch_failure_with_diagnostics() {
    let test_dir = TestDir::new("launch", "spawn failure");
    let artifact = test_dir.path().join("fixture input.converted.exe");
    fs::write(&artifact, b"not a Windows executable").expect("invalid artifact should be written");
    let work_dir = work_dir(&test_dir);

    let output = run_launch(&artifact, &work_dir, &[], &[]);

    assert!(!output.status.success());
    assert!(
        stderr_text(&output).contains("failed to launch artifact without elevation or a shell"),
        "unexpected stderr: {}",
        stderr_text(&output)
    );
    let manifest = manifest_json(&work_dir);
    assert_eq!(manifest["result"]["status"], "failure");
    assert_eq!(manifest["result"]["outcome"], "launch_failure");
    assert_eq!(manifest["result"]["failure_kind"], "spawn_failed");
    assert_eq!(manifest["result"]["timed_out"], false);
}

#[test]
fn timeout_is_distinguished_and_recorded() {
    let test_dir = TestDir::new("launch", "timeout");
    let artifact = copy_artifact(&test_dir);
    let work_dir = work_dir(&test_dir);

    let output = run_launch(
        &artifact,
        &work_dir,
        &["--timeout-seconds", "1"],
        &[("LUCIA_LAUNCH_FIXTURE_HANG", "1")],
    );

    assert!(!output.status.success());
    assert!(
        stderr_text(&output).contains("timeout"),
        "unexpected stderr: {}",
        stderr_text(&output)
    );

    let manifest = manifest_json(&work_dir);
    assert_eq!(manifest["result"]["status"], "failure");
    assert_eq!(manifest["result"]["outcome"], "timeout");
    assert_eq!(manifest["result"]["failure_kind"], "timeout");
    assert_eq!(manifest["result"]["timed_out"], true);
    assert_eq!(manifest["result"]["timeout_seconds"], 1);
    assert!(manifest_path(&work_dir).exists());
    assert!(stdout_path(&work_dir).exists());
    assert!(stderr_path(&work_dir).exists());
}

#[cfg(windows)]
#[test]
fn timeout_terminates_the_artifact_process_tree() {
    let test_dir = TestDir::new("launch", "tree timeout");
    let artifact = copy_artifact(&test_dir);
    let work_dir = work_dir(&test_dir);
    let marker = test_dir.path().join("descendant-survived.txt");
    let marker_value = marker.to_string_lossy().into_owned();

    let output = run_launch(
        &artifact,
        &work_dir,
        &["--timeout-seconds", "1"],
        &[
            ("LUCIA_LAUNCH_FIXTURE_HANG", "1"),
            ("LUCIA_LAUNCH_FIXTURE_SPAWN_HANGING_CHILD", "1"),
            (
                "LUCIA_LAUNCH_FIXTURE_CHILD_DELAYED_WRITE",
                marker_value.as_str(),
            ),
        ],
    );

    assert!(!output.status.success());
    let manifest = manifest_json(&work_dir);
    assert_eq!(manifest["result"]["failure_kind"], "timeout");
    thread::sleep(Duration::from_millis(2_500));
    assert!(
        !marker.exists(),
        "descendant survived timeout and wrote its marker"
    );
}

#[cfg(windows)]
#[test]
fn completed_launch_terminates_the_artifact_process_tree() {
    let test_dir = TestDir::new("launch", "tree completion");
    let artifact = copy_artifact(&test_dir);
    let work_dir = work_dir(&test_dir);
    let marker = test_dir.path().join("descendant-survived-completion.txt");
    let marker_value = marker.to_string_lossy().into_owned();

    let output = run_launch(
        &artifact,
        &work_dir,
        &[],
        &[
            ("LUCIA_LAUNCH_FIXTURE_SPAWN_HANGING_CHILD", "1"),
            (
                "LUCIA_LAUNCH_FIXTURE_CHILD_DELAYED_WRITE",
                marker_value.as_str(),
            ),
        ],
    );

    assert!(
        output.status.success(),
        "unexpected stderr: {}",
        stderr_text(&output)
    );
    let manifest = manifest_json(&work_dir);
    assert_eq!(manifest["result"]["status"], "success");
    thread::sleep(Duration::from_millis(2_500));
    assert!(
        !marker.exists(),
        "descendant survived completed launch and wrote its marker"
    );
}

#[test]
fn stdout_mismatch_is_actionable_failure() {
    let test_dir = TestDir::new("launch", "stdout mismatch");
    let artifact = copy_artifact(&test_dir);
    let work_dir = work_dir(&test_dir);

    let output = run_launch(
        &artifact,
        &work_dir,
        &["--expect-stdout", "different output"],
        &[],
    );

    assert!(!output.status.success());
    assert!(
        stderr_text(&output).contains("stdout did not match"),
        "unexpected stderr: {}",
        stderr_text(&output)
    );
    let manifest = manifest_json(&work_dir);
    assert_eq!(manifest["result"]["failure_kind"], "stdout_mismatch");
    assert_eq!(manifest["result"]["outcome"], "completed");
}

#[test]
fn missing_artifact_exits_nonzero_before_launch() {
    let test_dir = TestDir::new("launch", "missing artifact");
    let artifact = test_dir.path().join("missing.exe");
    let work_dir = work_dir(&test_dir);

    let output = run_launch(&artifact, &work_dir, &[], &[]);

    assert!(!output.status.success());
    assert!(
        stderr_text(&output).contains("does not exist"),
        "unexpected stderr: {}",
        stderr_text(&output)
    );
    assert!(!manifest_path(&work_dir).exists());
}

#[test]
fn existing_launch_log_is_rejected_without_overwrite() {
    let test_dir = TestDir::new("launch", "log collision");
    let artifact = copy_artifact(&test_dir);
    let work_dir = work_dir(&test_dir);
    fs::write(stdout_path(&work_dir), b"keep me").expect("existing log should be written");

    let output = run_launch(&artifact, &work_dir, &[], &[]);

    assert!(!output.status.success());
    assert!(
        stderr_text(&output).contains("already exists"),
        "unexpected stderr: {}",
        stderr_text(&output)
    );
    assert_eq!(
        fs::read(stdout_path(&work_dir)).expect("existing log should remain"),
        b"keep me"
    );
    assert!(!manifest_path(&work_dir).exists());
}
