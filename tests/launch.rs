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

fn assert_result_classification(
    manifest: &Value,
    status: &str,
    outcome: &str,
    failure_kind: Option<&str>,
) {
    assert_eq!(manifest["result"]["status"], status);
    assert_eq!(manifest["result"]["outcome"], outcome);
    assert_eq!(manifest["result"]["failure_kind"].as_str(), failure_kind);
}

fn assert_result_execution(manifest: &Value, exit_code: Option<i64>, timed_out: bool) {
    assert_eq!(manifest["result"]["exit_code"].as_i64(), exit_code);
    assert_eq!(manifest["result"]["timed_out"], timed_out);
}

fn assert_timeout_execution(manifest: &Value) {
    assert_eq!(manifest["result"]["timed_out"], true);
}

fn assert_schema_and_timing(manifest: &Value) {
    assert_eq!(manifest["schema_version"], 1);
    assert!(manifest["result"]["elapsed_ms"].as_u64().is_some());
}

fn assert_artifact_contract(manifest: &Value) {
    assert!(manifest["artifact"]["size_bytes"].as_u64().unwrap() > 0);
    assert_eq!(
        manifest["artifact"]["sha256"].as_str().map(str::len),
        Some(64)
    );
}

fn assert_command_contract(manifest: &Value) {
    assert_eq!(manifest["command"]["uses_shell"], false);
    assert_eq!(manifest["command"]["elevation_requested"], false);
}

fn assert_timeout_logs_exist(work_dir: &Path) {
    assert!(manifest_path(work_dir).exists());
    assert!(stdout_path(work_dir).exists());
    assert!(stderr_path(work_dir).exists());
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
    assert_schema_and_timing(&manifest);
    assert_artifact_contract(&manifest);
    assert_command_contract(&manifest);
    assert_result_classification(&manifest, "success", "completed", None);
    assert_result_execution(&manifest, Some(0), false);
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
    assert_result_classification(&manifest, "failure", "completed", Some("exit_nonzero"));
    assert_result_execution(&manifest, Some(7), false);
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
    assert_result_classification(&manifest, "failure", "launch_failure", Some("spawn_failed"));
    assert_result_execution(&manifest, None, false);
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
    assert_result_classification(&manifest, "failure", "timeout", Some("timeout"));
    assert_timeout_execution(&manifest);
    assert_eq!(manifest["result"]["timeout_seconds"], 1);
    assert_timeout_logs_exist(&work_dir);
}

#[cfg(windows)]
#[test]
fn timeout_terminates_the_artifact_process_tree() {
    assert_process_tree_timeout("tree timeout", "descendant-survived.txt", true);
}

#[cfg(windows)]
#[test]
fn exited_leader_with_descendant_is_timeout_not_completed() {
    assert_process_tree_timeout(
        "tree completion",
        "descendant-survived-completion.txt",
        false,
    );
}

#[cfg(windows)]
fn assert_process_tree_timeout(test_name: &str, marker_name: &str, parent_hangs: bool) {
    let test_dir = TestDir::new("launch", test_name);
    let artifact = copy_artifact(&test_dir);
    let work_dir = work_dir(&test_dir);
    let marker = test_dir.path().join(marker_name);
    let marker_value = marker.to_string_lossy().into_owned();
    let artifact_value = artifact.to_string_lossy().into_owned();
    let mut environment = vec![
        ("LUCIA_LAUNCH_FIXTURE_PROGRAM", artifact_value.as_str()),
        ("LUCIA_LAUNCH_FIXTURE_SPAWN_HANGING_CHILD", "1"),
        (
            "LUCIA_LAUNCH_FIXTURE_CHILD_DELAYED_WRITE",
            marker_value.as_str(),
        ),
    ];
    if parent_hangs {
        environment.push(("LUCIA_LAUNCH_FIXTURE_HANG", "1"));
    }

    let output = run_launch(
        &artifact,
        &work_dir,
        &["--timeout-seconds", "1"],
        environment.as_slice(),
    );

    assert!(!output.status.success());
    let manifest = manifest_json(&work_dir);
    assert_eq!(manifest["result"]["failure_kind"], "timeout");
    thread::sleep(Duration::from_millis(2_500));
    assert!(
        !marker.exists(),
        "descendant survived process-tree timeout and wrote its marker"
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

#[test]
fn configured_expected_exit_code_is_accepted_and_recorded() {
    let test_dir = TestDir::new("launch", "expected exit");
    let artifact = copy_artifact(&test_dir);
    let work_dir = work_dir(&test_dir);

    let output = run_launch(
        &artifact,
        &work_dir,
        &[
            "--expect-stdout",
            EXPECTED_STDOUT,
            "--expect-exit-code",
            "42",
        ],
        &[("LUCIA_LAUNCH_FIXTURE_EXIT", "42")],
    );

    assert!(
        output.status.success(),
        "expected success; stderr: {}",
        stderr_text(&output)
    );
    let manifest = manifest_json(&work_dir);
    assert_eq!(manifest["expectation"]["expected_exit_code"], 42);
    assert_result_execution(&manifest, Some(42), false);
    assert_result_classification(&manifest, "success", "completed", None);
}
