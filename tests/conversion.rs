// SPDX-License-Identifier: Apache-2.0

use serde_json::Value;
use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::{SystemTime, UNIX_EPOCH};

struct TestDir {
    path: PathBuf,
}

impl TestDir {
    fn new(name: &str) -> Self {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock must be after Unix epoch")
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "lucia-portkit-conversion-{name}-{}-{unique}",
            std::process::id()
        ));
        fs::create_dir_all(&path).expect("test directory should be created");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn fixture_source() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join("lucia-minimal.elf")
}

fn copy_fixture(test_dir: &TestDir) -> PathBuf {
    let input = test_dir.path().join("fixture input.elf");
    fs::copy(fixture_source(), &input).expect("fixture should copy");
    input
}

fn work_dir(test_dir: &TestDir) -> PathBuf {
    let work_dir = test_dir.path().join("work dir with spaces");
    fs::create_dir_all(&work_dir).expect("work directory should be created");
    work_dir
}

fn output_path(work_dir: &Path) -> PathBuf {
    work_dir.join("fixture input.converted.exe")
}

fn manifest_path(work_dir: &Path) -> PathBuf {
    work_dir.join("fixture input.conversion-manifest.json")
}

fn stdout_path(work_dir: &Path) -> PathBuf {
    work_dir.join("fixture input.conversion.stdout.txt")
}

fn run_convert(input: &Path, work_dir: &Path, envs: &[(&str, &str)]) -> Output {
    run_convert_with_revision(input, work_dir, "62bd7dd", envs)
}

fn run_convert_with_revision(
    input: &Path,
    work_dir: &Path,
    revision: &str,
    envs: &[(&str, &str)],
) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_lucia-portkit"));
    command.args([
        OsString::from("convert"),
        OsString::from("--input"),
        input.as_os_str().to_owned(),
        OsString::from("--work-dir"),
        work_dir.as_os_str().to_owned(),
        OsString::from("--backend"),
        Path::new(env!("CARGO_BIN_EXE_lucia-stub-relinker"))
            .as_os_str()
            .to_owned(),
        OsString::from("--backend-revision"),
        OsString::from(revision),
        OsString::from("--stub-backend"),
    ]);
    for (name, value) in envs {
        command.env(name, value);
    }
    command.output().expect("CLI process should run")
}

fn stderr_text(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn manifest_json(work_dir: &Path) -> Value {
    serde_json::from_str(
        &fs::read_to_string(manifest_path(work_dir)).expect("manifest should be readable"),
    )
    .expect("manifest should be valid JSON")
}

#[test]
fn stub_backend_produces_expected_artifact_and_versioned_manifest() {
    let test_dir = TestDir::new("success");
    let input = copy_fixture(&test_dir);
    let work_dir = work_dir(&test_dir);

    let output = run_convert(&input, &work_dir, &[]);

    assert!(
        output.status.success(),
        "expected success; stderr: {}",
        stderr_text(&output)
    );
    assert_eq!(
        fs::read(output_path(&work_dir)).expect("converted artifact should exist"),
        b"lucia stub converted artifact\n"
    );

    let manifest = manifest_json(&work_dir);
    assert_eq!(manifest["schema_version"], 1);
    assert_eq!(manifest["backend"]["kind"], "anyps5-relinker");
    assert_eq!(manifest["backend"]["expected_revision"], "62bd7dd");
    assert_eq!(manifest["backend"]["reported_revision"], "62bd7dd");
    assert_eq!(manifest["backend"]["stub"], true);
    assert_eq!(manifest["result"]["status"], "success");
    assert_eq!(manifest["result"]["exit_code"], 0);
    assert_eq!(manifest["command"]["uses_shell"], false);
    assert_eq!(manifest["command"]["args"][0], "--windows");
    assert_eq!(manifest["command"]["args"][1], "--skip-sce-module");
    assert_eq!(manifest["command"]["args"][2], "--no-patches");
    for pointer in [
        "/backend/executable_sha256",
        "/input/sha256",
        "/output/sha256",
    ] {
        let hash = manifest
            .pointer(pointer)
            .and_then(Value::as_str)
            .unwrap_or_else(|| panic!("missing hash at {pointer}"));
        assert_eq!(hash.len(), 64, "hash at {pointer} should be SHA-256 hex");
    }
}

#[test]
fn floating_backend_revision_is_rejected_before_backend_launch() {
    let test_dir = TestDir::new("floating revision");
    let input = copy_fixture(&test_dir);
    let work_dir = work_dir(&test_dir);

    let output = run_convert_with_revision(&input, &work_dir, "main", &[]);

    assert!(!output.status.success());
    assert!(
        stderr_text(&output).contains("immutable hexadecimal commit revision"),
        "unexpected stderr: {}",
        stderr_text(&output)
    );
    assert!(!manifest_path(&work_dir).exists());
    assert!(!output_path(&work_dir).exists());
}

#[test]
fn incompatible_backend_revision_is_rejected_before_conversion() {
    let test_dir = TestDir::new("revision mismatch");
    let input = copy_fixture(&test_dir);
    let work_dir = work_dir(&test_dir);

    let output = run_convert(&input, &work_dir, &[("LUCIA_STUB_VERSION", "deadbeef")]);

    assert!(!output.status.success());
    assert!(
        stderr_text(&output).contains("does not match expected pin"),
        "unexpected stderr: {}",
        stderr_text(&output)
    );
    assert!(!output_path(&work_dir).exists());

    let manifest = manifest_json(&work_dir);
    assert_eq!(manifest["backend"]["reported_revision"], "deadbeef");
    assert_eq!(manifest["result"]["status"], "failure");
    assert_eq!(
        manifest["result"]["failure_kind"],
        "backend_revision_mismatch"
    );
    assert!(manifest["result"]["exit_code"].is_null());
    assert_eq!(
        fs::read_to_string(stdout_path(&work_dir)).expect("version probe stdout should be logged"),
        "relinker deadbeef\n"
    );
}

#[test]
fn nonzero_backend_exit_is_never_reported_as_success() {
    let test_dir = TestDir::new("backend failure");
    let input = copy_fixture(&test_dir);
    let work_dir = work_dir(&test_dir);

    let output = run_convert(&input, &work_dir, &[("LUCIA_STUB_FAIL_CONVERSION", "1")]);

    assert!(!output.status.success());
    assert!(
        stderr_text(&output).contains("backend exited with code 2"),
        "unexpected stderr: {}",
        stderr_text(&output)
    );

    let manifest = manifest_json(&work_dir);
    assert_eq!(manifest["result"]["status"], "failure");
    assert_eq!(manifest["result"]["failure_kind"], "backend_exit_nonzero");
    assert_eq!(manifest["result"]["exit_code"], 2);
    assert!(manifest["output"]["sha256"].is_null());
}

#[test]
fn input_rehash_failure_is_recorded_with_logs_and_manifest() {
    let test_dir = TestDir::new("input rehash failure");
    let input = copy_fixture(&test_dir);
    let work_dir = work_dir(&test_dir);

    let output = run_convert(&input, &work_dir, &[("LUCIA_STUB_DELETE_INPUT", "1")]);

    assert!(!output.status.success());
    assert!(
        stderr_text(&output).contains("failed to rehash input"),
        "unexpected stderr: {}",
        stderr_text(&output)
    );
    assert!(output_path(&work_dir).exists());
    assert_eq!(
        fs::read_to_string(stdout_path(&work_dir)).expect("conversion stdout should be logged"),
        "Conversion complete\n"
    );

    let manifest = manifest_json(&work_dir);
    assert_eq!(manifest["result"]["status"], "failure");
    assert_eq!(manifest["result"]["failure_kind"], "input_rehash_failed");
    assert_eq!(manifest["result"]["exit_code"], 0);
}

#[test]
fn zero_exit_without_output_is_never_reported_as_success() {
    let test_dir = TestDir::new("missing output");
    let input = copy_fixture(&test_dir);
    let work_dir = work_dir(&test_dir);

    let output = run_convert(&input, &work_dir, &[("LUCIA_STUB_OMIT_OUTPUT", "1")]);

    assert!(!output.status.success());
    assert!(
        stderr_text(&output).contains("did not produce the expected output"),
        "unexpected stderr: {}",
        stderr_text(&output)
    );

    let manifest = manifest_json(&work_dir);
    assert_eq!(manifest["result"]["status"], "failure");
    assert_eq!(manifest["result"]["failure_kind"], "output_missing");
    assert_eq!(manifest["result"]["exit_code"], 0);
}

#[cfg(windows)]
#[test]
fn dangling_symlink_at_artifact_path_is_rejected_before_launching_the_backend() {
    let test_dir = TestDir::new("dangling symlink");
    let input = copy_fixture(&test_dir);
    let work_dir = work_dir(&test_dir);
    let missing_target = test_dir.path().join("missing symlink target");
    if let Err(error) = std::os::windows::fs::symlink_file(&missing_target, stdout_path(&work_dir))
    {
        eprintln!("skipping dangling-symlink assertion; symlink creation unavailable: {error}");
        return;
    }

    let output = run_convert(&input, &work_dir, &[]);

    assert!(!output.status.success());
    assert!(
        stderr_text(&output).contains("already exists"),
        "unexpected stderr: {}",
        stderr_text(&output)
    );
    assert!(!manifest_path(&work_dir).exists());
}

#[test]
fn existing_output_is_rejected_before_launching_the_backend() {
    let test_dir = TestDir::new("output collision");
    let input = copy_fixture(&test_dir);
    let work_dir = work_dir(&test_dir);
    fs::write(output_path(&work_dir), b"keep me").expect("existing output should be written");

    let output = run_convert(&input, &work_dir, &[]);

    assert!(!output.status.success());
    assert!(
        stderr_text(&output).contains("already exists"),
        "unexpected stderr: {}",
        stderr_text(&output)
    );
    assert_eq!(
        fs::read(output_path(&work_dir)).expect("existing output should remain"),
        b"keep me"
    );
    assert!(!stdout_path(&work_dir).exists());
    assert!(!manifest_path(&work_dir).exists());
}
