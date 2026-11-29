// SPDX-License-Identifier: Apache-2.0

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
            "lucia-portkit-{name}-{}-{unique}",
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

fn run_cli(arguments: Vec<OsString>) -> Output {
    Command::new(env!("CARGO_BIN_EXE_lucia-portkit"))
        .args(arguments)
        .output()
        .expect("CLI process should run")
}

fn validate_arguments(input: &Path, work_dir: &Path) -> Vec<OsString> {
    vec![
        OsString::from("validate"),
        OsString::from("--input"),
        input.as_os_str().to_owned(),
        OsString::from("--work-dir"),
        work_dir.as_os_str().to_owned(),
    ]
}

fn stderr_text(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn write_elf(path: &Path) {
    fs::write(path, b"\x7fELF\x02\x01\x01\x00fixture").expect("ELF fixture should be written");
}

fn create_work_dir(test_dir: &TestDir) -> PathBuf {
    let work_dir = test_dir.path().join("work dir with spaces");
    fs::create_dir_all(&work_dir).expect("work directory should be created");
    work_dir
}

#[test]
fn valid_fixture_with_paths_with_spaces_succeeds() {
    let test_dir = TestDir::new("valid fixture");
    let input = test_dir.path().join("fixture input.elf");
    let work_dir = create_work_dir(&test_dir);
    write_elf(&input);

    let output = run_cli(validate_arguments(&input, &work_dir));

    assert!(
        output.status.success(),
        "expected success; stderr: {}",
        stderr_text(&output)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("validation: ok"));
    assert!(stdout.contains("input_size_bytes:"));
}

#[test]
fn missing_input_exits_nonzero_with_useful_error() {
    let test_dir = TestDir::new("missing input");
    let input = test_dir.path().join("missing fixture.elf");
    let work_dir = create_work_dir(&test_dir);

    let output = run_cli(validate_arguments(&input, &work_dir));

    assert!(!output.status.success());
    assert!(
        stderr_text(&output).contains("does not exist"),
        "unexpected stderr: {}",
        stderr_text(&output)
    );
}

#[test]
fn unsupported_extension_exits_nonzero_with_useful_error() {
    let test_dir = TestDir::new("unsupported extension");
    let input = test_dir.path().join("fixture input.txt");
    let work_dir = create_work_dir(&test_dir);
    write_elf(&input);

    let output = run_cli(validate_arguments(&input, &work_dir));

    assert!(!output.status.success());
    assert!(
        stderr_text(&output).contains("unsupported input extension"),
        "unexpected stderr: {}",
        stderr_text(&output)
    );
}

#[test]
fn non_elf_input_exits_nonzero_with_useful_error() {
    let test_dir = TestDir::new("invalid format");
    let input = test_dir.path().join("fixture input.elf");
    let work_dir = create_work_dir(&test_dir);
    fs::write(&input, b"not an executable").expect("invalid fixture should be written");

    let output = run_cli(validate_arguments(&input, &work_dir));

    assert!(!output.status.success());
    assert!(
        stderr_text(&output).contains("not an ELF executable"),
        "unexpected stderr: {}",
        stderr_text(&output)
    );
}

#[test]
fn validation_failure_does_not_modify_input() {
    let test_dir = TestDir::new("input unchanged");
    let input = test_dir.path().join("fixture input.elf");
    let work_dir = create_work_dir(&test_dir);
    let original = b"not an executable".to_vec();
    fs::write(&input, &original).expect("invalid fixture should be written");

    let output = run_cli(validate_arguments(&input, &work_dir));

    assert!(!output.status.success());
    assert_eq!(
        fs::read(&input).expect("input should remain readable"),
        original
    );
}

#[test]
fn missing_work_dir_exits_nonzero_with_useful_error() {
    let test_dir = TestDir::new("missing workdir");
    let input = test_dir.path().join("fixture input.bin");
    let work_dir = test_dir.path().join("missing work dir");
    write_elf(&input);

    let output = run_cli(validate_arguments(&input, &work_dir));

    assert!(!output.status.success());
    assert!(
        stderr_text(&output).contains("work directory")
            && stderr_text(&output).contains("does not exist"),
        "unexpected stderr: {}",
        stderr_text(&output)
    );
}

#[test]
fn missing_required_arguments_exit_nonzero() {
    let output = run_cli(vec![OsString::from("validate")]);

    assert!(!output.status.success());
    assert!(
        stderr_text(&output).contains("missing required --input"),
        "unexpected stderr: {}",
        stderr_text(&output)
    );
}
