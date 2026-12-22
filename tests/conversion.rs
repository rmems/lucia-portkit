// SPDX-License-Identifier: Apache-2.0

mod common;

use common::{TestDir, stderr_text, work_dir};
use serde_json::Value;
use std::ffi::OsString;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::thread;
use std::time::Duration;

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

fn output_path(work_dir: &Path) -> PathBuf {
    work_dir.join("fixture input.converted.exe")
}

fn manifest_path(work_dir: &Path) -> PathBuf {
    work_dir.join("fixture input.conversion-manifest.json")
}

fn stdout_path(work_dir: &Path) -> PathBuf {
    work_dir.join("fixture input.conversion.stdout.txt")
}

fn lock_path(work_dir: &Path) -> PathBuf {
    work_dir.join(".conversion.lock")
}

fn partial_output_path(work_dir: &Path) -> PathBuf {
    work_dir.join("fixture input.converted.partial.exe")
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
    conversion_command(ConvertInvocation {
        input,
        work_dir,
        revision,
        envs,
        extra_args: &[],
    })
    .output()
    .expect("CLI process should run")
}

fn run_convert_with_args(
    input: &Path,
    work_dir: &Path,
    envs: &[(&str, &str)],
    extra_args: &[&str],
) -> Output {
    conversion_command(ConvertInvocation {
        input,
        work_dir,
        revision: "62bd7dd",
        envs,
        extra_args,
    })
    .output()
    .expect("CLI process should run")
}

fn spawn_convert(input: &Path, work_dir: &Path, envs: &[(&str, &str)]) -> std::process::Child {
    let mut command = conversion_command(ConvertInvocation {
        input,
        work_dir,
        revision: "62bd7dd",
        envs,
        extra_args: &[],
    });
    command
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("CLI process should spawn")
}

struct ConvertInvocation<'a> {
    input: &'a Path,
    work_dir: &'a Path,
    revision: &'a str,
    envs: &'a [(&'a str, &'a str)],
    extra_args: &'a [&'a str],
}

fn conversion_command(invocation: ConvertInvocation<'_>) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_lucia-portkit"));
    command.args([
        OsString::from("convert"),
        OsString::from("--input"),
        invocation.input.as_os_str().to_owned(),
        OsString::from("--work-dir"),
        invocation.work_dir.as_os_str().to_owned(),
        OsString::from("--backend"),
        Path::new(env!("CARGO_BIN_EXE_lucia-stub-relinker"))
            .as_os_str()
            .to_owned(),
        OsString::from("--backend-revision"),
        OsString::from(invocation.revision),
        OsString::from("--stub-backend"),
    ]);
    command.args(invocation.extra_args.iter().map(OsString::from));
    for (name, value) in invocation.envs {
        command.env(name, value);
    }
    command
}

fn manifest_json(work_dir: &Path) -> Value {
    serde_json::from_str(
        &fs::read_to_string(manifest_path(work_dir)).expect("manifest should be readable"),
    )
    .expect("manifest should be valid JSON")
}

fn copy_module_after_stage(
    source: PathBuf,
    target: PathBuf,
    staged_root: PathBuf,
) -> thread::JoinHandle<()> {
    thread::spawn(move || {
        for _ in 0..200 {
            if staged_root.exists() {
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }
        assert!(staged_root.exists(), "staged executable should be present");
        let temporary = target
            .parent()
            .and_then(Path::parent)
            .expect("module has a bundle root")
            .join("pending-test-module");
        fs::copy(source, &temporary).expect("late module should copy");
        fs::rename(temporary, target).expect("complete late module should publish");
    })
}

fn assert_failed_process(output: &Output, expected_stderr: &str) {
    assert!(!output.status.success());
    assert!(
        stderr_text(output).contains(expected_stderr),
        "unexpected stderr: {}",
        stderr_text(output)
    );
}

fn assert_timeout_log_and_output_absent(work_dir: &Path) {
    assert!(stdout_path(work_dir).exists());
    assert!(!output_path(work_dir).exists());
}

fn assert_partial_and_lock_absent(work_dir: &Path) {
    assert!(!partial_output_path(work_dir).exists());
    assert!(!lock_path(work_dir).exists());
}

fn assert_timeout_failure(manifest: &Value, failure_kind: &str) {
    assert_eq!(manifest["result"]["status"], "failure");
    assert_eq!(manifest["result"]["failure_kind"], failure_kind);
    assert_eq!(manifest["result"]["timed_out"], true);
}

fn assert_timeout_policy(manifest: &Value, timeout_pointer: &str) {
    assert_eq!(
        manifest.pointer(timeout_pointer).and_then(Value::as_u64),
        Some(1)
    );
    assert!(manifest["output"]["sha256"].is_null());
}

#[test]
fn stub_backend_produces_expected_artifact_and_versioned_manifest() {
    let test_dir = TestDir::new("conversion", "success");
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
    assert_eq!(manifest["schema_version"], 3);
    assert_eq!(manifest["backend"]["kind"], "anyps5-relinker");
    assert_eq!(manifest["backend"]["expected_revision"], "62bd7dd");
    assert_eq!(manifest["backend"]["reported_revision"], "62bd7dd");
    assert_eq!(manifest["backend"]["stub"], true);
    assert_eq!(manifest["result"]["status"], "success");
    assert_eq!(manifest["result"]["exit_code"], 0);
    assert_eq!(manifest["result"]["timed_out"], false);
    assert_eq!(manifest["timeouts"]["version_seconds"], 30);
    assert_eq!(manifest["timeouts"]["conversion_seconds"], 3600);
    assert_eq!(manifest["logs"]["capture"], "streamed");
    assert_eq!(manifest["logs"]["diagnostic_prefix_bytes"], 8192);
    assert_eq!(
        manifest["publication"]["mode"],
        "atomic_no_clobber_fail_closed"
    );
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
    let test_dir = TestDir::new("conversion", "floating revision");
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
    let test_dir = TestDir::new("conversion", "revision mismatch");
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
fn overlong_version_output_is_not_accepted_as_complete() {
    let test_dir = TestDir::new("conversion", "overlong version output");
    let input = copy_fixture(&test_dir);
    let work_dir = work_dir(&test_dir);

    let output = run_convert(
        &input,
        &work_dir,
        &[("LUCIA_STUB_VERSION_TRAILING_BYTES", "8170")],
    );

    assert_failed_process(&output, "exceeded the 8192 byte parse limit");
    assert!(!output_path(&work_dir).exists());
    let manifest = manifest_json(&work_dir);
    assert_eq!(
        manifest["result"]["failure_kind"],
        "backend_version_unrecognized"
    );
}

struct BackendFailureScenario<'a> {
    test_name: &'a str,
    envs: &'a [(&'a str, &'a str)],
    expected_stderr: &'a str,
    failure_kind: &'a str,
    exit_code: i64,
}

fn assert_backend_failure(scenario: BackendFailureScenario<'_>) {
    let test_dir = TestDir::new("conversion", scenario.test_name);
    let input = copy_fixture(&test_dir);
    let work_dir = work_dir(&test_dir);

    let output = run_convert(&input, &work_dir, scenario.envs);

    assert!(!output.status.success());
    assert!(
        stderr_text(&output).contains(scenario.expected_stderr),
        "unexpected stderr: {}",
        stderr_text(&output)
    );

    let manifest = manifest_json(&work_dir);
    assert_eq!(manifest["result"]["status"], "failure");
    assert_eq!(manifest["result"]["failure_kind"], scenario.failure_kind);
    assert_eq!(manifest["result"]["exit_code"], scenario.exit_code);
    assert!(manifest["output"]["sha256"].is_null());
}

#[test]
fn nonzero_backend_exit_is_never_reported_as_success() {
    assert_backend_failure(BackendFailureScenario {
        test_name: "backend failure",
        envs: &[("LUCIA_STUB_FAIL_CONVERSION", "1")],
        expected_stderr: "backend exited with code 2",
        failure_kind: "backend_exit_nonzero",
        exit_code: 2,
    });
}

#[test]
fn input_rehash_failure_is_recorded_with_logs_and_manifest() {
    let test_dir = TestDir::new("conversion", "input rehash failure");
    let input = copy_fixture(&test_dir);
    let work_dir = work_dir(&test_dir);

    let output = run_convert(&input, &work_dir, &[("LUCIA_STUB_DELETE_INPUT", "1")]);

    assert_failed_process(&output, "failed to rehash input");
    assert!(!output_path(&work_dir).exists());
    assert!(!partial_output_path(&work_dir).exists());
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
    assert_backend_failure(BackendFailureScenario {
        test_name: "missing output",
        envs: &[("LUCIA_STUB_OMIT_OUTPUT", "1")],
        expected_stderr: "did not produce the expected output",
        failure_kind: "output_missing",
        exit_code: 0,
    });
}

fn assert_preflight_rejected(output: &Output, expected_stderr: &str, work_dir: &Path) {
    assert!(!output.status.success());
    assert!(
        stderr_text(output).contains(expected_stderr),
        "unexpected stderr: {}",
        stderr_text(output)
    );
    assert!(!manifest_path(work_dir).exists());
}

#[cfg(windows)]
#[test]
fn dangling_symlink_at_artifact_path_is_rejected_before_launching_the_backend() {
    let test_dir = TestDir::new("conversion", "dangling symlink");
    let input = copy_fixture(&test_dir);
    let work_dir = work_dir(&test_dir);
    let missing_target = test_dir.path().join("missing symlink target");
    if let Err(error) = std::os::windows::fs::symlink_file(&missing_target, stdout_path(&work_dir))
    {
        eprintln!("skipping dangling-symlink assertion; symlink creation unavailable: {error}");
        return;
    }

    let output = run_convert(&input, &work_dir, &[]);

    assert_preflight_rejected(&output, "already exists", &work_dir);
}

#[test]
fn existing_output_is_rejected_before_launching_the_backend() {
    let test_dir = TestDir::new("conversion", "output collision");
    let input = copy_fixture(&test_dir);
    let work_dir = work_dir(&test_dir);
    fs::write(output_path(&work_dir), b"keep me").expect("existing output should be written");

    let output = run_convert(&input, &work_dir, &[]);

    assert_preflight_rejected(&output, "already exists", &work_dir);
    assert_eq!(
        fs::read(output_path(&work_dir)).expect("existing output should remain"),
        b"keep me"
    );
    assert!(!stdout_path(&work_dir).exists());
}

struct TimeoutScenario<'a> {
    test_name: &'a str,
    envs: &'a [(&'a str, &'a str)],
    extra_args: &'a [&'a str],
    expected_stderr: &'a str,
    failure_kind: &'a str,
    timeout_pointer: &'a str,
}

fn assert_timeout_scenario(scenario: TimeoutScenario<'_>) {
    let test_dir = TestDir::new("conversion", scenario.test_name);
    let input = copy_fixture(&test_dir);
    let work_dir = work_dir(&test_dir);

    let output = run_convert_with_args(&input, &work_dir, scenario.envs, scenario.extra_args);

    assert_failed_process(&output, scenario.expected_stderr);
    assert_timeout_log_and_output_absent(&work_dir);
    assert_partial_and_lock_absent(&work_dir);

    let manifest = manifest_json(&work_dir);
    assert_timeout_failure(&manifest, scenario.failure_kind);
    assert_timeout_policy(&manifest, scenario.timeout_pointer);
}

#[test]
fn backend_timeouts_are_classified_and_preserve_evidence() {
    assert_timeout_scenario(TimeoutScenario {
        test_name: "conversion timeout",
        envs: &[("LUCIA_STUB_SLEEP_MS", "3000")],
        extra_args: &["--conversion-timeout-seconds", "1"],
        expected_stderr: "exceeded the 1 second timeout",
        failure_kind: "backend_conversion_timeout",
        timeout_pointer: "/timeouts/conversion_seconds",
    });
    assert_timeout_scenario(TimeoutScenario {
        test_name: "version timeout",
        envs: &[("LUCIA_STUB_VERSION_SLEEP_MS", "3000")],
        extra_args: &["--version-timeout-seconds", "1"],
        expected_stderr: "backend --version exceeded the 1 second timeout",
        failure_kind: "backend_version_timeout",
        timeout_pointer: "/timeouts/version_seconds",
    });
}

#[test]
fn verbose_backend_output_streams_to_log_without_truncating_the_artifact() {
    let test_dir = TestDir::new("conversion", "verbose output");
    let input = copy_fixture(&test_dir);
    let work_dir = work_dir(&test_dir);

    let output = run_convert(
        &input,
        &work_dir,
        &[("LUCIA_STUB_VERBOSE_BYTES", "1000000")],
    );

    assert!(
        output.status.success(),
        "expected success; stderr: {}",
        stderr_text(&output)
    );
    let stdout_size = fs::metadata(stdout_path(&work_dir))
        .expect("stdout log should exist")
        .len();
    assert!(stdout_size >= 1_000_000, "stdout size: {stdout_size}");
    assert!(output_path(&work_dir).exists());

    let manifest = manifest_json(&work_dir);
    assert_eq!(manifest["result"]["status"], "success");
    assert_eq!(manifest["logs"]["capture"], "streamed");
    assert_eq!(manifest["logs"]["diagnostic_prefix_bytes"], 8192);
}

#[test]
fn concurrent_same_stem_conversions_cannot_interleave_artifacts() {
    let test_dir = TestDir::new("conversion", "concurrent same stem");
    let input = copy_fixture(&test_dir);
    let work_dir = work_dir(&test_dir);
    let envs = [("LUCIA_STUB_SLEEP_MS", "2000")];

    let first = spawn_convert(&input, &work_dir, &envs);
    let second = spawn_convert(&input, &work_dir, &envs);
    let first_output = first.wait_with_output().expect("first CLI should finish");
    let second_output = second.wait_with_output().expect("second CLI should finish");

    let successes =
        usize::from(first_output.status.success()) + usize::from(second_output.status.success());
    assert_eq!(
        successes,
        1,
        "first: {}\nsecond: {}",
        stderr_text(&first_output),
        stderr_text(&second_output)
    );
    assert_eq!(
        fs::read(output_path(&work_dir)).expect("winning conversion artifact should exist"),
        b"lucia stub converted artifact\n"
    );
    assert!(!partial_output_path(&work_dir).exists());
    assert!(!lock_path(&work_dir).exists());
    assert!(manifest_path(&work_dir).exists());

    let losing_stderr = if first_output.status.success() {
        stderr_text(&second_output)
    } else {
        stderr_text(&first_output)
    };
    assert!(
        losing_stderr.contains("already in progress") || losing_stderr.contains("already exists"),
        "unexpected losing stderr: {losing_stderr}"
    );
}

#[test]
fn manifest_write_failure_rolls_back_published_output() {
    let test_dir = TestDir::new("conversion", "manifest collision");
    let input = copy_fixture(&test_dir);
    let work_dir = work_dir(&test_dir);

    let output = run_convert(
        &input,
        &work_dir,
        &[("LUCIA_STUB_CREATE_MANIFEST_COLLISION", "1")],
    );

    assert_failed_process(&output, "failed to write conversion manifest");
    assert!(!output_path(&work_dir).exists());
    assert!(!partial_output_path(&work_dir).exists());
    assert!(!lock_path(&work_dir).exists());
}

fn copy_multi_module_fixture(test_dir: &TestDir) -> PathBuf {
    let input_root = test_dir.path().join("input-tree");
    let module_dir = input_root.join("sce_module");
    fs::create_dir_all(&module_dir).expect("module directory should exist");
    let fixture_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/multi-module");
    let input = input_root.join("lucia-module-root.elf");
    fs::copy(fixture_root.join("lucia-module-root.elf"), &input).expect("root fixture should copy");
    fs::copy(
        fixture_root.join("sce_module/lucia-module.prx"),
        module_dir.join("lucia-module.prx"),
    )
    .expect("module fixture should copy");
    input
}

fn multi_module_dir(input: &Path) -> PathBuf {
    input
        .parent()
        .expect("input should have a parent")
        .join("sce_module")
}

fn copy_backup_module(module_dir: &Path) {
    fs::copy(
        module_dir.join("lucia-module.prx"),
        module_dir.join("lucia-module.prx.esbak"),
    )
    .expect("backup module should copy");
}

fn successful_module_manifest(input: &Path, work_dir: &Path, envs: &[(&str, &str)]) -> Value {
    let output = run_convert(input, work_dir, envs);
    assert!(
        output.status.success(),
        "expected success; stderr: {}",
        stderr_text(&output)
    );
    module_manifest(work_dir)
}

fn module_manifest(work_dir: &Path) -> Value {
    serde_json::from_str(
        &fs::read_to_string(work_dir.join("lucia-module-root.conversion-manifest.json"))
            .expect("manifest should be readable"),
    )
    .expect("manifest should be valid JSON")
}

fn assert_module_command(manifest: &Value) {
    let args = manifest["command"]["args"]
        .as_array()
        .expect("command args should be an array");
    assert!(!args.iter().any(|argument| argument == "--skip-sce-module"));
}

fn assert_module_provenance(manifest: &Value) {
    let modules = manifest["modules"]
        .as_array()
        .expect("modules should be an array");
    assert_eq!(modules.len(), 1);
    assert_module_input(&modules[0]);
    assert_module_output(&modules[0]);
}

fn assert_module_input(module: &Value) {
    assert_eq!(module["source_directory"], "sce_module");
    assert_eq!(module["input"]["sha256"].as_str().map(str::len), Some(64));
    assert_eq!(module["input"]["size_bytes"], 2560);
}

fn assert_module_output(module: &Value) {
    assert_eq!(module["output"]["sha256"].as_str().map(str::len), Some(64));
    let path = module["output"]["path"]
        .as_str()
        .expect("module output path");
    assert!(Path::new(path).ends_with("app0/sce_module/lucia-module.prx.guest.prx"));
}

#[test]
fn module_layout_omits_skip_flag_and_records_module_provenance() {
    let test_dir = TestDir::new("conversion", "multi module");
    let input = copy_multi_module_fixture(&test_dir);
    let work_dir = work_dir(&test_dir);
    let manifest = successful_module_manifest(&input, &work_dir, &[]);
    assert_module_command(&manifest);
    assert_module_provenance(&manifest);
}

#[test]
fn missing_module_output_fails_conversion_with_evidence() {
    let run = prepared_module_conversion(
        "missing module output",
        &[("LUCIA_STUB_OMIT_MODULE_OUTPUT", "1")],
    );
    assert_failed_process(&run.output, "did not produce converted module");
    let manifest = module_manifest(&run.work_dir);
    assert_eq!(manifest["result"]["failure_kind"], "module_output_missing");
    assert!(
        !run.work_dir
            .join("lucia-module-root.converted.exe")
            .exists()
    );
}

#[test]
fn elf_module_without_prx_extension_is_discovered() {
    let test_dir = TestDir::new("conversion", "extended module name");
    let input = copy_multi_module_fixture(&test_dir);
    let module_dir = multi_module_dir(&input);
    fs::rename(
        module_dir.join("lucia-module.prx"),
        module_dir.join("lucia-module.sprx"),
    )
    .expect("module should rename");
    let work_dir = work_dir(&test_dir);
    let manifest = successful_module_manifest(&input, &work_dir, &[]);
    let module = &manifest["modules"][0];
    assert!(
        module["input"]["path"]
            .as_str()
            .expect("module input path")
            .ends_with("lucia-module.sprx")
    );
    assert!(
        Path::new(
            module["output"]["path"]
                .as_str()
                .expect("module output path")
        )
        .ends_with("app0/sce_module/lucia-module.sprx.guest.prx")
    );
}

struct ModuleConversionRun {
    _test_dir: TestDir,
    work_dir: PathBuf,
    output: Output,
}

fn run_prepared_module_conversion(
    test_name: &str,
    envs: &[(&str, &str)],
    prepare: impl FnOnce(&TestDir, &Path, &Path) -> io::Result<()>,
) -> Option<ModuleConversionRun> {
    let test_dir = TestDir::new("conversion", test_name);
    let input = copy_multi_module_fixture(&test_dir);
    let work_dir = work_dir(&test_dir);
    if let Err(error) = prepare(&test_dir, &input, &work_dir) {
        eprintln!("skipping prepared conversion assertion: {error}");
        return None;
    }
    let output = run_convert(&input, &work_dir, envs);
    Some(ModuleConversionRun {
        _test_dir: test_dir,
        work_dir,
        output,
    })
}

fn prepared_module_conversion(test_name: &str, envs: &[(&str, &str)]) -> ModuleConversionRun {
    run_prepared_module_conversion(test_name, envs, |_, _, _| Ok(()))
        .expect("infallible conversion preparation")
}

#[cfg(windows)]
fn assert_linked_module_preflight(
    test_name: &str,
    expected_stderr: &str,
    prepare: impl FnOnce(&TestDir, &Path, &Path) -> io::Result<()>,
) {
    let Some(run) = run_prepared_module_conversion(test_name, &[], prepare) else {
        return;
    };
    assert_preflight_rejected(&run.output, expected_stderr, &run.work_dir);
    assert!(
        !run.work_dir
            .join("lucia-module-root.conversion.stdout.txt")
            .exists()
    );
    assert!(
        !run.work_dir
            .join("lucia-module-root.conversion-manifest.json")
            .exists()
    );
}

#[cfg(windows)]
#[test]
fn linked_module_output_directory_is_rejected_before_launching_the_backend() {
    assert_linked_module_preflight(
        "linked module output",
        "must not be a symlink or junction",
        |test_dir, _, work_dir| {
            let external_target = test_dir.path().join("external module output");
            fs::create_dir_all(&external_target)?;
            let app0 = work_dir.join("app0");
            fs::create_dir_all(&app0)?;
            std::os::windows::fs::symlink_dir(&external_target, app0.join("sce_module"))
        },
    );
}

#[cfg(windows)]
#[test]
fn linked_module_file_is_rejected_before_launching_the_backend() {
    assert_linked_module_preflight(
        "linked module input",
        "must not be a symlink or reparse point",
        |test_dir, input, _| {
            let module = multi_module_dir(input).join("lucia-module.prx");
            let external_target = test_dir.path().join("external-module.prx");
            fs::copy(&module, &external_target)?;
            fs::remove_file(&module)?;
            std::os::windows::fs::symlink_file(&external_target, &module)
        },
    );
}

#[cfg(windows)]
#[test]
fn linked_module_output_file_is_rejected_before_launching_the_backend() {
    assert_linked_module_preflight(
        "linked module output file",
        "already exists",
        |test_dir, _, work_dir| {
            let external_target = test_dir.path().join("external-output.prx");
            fs::write(&external_target, b"external output")?;
            let output_dir = work_dir.join("app0").join("sce_module");
            fs::create_dir_all(&output_dir)?;
            std::os::windows::fs::symlink_file(&external_target, output_dir.join("stale.GUEST.PRX"))
        },
    );
}

fn backup_module_manifest(
    test_name: &str,
    envs: &[(&str, &str)],
    mutate: impl FnOnce(&Path),
) -> Value {
    let test_dir = TestDir::new("conversion", test_name);
    let input = copy_multi_module_fixture(&test_dir);
    let module_dir = multi_module_dir(&input);
    mutate(&module_dir);
    copy_backup_module(&module_dir);
    let work_dir = work_dir(&test_dir);
    successful_module_manifest(&input, &work_dir, envs)
}

#[test]
fn backup_copy_is_recorded_without_requiring_output() {
    let manifest = backup_module_manifest("backup module copy", &[], |_| {});
    assert_backup_module_without_output(&manifest);
}

#[test]
fn failed_conversion_rolls_back_generated_module_outputs() {
    let run = prepared_module_conversion(
        "module rollback",
        &[("LUCIA_STUB_CREATE_MANIFEST_COLLISION", "1")],
    );
    assert_failed_process(&run.output, "failed to write conversion manifest");
    let module_output = run
        .work_dir
        .join("app0")
        .join("sce_module")
        .join("lucia-module.prx.guest.prx");
    assert!(!module_output.exists());
    assert!(
        !run.work_dir
            .join("lucia-module-root.converted.exe")
            .exists()
    );
}

fn backup_module(manifest: &Value) -> &Value {
    let modules = manifest["modules"].as_array().expect("modules array");
    assert_eq!(modules.len(), 2);
    modules
        .iter()
        .find(|module| {
            module["input"]["path"]
                .as_str()
                .is_some_and(|path| path.ends_with(".esbak"))
        })
        .expect("backup module provenance")
}

fn assert_backup_module_without_output(manifest: &Value) {
    assert!(backup_module(manifest)["output"]["sha256"].is_null());
}

fn assert_backup_module_with_output(manifest: &Value) {
    assert!(backup_module(manifest)["output"]["sha256"].is_string());
}

fn write_module_without_soname(source: &Path, target: &Path) {
    let mut bytes = fs::read(source).expect("module fixture should be readable");
    let dynamic_offset = 0x600;
    for index in 0..16 {
        let entry = dynamic_offset + index * 16;
        let tag = u64::from_le_bytes(bytes[entry..entry + 8].try_into().expect("tag"));
        if tag == 14 {
            bytes[entry..entry + 8].copy_from_slice(&0x6fff_0000_u64.to_le_bytes());
            fs::write(target, bytes).expect("patched module should write");
            return;
        }
    }
    panic!("fixture module should contain a SONAME dynamic entry");
}

fn write_module_nonutf_soname(source: &Path, target: &Path) {
    let mut bytes = fs::read(source).expect("module fixture should be readable");
    let soname = b"lucia-module.prx";
    let position = bytes
        .windows(soname.len())
        .position(|window| window == soname)
        .expect("fixture module should contain its SONAME string");
    bytes[position] = 0xff;
    fs::write(target, bytes).expect("patched module should write");
}

#[test]
fn backup_copy_without_soname_requires_output() {
    let manifest = backup_module_manifest(
        "sonameless backup module",
        &[("LUCIA_STUB_CONVERT_BACKUP_MODULES", "1")],
        |module_dir| {
            let module = module_dir.join("lucia-module.prx");
            write_module_without_soname(&module, &module);
        },
    );
    assert_backup_module_with_output(&manifest);
}

#[test]
fn backup_copy_with_nonutf_soname_is_recorded_without_requiring_output() {
    let manifest = backup_module_manifest("nonutf soname backup module", &[], |module_dir| {
        let module = module_dir.join("lucia-module.prx");
        write_module_nonutf_soname(&module, &module);
    });
    assert_backup_module_without_output(&manifest);
}

#[test]
fn rollback_scan_failure_is_reported_and_lock_is_retained() {
    let run = prepared_module_conversion(
        "module rollback scan failure",
        &[("LUCIA_STUB_REPLACE_MODULE_OUTPUT_DIRECTORY", "1")],
    );
    assert_failed_process(&run.output, "rollback incomplete");
    let manifest = module_manifest(&run.work_dir);
    assert_eq!(manifest["result"]["failure_kind"], "module_output_missing");
    assert!(lock_path(&run.work_dir).exists());
    let manifest = module_manifest(&run.work_dir);
    assert!(
        manifest["result"]["message"]
            .as_str()
            .unwrap()
            .contains("rollback incomplete")
    );
}

#[test]
fn rollback_removal_failure_is_reported_and_lock_is_retained() {
    let run = prepared_module_conversion(
        "module rollback removal failure",
        &[("LUCIA_STUB_MODULE_OUTPUT_IS_DIRECTORY", "1")],
    );
    assert_failed_process(&run.output, "failed to remove module output artifact");
    assert!(lock_path(&run.work_dir).exists());
}

#[test]
fn transient_module_added_and_removed_during_conversion_fails_closed() {
    let test_dir = TestDir::new("conversion", "transient module during conversion");
    let input = copy_multi_module_fixture(&test_dir);
    let module_dir = multi_module_dir(&input);
    let source = module_dir.join("lucia-module.prx");
    let work_dir = work_dir(&test_dir);
    let stage = work_dir.join(".conversion-inputs");
    let target = stage.join("sce_module/transient-module.prx");
    let lock = stage.join("lucia-module-root.elf");
    let copier = copy_module_after_stage(source, target.clone(), lock);
    let output = run_convert(
        &input,
        &work_dir,
        &[
            ("LUCIA_STUB_WAIT_FOR_MODULE", target.to_str().unwrap()),
            (
                "LUCIA_STUB_DELETE_SCE_MODULE_AFTER_OUTPUT",
                "transient-module.prx",
            ),
        ],
    );
    copier
        .join()
        .expect("transient module copier should finish");
    assert_failed_process(&output, "backend produced converted module");
    let manifest = module_manifest(&work_dir);
    assert_eq!(
        manifest["result"]["failure_kind"],
        "unexpected_module_output"
    );
    assert!(
        !work_dir
            .join("app0")
            .join("sce_module")
            .join("transient-module.prx.guest.prx")
            .exists()
    );
}

#[test]
fn module_added_during_conversion_fails_closed() {
    let test_dir = TestDir::new("conversion", "module added during conversion");
    let input = copy_multi_module_fixture(&test_dir);
    let module_dir = multi_module_dir(&input);
    let source = module_dir.join("lucia-module.prx");
    let target = module_dir.join("late-module.prx");
    let work_dir = work_dir(&test_dir);
    let staged_root = work_dir.join(".conversion-inputs/lucia-module-root.elf");
    let copier = copy_module_after_stage(source, target.clone(), staged_root);
    let output = run_convert(
        &input,
        &work_dir,
        &[("LUCIA_STUB_WAIT_FOR_MODULE", target.to_str().unwrap())],
    );
    copier.join().expect("late module copier should finish");
    assert_failed_process(
        &output,
        "module input set changed while conversion was running",
    );
    let manifest = module_manifest(&work_dir);
    assert_eq!(
        manifest["result"]["failure_kind"],
        "module_input_set_changed"
    );
    assert!(!work_dir.join("lucia-module-root.converted.exe").exists());
    assert!(
        !work_dir
            .join("app0")
            .join("sce_module")
            .join("late-module.prx.guest.prx")
            .exists()
    );
}

fn wait_for_path(path: &Path) {
    for _ in 0..300 {
        if path.exists() {
            return;
        }
        thread::sleep(Duration::from_millis(10));
    }
    panic!("timed out waiting for {}", path.display());
}

#[test]
fn backend_uses_verified_copy_when_original_module_is_replaced_and_restored() {
    let test_dir = TestDir::new("conversion", "transient module substitution");
    let input = copy_multi_module_fixture(&test_dir);
    let original = multi_module_dir(&input).join("lucia-module.prx");
    let expected = fs::read(&original).unwrap();
    let work = work_dir(&test_dir);
    let stage = work.join(".conversion-inputs");
    let observed_path = work.join("module-observed");
    let child = spawn_convert(&input, &work, &[("LUCIA_STUB_OBSERVE_MODULE", "1")]);

    wait_for_path(&stage.join("lucia-module-root.elf"));
    fs::write(&original, b"temporary replacement").unwrap();
    fs::write(work.join("module-replaced"), []).unwrap();
    wait_for_path(&observed_path);
    let observed = fs::read(observed_path);
    fs::write(&original, &expected).unwrap();
    fs::write(work.join("module-restored"), []).unwrap();

    let output = child.wait_with_output().unwrap();
    assert_eq!(observed.unwrap(), expected);
    assert!(output.status.success(), "{}", stderr_text(&output));
    assert!(!stage.exists());
}

#[test]
fn sce_string_table_soname_identifies_backup_copy() {
    let manifest = backup_module_manifest("SCE string table backup module", &[], |directory| {
        let path = directory.join("lucia-module.prx");
        let mut bytes = fs::read(&path).unwrap();

        // Add a fourth program header covering the string table at file offset 0x800.
        bytes[56..58].copy_from_slice(&4_u16.to_le_bytes());
        let header = 64 + 3 * 56;
        bytes[header..header + 4].copy_from_slice(&0x61000000_u32.to_le_bytes());
        bytes[header + 8..header + 16].copy_from_slice(&0x800_u64.to_le_bytes());
        bytes[header + 32..header + 40].copy_from_slice(&38_u64.to_le_bytes());

        // Replace the fixture's first two dynamic entries with SCE-relative tags.
        bytes[0x600..0x608].copy_from_slice(&0x61000035_u64.to_le_bytes());
        bytes[0x608..0x610].copy_from_slice(&0_u64.to_le_bytes());
        bytes[0x610..0x618].copy_from_slice(&0x61000037_u64.to_le_bytes());
        fs::write(path, bytes).unwrap();
    });
    assert_backup_module_without_output(&manifest);
}

#[test]
fn conflicting_module_directory_aliases_fail_before_backend_execution() {
    let test_dir = TestDir::new("conversion", "conflicting module directory aliases");
    let input = copy_multi_module_fixture(&test_dir);
    let work = work_dir(&test_dir);
    let plural = input.parent().unwrap().join("sce_modules");
    fs::create_dir(&plural).unwrap();
    fs::copy(
        multi_module_dir(&input).join("lucia-module.prx"),
        plural.join("module.prx"),
    )
    .unwrap();

    let output = run_convert(&input, &work, &[]);
    assert_failed_process(
        &output,
        "sce_module and sce_modules both contain ELF modules",
    );
    assert!(!work.join(".conversion-inputs").exists());
    assert!(
        !work
            .join("lucia-module-root.conversion.stdout.txt")
            .exists()
    );
}

#[test]
fn a_hard_link_to_the_root_is_excluded_from_the_bundle() {
    let test_dir = TestDir::new("conversion", "hard-linked root");
    let input = copy_multi_module_fixture(&test_dir);
    let work = work_dir(&test_dir);
    fs::hard_link(&input, multi_module_dir(&input).join("root-alias.prx")).unwrap();

    let manifest = successful_module_manifest(&input, &work, &[]);
    assert_eq!(manifest["modules"].as_array().unwrap().len(), 1);
    assert!(
        !work
            .join("app0/sce_module/root-alias.prx.guest.prx")
            .exists()
    );
}
