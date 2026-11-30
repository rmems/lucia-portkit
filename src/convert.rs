// SPDX-License-Identifier: Apache-2.0

use crate::evidence::{
    artifact_entry_exists, artifact_stem, create_new_file, elapsed_millis, sha256_file,
    summarize_output, unix_seconds, write_new_file,
};
use crate::module_layout::{PreparedModule, discover_module_inputs, module_output_files};
use crate::process::{ProcessCaptureConfig, ProcessCaptureOutcome, run_process_capture};
use crate::validate::validate_paths;
use serde::Serialize;
use std::collections::{HashMap, HashSet};
use std::ffi::OsString;
use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::process::ExitStatus;
use std::time::{Duration, Instant};

pub const DEFAULT_VERSION_TIMEOUT_SECONDS: u64 = 30;
pub const DEFAULT_CONVERSION_TIMEOUT_SECONDS: u64 = 3600;
const LOG_DIAGNOSTIC_PREFIX_BYTES: u64 = 8 * 1024;
const VERSION_OUTPUT_MAX_BYTES: u64 = 8 * 1024;

#[derive(Debug)]
pub struct ConvertOptions {
    pub input: PathBuf,
    pub work_dir: PathBuf,
    pub backend: PathBuf,
    pub backend_revision: String,
    pub stub_backend: bool,
    pub version_timeout_seconds: u64,
    pub conversion_timeout_seconds: u64,
}

pub struct ConversionOutcome {
    pub success: bool,
    pub output_path: PathBuf,
    pub manifest_path: PathBuf,
    pub failure_kind: Option<String>,
    pub message: Option<String>,
}

#[derive(Serialize)]
struct ConversionManifest {
    schema_version: u32,
    generated_at_unix_seconds: u64,
    lucia_version: &'static str,
    backend: BackendProvenance,
    input: ArtifactProvenance,
    modules: Vec<ModuleProvenance>,
    output: ArtifactProvenance,
    command: CommandProvenance,
    timeouts: TimeoutProvenance,
    logs: LogProvenance,
    publication: PublicationProvenance,
    result: ResultProvenance,
}

#[derive(Serialize)]
struct BackendProvenance {
    kind: &'static str,
    expected_revision: String,
    reported_revision: Option<String>,
    executable_path: String,
    executable_sha256: Option<String>,
    stub: bool,
}

#[derive(Clone, Serialize)]
struct ArtifactProvenance {
    path: String,
    sha256: Option<String>,
    size_bytes: Option<u64>,
}

#[derive(Serialize)]
struct ModuleProvenance {
    input: ArtifactProvenance,
    source_directory: String,
    output: ArtifactProvenance,
}

#[derive(Serialize)]
struct CommandProvenance {
    program: String,
    args: Vec<String>,
    uses_shell: bool,
}

#[derive(Serialize)]
struct TimeoutProvenance {
    version_seconds: u64,
    conversion_seconds: u64,
}

#[derive(Serialize)]
struct LogProvenance {
    stdout_path: String,
    stderr_path: String,
    capture: &'static str,
    diagnostic_prefix_bytes: u64,
}

#[derive(Serialize)]
struct PublicationProvenance {
    temporary_path: String,
    mode: &'static str,
}

#[derive(Serialize)]
struct ResultProvenance {
    status: &'static str,
    failure_kind: Option<String>,
    exit_code: Option<i32>,
    timed_out: bool,
    elapsed_ms: u64,
    message: Option<String>,
}

pub fn convert(options: &ConvertOptions) -> Result<ConversionOutcome, String> {
    validate_backend_revision(&options.backend_revision)?;
    let prepared = prepare_conversion(options)?;
    convert_prepared(options, prepared)
}

fn convert_prepared(
    options: &ConvertOptions,
    prepared: PreparedConversion,
) -> Result<ConversionOutcome, String> {
    let started = Instant::now();

    let mut assessment = probe_backend_revision(&prepared, options);
    if assessment.failure_kind.is_none() {
        run_backend_conversion(&prepared, options, &mut assessment);
    }
    if assessment.failure_kind.is_none() {
        verify_conversion_inputs(&prepared, &mut assessment);
    }

    let partial_inspection = inspect_artifact(&prepared.partial_output_path);
    let module_output_inspections =
        assess_conversion_artifacts(&prepared, &partial_inspection, &mut assessment);

    let output_inspection = inspect_artifact(&prepared.output_path);
    assessment.elapsed_ms = elapsed_millis(started.elapsed());
    assessment.success = assessment.failure_kind.is_none();
    let success = assessment.success;
    let artifact_evidence = ConversionArtifactEvidence {
        output: output_inspection,
        modules: module_output_inspections,
    };
    let manifest = build_conversion_manifest(options, &prepared, &assessment, artifact_evidence);
    let result =
        write_manifest_json(&prepared.manifest_path, &manifest).map(|()| ConversionOutcome {
            success,
            output_path: prepared.output_path.clone(),
            manifest_path: prepared.manifest_path.clone(),
            failure_kind: assessment.failure_kind.clone(),
            message: assessment.message.clone(),
        });
    if result.is_err() && success {
        let _ = fs::remove_file(&prepared.output_path);
    }
    let preserve_module_outputs = result.as_ref().is_ok_and(|outcome| outcome.success);
    let mut result = result;
    if let Err(cleanup_error) = cleanup_conversion_artifacts(&prepared, preserve_module_outputs) {
        report_cleanup_failure(&mut result, &cleanup_error);
    }
    result
}

fn assess_conversion_artifacts(
    prepared: &PreparedConversion,
    partial_inspection: &ArtifactInspection,
    assessment: &mut ConversionAssessment,
) -> HashMap<PathBuf, ArtifactInspection> {
    let mut module_output_inspections = HashMap::new();
    if assessment.failure_kind.is_none() {
        assess_output_artifact(partial_inspection, assessment);
    }
    if assessment.failure_kind.is_none() {
        module_output_inspections = assess_module_outputs(prepared, assessment);
    }
    if assessment.failure_kind.is_none() {
        publish_output_artifact(prepared, partial_inspection, assessment);
    }
    module_output_inspections
}

fn cleanup_conversion_artifacts(
    prepared: &PreparedConversion,
    preserve_module_outputs: bool,
) -> Result<(), String> {
    if artifact_entry_exists(&prepared.partial_output_path).unwrap_or(false) {
        let _ = fs::remove_file(&prepared.partial_output_path);
    }
    let module_cleanup = cleanup_module_outputs(prepared, preserve_module_outputs);
    if module_cleanup.is_ok() {
        let _ = fs::remove_file(&prepared.lock_path);
    }
    module_cleanup
}

fn cleanup_module_outputs(
    prepared: &PreparedConversion,
    preserve_module_outputs: bool,
) -> Result<(), String> {
    if preserve_module_outputs {
        return Ok(());
    }
    let mut removal_errors = Vec::new();
    for output_path in module_output_files(&prepared.work_dir_path)? {
        if let Err(error) = fs::remove_file(&output_path)
            && error.kind() != io::ErrorKind::NotFound
        {
            removal_errors.push(format!("'{}': {error}", output_path.display()));
        }
    }
    if removal_errors.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "failed to remove module output artifact {}",
            removal_errors.join("; ")
        ))
    }
}

fn report_cleanup_failure(result: &mut Result<ConversionOutcome, String>, cleanup_error: &str) {
    let warning = format!(
        "rollback incomplete: {cleanup_error}; conversion lock was retained for manual inspection"
    );
    match result {
        Err(error) => {
            error.push_str("; ");
            error.push_str(&warning);
        }
        Ok(outcome) => {
            outcome.message = Some(match outcome.message.take() {
                Some(message) => format!("{message}; {warning}"),
                None => warning,
            });
        }
    }
}

struct PreparedConversion {
    input_path: PathBuf,
    work_dir_path: PathBuf,
    input_size_bytes: u64,
    backend_path: PathBuf,
    output_path: PathBuf,
    partial_output_path: PathBuf,
    manifest_path: PathBuf,
    stdout_path: PathBuf,
    stderr_path: PathBuf,
    lock_path: PathBuf,
    input_hash: String,
    backend_hash: String,
    conversion_args: Vec<OsString>,
    modules: Vec<PreparedModule>,
}

struct ConversionPaths {
    output: PathBuf,
    partial_output: PathBuf,
    manifest: PathBuf,
    stdout: PathBuf,
    stderr: PathBuf,
    lock: PathBuf,
}

fn prepare_conversion(options: &ConvertOptions) -> Result<PreparedConversion, String> {
    let validated = validate_paths(&options.input, &options.work_dir)
        .map_err(|error| format!("validation error: {error}"))?;
    let backend_path = prepare_backend_path(&options.backend)?;
    let stem = artifact_stem(&validated.input_path, "input");
    let paths = conversion_paths(&validated.work_dir_path, &stem);
    reject_existing_conversion_artifacts(&paths)?;

    let input_hash = sha256_file(&validated.input_path)
        .map_err(|error| format!("failed to hash input: {error}"))?;
    let backend_hash = sha256_file(&backend_path)
        .map_err(|error| format!("failed to hash backend executable: {error}"))?;
    create_conversion_lock(&paths.lock, &stem)?;
    let mut lock_guard = ConversionLockGuard::new(&paths.lock);
    let modules = discover_module_inputs(&validated.input_path, &validated.work_dir_path)?;
    for module in &modules {
        reject_existing_conversion_artifact(&module.output_path)?;
    }
    reject_preexisting_module_outputs(&validated.work_dir_path)?;
    verify_publication_support(&paths, &stem)?;
    create_conversion_logs(&paths)?;

    let mut conversion_args = vec![OsString::from("--windows")];
    if modules.is_empty() {
        conversion_args.push(OsString::from("--skip-sce-module"));
    }
    conversion_args.extend([
        OsString::from("--no-patches"),
        validated.input_path.clone().into_os_string(),
        paths.partial_output.clone().into_os_string(),
    ]);

    lock_guard.disarm();
    Ok(PreparedConversion {
        input_path: validated.input_path,
        work_dir_path: validated.work_dir_path,
        input_size_bytes: validated.input_size_bytes,
        backend_path,
        output_path: paths.output,
        partial_output_path: paths.partial_output,
        manifest_path: paths.manifest,
        stdout_path: paths.stdout,
        stderr_path: paths.stderr,
        lock_path: paths.lock,
        input_hash,
        backend_hash,
        conversion_args,
        modules,
    })
}

struct ConversionLockGuard {
    path: PathBuf,
    armed: bool,
}

impl ConversionLockGuard {
    fn new(path: &Path) -> Self {
        Self {
            path: path.to_path_buf(),
            armed: true,
        }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for ConversionLockGuard {
    fn drop(&mut self) {
        if self.armed {
            let _ = fs::remove_file(&self.path);
        }
    }
}

fn reject_preexisting_module_outputs(work_dir: &Path) -> Result<(), String> {
    for output_path in module_output_files(work_dir)? {
        reject_existing_conversion_artifact(&output_path)?;
    }
    Ok(())
}

fn conversion_paths(work_dir: &Path, stem: &str) -> ConversionPaths {
    ConversionPaths {
        output: work_dir.join(format!("{stem}.converted.exe")),
        partial_output: work_dir.join(format!("{stem}.converted.partial.exe")),
        manifest: work_dir.join(format!("{stem}.conversion-manifest.json")),
        stdout: work_dir.join(format!("{stem}.conversion.stdout.txt")),
        stderr: work_dir.join(format!("{stem}.conversion.stderr.txt")),
        lock: work_dir.join(".conversion.lock"),
    }
}

fn reject_existing_conversion_artifacts(paths: &ConversionPaths) -> Result<(), String> {
    for path in [
        &paths.output,
        &paths.partial_output,
        &paths.manifest,
        &paths.stdout,
        &paths.stderr,
    ] {
        reject_existing_conversion_artifact(path)?;
    }
    Ok(())
}

fn create_conversion_lock(lock_path: &Path, _stem: &str) -> Result<(), String> {
    create_new_file(lock_path).map_err(|error| {
        if error.kind() == io::ErrorKind::AlreadyExists {
            format!(
                "another conversion is already in progress or left a stale lock '{}'; use a clean work directory or remove the stale lock after verifying it is not active",
                lock_path.display()
            )
        } else {
            format!(
                "failed to create conversion lock '{}': {error}",
                lock_path.display()
            )
        }
    })?;
    Ok(())
}

fn verify_publication_support(paths: &ConversionPaths, stem: &str) -> Result<(), String> {
    let probe_source = paths.lock.with_file_name(format!(
        ".{stem}.{}.publish-probe-source",
        std::process::id()
    ));
    let probe_target = paths.lock.with_file_name(format!(
        ".{stem}.{}.publish-probe-target",
        std::process::id()
    ));
    if let Err(error) = create_new_file(&probe_source) {
        return Err(format!(
            "failed to create publication capability probe '{}': {error}",
            probe_source.display()
        ));
    }
    match move_file_no_replace(&probe_source, &probe_target) {
        Ok(()) => match fs::remove_file(&probe_target) {
            Ok(()) => Ok(()),
            Err(error) => Err(format!(
                "failed to remove publication capability probe '{}': {error}",
                probe_target.display()
            )),
        },
        Err(error) => {
            let _ = fs::remove_file(&probe_source);
            let _ = fs::remove_file(&probe_target);
            Err(format!(
                "work directory '{}' does not support the no-clobber publication required for atomic conversion output: {error}",
                paths
                    .lock
                    .parent()
                    .map_or_else(|| paths.lock.display(), Path::display)
            ))
        }
    }
}

fn create_conversion_logs(paths: &ConversionPaths) -> Result<(), String> {
    if let Err(error) = create_new_file(&paths.stdout) {
        return Err(format!(
            "failed to create conversion stdout log '{}': {error}",
            paths.stdout.display()
        ));
    }
    if let Err(error) = create_new_file(&paths.stderr) {
        let _ = fs::remove_file(&paths.stdout);
        return Err(format!(
            "failed to create conversion stderr log '{}': {error}",
            paths.stderr.display()
        ));
    }
    Ok(())
}

fn reject_existing_conversion_artifact(path: &Path) -> Result<(), String> {
    let exists = artifact_entry_exists(path).map_err(|error| {
        format!(
            "failed to inspect conversion artifact '{}': {error}",
            path.display()
        )
    })?;
    if exists {
        return Err(format!(
            "conversion artifact '{}' already exists; use a clean work directory",
            path.display()
        ));
    }
    Ok(())
}

#[derive(Default)]
struct ConversionAssessment {
    success: bool,
    elapsed_ms: u64,
    reported_revision: Option<String>,
    failure_kind: Option<String>,
    message: Option<String>,
    exit_code: Option<i32>,
    timed_out: bool,
}

impl ConversionAssessment {
    fn fail(&mut self, kind: &str, message: String) {
        self.failure_kind = Some(kind.to_owned());
        self.message = Some(message);
    }
}

fn probe_backend_revision(
    prepared: &PreparedConversion,
    options: &ConvertOptions,
) -> ConversionAssessment {
    let mut assessment = ConversionAssessment::default();
    let args = [OsString::from("--version")];
    let outcome = run_backend_process(
        &prepared.backend_path,
        &args,
        Duration::from_secs(options.version_timeout_seconds),
        BackendLogPaths {
            stdout: &prepared.stdout_path,
            stderr: &prepared.stderr_path,
        },
    );
    assess_backend_outcome(
        BackendOutcomeAssessment::new(
            outcome,
            VERSION_BACKEND_OUTCOME_LABELS,
            options.version_timeout_seconds,
        ),
        &mut assessment,
        |status, assessment| {
            if status.success() {
                assess_successful_version_probe(prepared, options, assessment);
            } else {
                assess_failed_version_status(prepared, status, assessment);
            }
        },
    );
    assessment
}

#[derive(Clone, Copy)]
struct BackendOutcomeLabels {
    process_description: &'static str,
    timeout_kind: &'static str,
    spawn_kind: &'static str,
    wait_kind: &'static str,
}

const VERSION_BACKEND_OUTCOME_LABELS: BackendOutcomeLabels = BackendOutcomeLabels {
    process_description: "backend --version",
    timeout_kind: "backend_version_timeout",
    spawn_kind: "backend_version_check_failed",
    wait_kind: "backend_version_check_failed",
};

const CONVERSION_BACKEND_OUTCOME_LABELS: BackendOutcomeLabels = BackendOutcomeLabels {
    process_description: "backend conversion process",
    timeout_kind: "backend_conversion_timeout",
    spawn_kind: "backend_spawn_failed",
    wait_kind: "backend_wait_failed",
};

struct BackendOutcomeAssessment {
    outcome: Result<ProcessCaptureOutcome, String>,
    labels: BackendOutcomeLabels,
    timeout_seconds: u64,
}

impl BackendOutcomeAssessment {
    fn new(
        outcome: Result<ProcessCaptureOutcome, String>,
        labels: BackendOutcomeLabels,
        timeout_seconds: u64,
    ) -> Self {
        Self {
            outcome,
            labels,
            timeout_seconds,
        }
    }
}

fn assess_backend_outcome(
    backend_outcome: BackendOutcomeAssessment,
    assessment: &mut ConversionAssessment,
    on_completed: impl FnOnce(ExitStatus, &mut ConversionAssessment),
) {
    let BackendOutcomeAssessment {
        outcome,
        labels,
        timeout_seconds,
    } = backend_outcome;
    match outcome {
        Ok(ProcessCaptureOutcome::Completed { status }) => on_completed(status, assessment),
        Ok(ProcessCaptureOutcome::Timeout { status }) => {
            assess_probe_timeout(
                assessment,
                status,
                labels.timeout_kind,
                format!(
                    "{} exceeded the {} second timeout and was terminated",
                    labels.process_description, timeout_seconds
                ),
            );
        }
        Ok(ProcessCaptureOutcome::SpawnFailed { error }) => {
            assessment.fail(
                labels.spawn_kind,
                format!("failed to launch {}: {error}", labels.process_description),
            );
        }
        Ok(ProcessCaptureOutcome::WaitFailed { error }) => {
            assessment.fail(
                labels.wait_kind,
                format!(
                    "failed while waiting for {}: {error}",
                    labels.process_description
                ),
            );
        }
        Err(error) => {
            assessment.fail("backend_log_open_failed", error);
        }
    }
}

fn assess_failed_version_status(
    prepared: &PreparedConversion,
    status: ExitStatus,
    assessment: &mut ConversionAssessment,
) {
    let stderr_prefix = read_log_prefix(&prepared.stderr_path).unwrap_or_default();
    assessment.fail(
        "backend_version_check_failed",
        format!(
            "backend --version exited with code {}: {}",
            status
                .code()
                .map_or_else(|| "unknown".to_owned(), |code| code.to_string()),
            summarize_output(&stderr_prefix, "no stderr output")
        ),
    );
}

fn assess_probe_timeout(
    assessment: &mut ConversionAssessment,
    status: Option<ExitStatus>,
    failure_kind: &str,
    message: String,
) {
    assessment.exit_code = status.and_then(|status| status.code());
    assessment.timed_out = true;
    assessment.fail(failure_kind, message);
}

fn assess_successful_version_probe(
    prepared: &PreparedConversion,
    options: &ConvertOptions,
    assessment: &mut ConversionAssessment,
) {
    let stdout_prefix = match read_log_bytes(&prepared.stdout_path, VERSION_OUTPUT_MAX_BYTES + 1) {
        Ok(bytes) => bytes,
        Err(error) => {
            assessment.fail(
                "backend_log_read_failed",
                format!("failed to read backend version stdout log: {error}"),
            );
            return;
        }
    };
    if stdout_prefix.len() as u64 > VERSION_OUTPUT_MAX_BYTES {
        assessment.fail(
            "backend_version_unrecognized",
            format!(
                "backend --version output exceeded the {VERSION_OUTPUT_MAX_BYTES} byte parse limit and cannot be treated as complete"
            ),
        );
        return;
    }
    assess_version_revision(&stdout_prefix, options, assessment);
}

fn assess_version_revision(
    stdout: &[u8],
    options: &ConvertOptions,
    assessment: &mut ConversionAssessment,
) {
    match parse_version_output(stdout) {
        Some(reported) if revision_matches(&options.backend_revision, &reported) => {
            assessment.reported_revision = Some(reported);
        }
        Some(reported) => {
            assessment.reported_revision = Some(reported.clone());
            assessment.fail(
                "backend_revision_mismatch",
                format!(
                    "backend revision '{reported}' does not match expected pin '{}'",
                    options.backend_revision
                ),
            );
        }
        None => {
            assessment.fail(
                "backend_version_unrecognized",
                "backend --version output did not have the expected 'relinker <revision>' form"
                    .to_owned(),
            );
        }
    }
}

fn run_backend_conversion(
    prepared: &PreparedConversion,
    options: &ConvertOptions,
    assessment: &mut ConversionAssessment,
) {
    let outcome = run_backend_process(
        &prepared.backend_path,
        &prepared.conversion_args,
        Duration::from_secs(options.conversion_timeout_seconds),
        BackendLogPaths {
            stdout: &prepared.stdout_path,
            stderr: &prepared.stderr_path,
        },
    );
    assess_backend_outcome(
        BackendOutcomeAssessment::new(
            outcome,
            CONVERSION_BACKEND_OUTCOME_LABELS,
            options.conversion_timeout_seconds,
        ),
        assessment,
        |status, assessment| assess_completed_conversion(prepared, status, assessment),
    );
}

fn assess_completed_conversion(
    prepared: &PreparedConversion,
    status: ExitStatus,
    assessment: &mut ConversionAssessment,
) {
    assessment.exit_code = status.code();
    if status.success() {
        return;
    }
    let stderr_prefix = read_log_prefix(&prepared.stderr_path).unwrap_or_default();
    assessment.fail(
        "backend_exit_nonzero",
        format!(
            "backend exited with code {}: {}",
            assessment
                .exit_code
                .map_or_else(|| "unknown".to_owned(), |code| code.to_string()),
            summarize_output(&stderr_prefix, "no stderr output")
        ),
    );
}

struct BackendLogPaths<'a> {
    stdout: &'a Path,
    stderr: &'a Path,
}

fn run_backend_process(
    program: &Path,
    args: &[OsString],
    timeout: Duration,
    logs: BackendLogPaths<'_>,
) -> Result<ProcessCaptureOutcome, String> {
    let stdout_log = fs::File::create(logs.stdout).map_err(|error| {
        format!(
            "failed to open conversion stdout log '{}' for streaming: {error}",
            logs.stdout.display()
        )
    })?;
    let stderr_log = fs::File::create(logs.stderr).map_err(|error| {
        format!(
            "failed to open conversion stderr log '{}' for streaming: {error}",
            logs.stderr.display()
        )
    })?;
    Ok(run_process_capture(ProcessCaptureConfig {
        program,
        args,
        timeout,
        stdout_log,
        stderr_log,
    }))
}

#[cfg(windows)]
fn move_file_no_replace(source: &Path, target: &Path) -> io::Result<()> {
    use windows::Win32::Storage::FileSystem::{MOVE_FILE_FLAGS, MoveFileExW};
    use windows::core::HSTRING;

    let source = HSTRING::from(source);
    let target = HSTRING::from(target);
    // SAFETY: both paths are owned UTF-16 strings that remain alive for the call, and
    // omitting MOVEFILE_REPLACE_EXISTING makes the operation fail instead of clobbering.
    // MoveFileExW is the Windows primitive with atomic no-replace move semantics; the owned
    // path strings remain alive for the call.
    // nosemgrep: unsafe-usage
    unsafe { MoveFileExW(&source, &target, MOVE_FILE_FLAGS(0)) }
        .map_err(|error| io::Error::other(error.to_string()))
}

#[cfg(not(windows))]
fn move_file_no_replace(source: &Path, target: &Path) -> io::Result<()> {
    fs::hard_link(source, target)?;
    if let Err(error) = fs::remove_file(source) {
        let _ = fs::remove_file(target);
        return Err(error);
    }
    Ok(())
}

fn read_log_prefix(path: &Path) -> io::Result<Vec<u8>> {
    read_log_bytes(path, LOG_DIAGNOSTIC_PREFIX_BYTES)
}

fn read_log_bytes(path: &Path, limit: u64) -> io::Result<Vec<u8>> {
    let mut contents = Vec::new();
    fs::File::open(path)?
        .take(limit)
        .read_to_end(&mut contents)?;
    Ok(contents)
}

fn verify_conversion_inputs(prepared: &PreparedConversion, assessment: &mut ConversionAssessment) {
    let current_input_hash = match sha256_file(&prepared.input_path) {
        Ok(hash) => hash,
        Err(error) => {
            assessment.fail(
                "input_rehash_failed",
                format!("failed to rehash input after conversion: {error}"),
            );
            return;
        }
    };
    let current_backend_hash = match sha256_file(&prepared.backend_path) {
        Ok(hash) => hash,
        Err(error) => {
            assessment.fail(
                "backend_rehash_failed",
                format!("failed to rehash backend after conversion: {error}"),
            );
            return;
        }
    };
    if current_input_hash != prepared.input_hash {
        assessment.fail(
            "input_changed",
            "input file changed while conversion was running".to_owned(),
        );
        return;
    }
    if current_backend_hash != prepared.backend_hash {
        assessment.fail(
            "backend_changed",
            "backend executable changed while conversion was running".to_owned(),
        );
        return;
    }
    for module in &prepared.modules {
        match sha256_file(&module.input_path) {
            Ok(hash) if hash == module.input_hash => {}
            Ok(_) => {
                assessment.fail(
                    "module_input_changed",
                    format!(
                        "module input '{}' changed while conversion was running",
                        module.input_path.display()
                    ),
                );
                return;
            }
            Err(error) => {
                assessment.fail(
                    "module_input_rehash_failed",
                    format!(
                        "failed to rehash module input '{}' after conversion: {error}",
                        module.input_path.display()
                    ),
                );
                return;
            }
        }
    }
    verify_module_snapshot(prepared, assessment);
}

fn verify_module_snapshot(prepared: &PreparedConversion, assessment: &mut ConversionAssessment) {
    let current = match discover_module_inputs(&prepared.input_path, &prepared.work_dir_path) {
        Ok(modules) => modules,
        Err(error) => {
            assessment.fail(
                "module_input_rescan_failed",
                format!("failed to re-scan module inputs after conversion: {error}"),
            );
            return;
        }
    };
    if !same_module_snapshot(&prepared.modules, &current) {
        assessment.fail(
            "module_input_set_changed",
            "module input set changed while conversion was running".to_owned(),
        );
    }
}

fn same_module_snapshot(before: &[PreparedModule], after: &[PreparedModule]) -> bool {
    before.len() == after.len()
        && before.iter().zip(after).all(|(before, after)| {
            before.input_path == after.input_path
                && before.source_directory == after.source_directory
                && before.input_hash == after.input_hash
                && before.input_size_bytes == after.input_size_bytes
                && before.output_required == after.output_required
        })
}

fn assess_module_outputs(
    prepared: &PreparedConversion,
    assessment: &mut ConversionAssessment,
) -> HashMap<PathBuf, ArtifactInspection> {
    let mut inspections = HashMap::new();
    for module in prepared
        .modules
        .iter()
        .filter(|module| module.output_required)
    {
        let inspection = inspect_artifact(&module.output_path);
        if let Some((failure_kind, message)) = module_output_problem(module, &inspection) {
            assessment.fail(failure_kind, message);
            return inspections;
        }
        inspections.insert(module.output_path.clone(), inspection);
    }
    assess_unexpected_module_output(prepared, assessment);
    inspections
}

fn module_output_problem(
    module: &PreparedModule,
    inspection: &ArtifactInspection,
) -> Option<(&'static str, String)> {
    match inspection.provenance.size_bytes {
        Some(0) => Some((
            "module_output_empty",
            format!(
                "backend exited successfully but produced an empty converted module '{}'",
                module.output_path.display()
            ),
        )),
        Some(_) if inspection.provenance.sha256.is_none() => Some((
            "module_output_hash_failed",
            inspection.hash_error.clone().unwrap_or_else(|| {
                format!(
                    "backend exited successfully but converted module '{}' could not be hashed",
                    module.output_path.display()
                )
            }),
        )),
        Some(_) => None,
        None => Some((
            "module_output_missing",
            format!(
                "backend exited successfully but did not produce converted module '{}'",
                module.output_path.display()
            ),
        )),
    }
}

fn assess_unexpected_module_output(
    prepared: &PreparedConversion,
    assessment: &mut ConversionAssessment,
) {
    match unexpected_module_output(prepared) {
        Ok(Some(output_path)) => assessment.fail(
            "unexpected_module_output",
            format!(
                "backend produced converted module '{}' without a corresponding recorded module input",
                output_path.display()
            ),
        ),
        Ok(None) => {}
        Err(error) => assessment.fail(
            "module_output_scan_failed",
            format!("failed to scan converted module outputs after conversion: {error}"),
        ),
    }
}

fn unexpected_module_output(prepared: &PreparedConversion) -> Result<Option<PathBuf>, String> {
    let expected_outputs: HashSet<PathBuf> = prepared
        .modules
        .iter()
        .filter(|module| module.output_required)
        .map(|module| module.output_path.clone())
        .collect();
    for output_path in module_output_files(&prepared.work_dir_path)? {
        if !expected_outputs.contains(&output_path) {
            return Ok(Some(output_path));
        }
    }
    Ok(None)
}

fn assess_output_artifact(
    output_inspection: &ArtifactInspection,
    assessment: &mut ConversionAssessment,
) {
    match output_inspection.provenance.size_bytes {
        Some(0) => {
            assessment.fail(
                "output_empty",
                "backend exited successfully but produced an empty output".to_owned(),
            );
        }
        Some(_) if output_inspection.provenance.sha256.is_none() => {
            assessment.fail(
                "output_hash_failed",
                output_inspection.hash_error.clone().unwrap_or_else(|| {
                    "backend exited successfully but its output could not be hashed".to_owned()
                }),
            );
        }
        Some(_) => {}
        None => {
            assessment.fail(
                "output_missing",
                "backend exited successfully but did not produce the expected output".to_owned(),
            );
        }
    }
}

fn publish_output_artifact(
    prepared: &PreparedConversion,
    partial_inspection: &ArtifactInspection,
    assessment: &mut ConversionAssessment,
) {
    if let Err(error) = reject_existing_conversion_artifact(&prepared.output_path) {
        assessment.fail("output_publish_failed", error);
        return;
    }
    if let Err(error) = move_file_no_replace(&prepared.partial_output_path, &prepared.output_path) {
        assessment.fail(
            "output_publish_failed",
            format!(
                "failed to publish converted artifact '{}' without replacing an existing artifact: {error}",
                prepared.output_path.display()
            ),
        );
        return;
    }

    let final_inspection = inspect_artifact(&prepared.output_path);
    let matches_partial = final_inspection.provenance.sha256
        == partial_inspection.provenance.sha256
        && final_inspection.provenance.size_bytes == partial_inspection.provenance.size_bytes;
    if !matches_partial {
        let _ = fs::remove_file(&prepared.output_path);
        assessment.fail(
            "output_publish_failed",
            "published artifact did not match the validated temporary artifact; final artifact was removed"
                .to_owned(),
        );
    }
}

struct ConversionArtifactEvidence {
    output: ArtifactInspection,
    modules: HashMap<PathBuf, ArtifactInspection>,
}

fn build_conversion_manifest(
    options: &ConvertOptions,
    prepared: &PreparedConversion,
    assessment: &ConversionAssessment,
    artifact_evidence: ConversionArtifactEvidence,
) -> ConversionManifest {
    let ConversionArtifactEvidence {
        output: output_inspection,
        modules: module_output_inspections,
    } = artifact_evidence;
    ConversionManifest {
        schema_version: 3,
        generated_at_unix_seconds: unix_seconds(),
        lucia_version: env!("CARGO_PKG_VERSION"),
        backend: backend_provenance(options, prepared, assessment),
        input: input_provenance(prepared),
        modules: module_provenances(prepared, &module_output_inspections),
        output: output_inspection.provenance,
        command: command_provenance(prepared),
        timeouts: timeout_provenance(options),
        logs: log_provenance(prepared),
        publication: publication_provenance(prepared),
        result: result_provenance(assessment),
    }
}

fn backend_provenance(
    options: &ConvertOptions,
    prepared: &PreparedConversion,
    assessment: &ConversionAssessment,
) -> BackendProvenance {
    BackendProvenance {
        kind: "anyps5-relinker",
        expected_revision: options.backend_revision.clone(),
        reported_revision: assessment.reported_revision.clone(),
        executable_path: prepared.backend_path.to_string_lossy().into_owned(),
        executable_sha256: Some(prepared.backend_hash.clone()),
        stub: options.stub_backend,
    }
}

fn artifact_provenance(
    path: &Path,
    sha256: Option<String>,
    size_bytes: Option<u64>,
) -> ArtifactProvenance {
    ArtifactProvenance {
        path: path.to_string_lossy().into_owned(),
        sha256,
        size_bytes,
    }
}

fn input_provenance(prepared: &PreparedConversion) -> ArtifactProvenance {
    artifact_provenance(
        &prepared.input_path,
        Some(prepared.input_hash.clone()),
        Some(prepared.input_size_bytes),
    )
}

fn module_provenances(
    prepared: &PreparedConversion,
    inspections: &HashMap<PathBuf, ArtifactInspection>,
) -> Vec<ModuleProvenance> {
    prepared
        .modules
        .iter()
        .map(|module| module_provenance(module, inspections))
        .collect()
}

fn command_provenance(prepared: &PreparedConversion) -> CommandProvenance {
    CommandProvenance {
        program: prepared.backend_path.to_string_lossy().into_owned(),
        args: prepared
            .conversion_args
            .iter()
            .map(|argument| argument.to_string_lossy().into_owned())
            .collect(),
        uses_shell: false,
    }
}

fn timeout_provenance(options: &ConvertOptions) -> TimeoutProvenance {
    TimeoutProvenance {
        version_seconds: options.version_timeout_seconds,
        conversion_seconds: options.conversion_timeout_seconds,
    }
}

fn log_provenance(prepared: &PreparedConversion) -> LogProvenance {
    LogProvenance {
        stdout_path: prepared.stdout_path.to_string_lossy().into_owned(),
        stderr_path: prepared.stderr_path.to_string_lossy().into_owned(),
        capture: "streamed",
        diagnostic_prefix_bytes: LOG_DIAGNOSTIC_PREFIX_BYTES,
    }
}

fn publication_provenance(prepared: &PreparedConversion) -> PublicationProvenance {
    PublicationProvenance {
        temporary_path: prepared.partial_output_path.to_string_lossy().into_owned(),
        mode: "atomic_no_clobber_fail_closed",
    }
}

fn result_provenance(assessment: &ConversionAssessment) -> ResultProvenance {
    ResultProvenance {
        status: if assessment.success {
            "success"
        } else {
            "failure"
        },
        failure_kind: assessment.failure_kind.clone(),
        exit_code: assessment.exit_code,
        timed_out: assessment.timed_out,
        elapsed_ms: assessment.elapsed_ms,
        message: assessment.message.clone(),
    }
}

fn module_provenance(
    module: &PreparedModule,
    inspections: &HashMap<PathBuf, ArtifactInspection>,
) -> ModuleProvenance {
    ModuleProvenance {
        input: artifact_provenance(
            &module.input_path,
            Some(module.input_hash.clone()),
            Some(module.input_size_bytes),
        ),
        source_directory: module.source_directory.clone(),
        output: module_output_provenance(module, inspections),
    }
}

fn module_output_provenance(
    module: &PreparedModule,
    inspections: &HashMap<PathBuf, ArtifactInspection>,
) -> ArtifactProvenance {
    inspections
        .get(&module.output_path)
        .map(|inspection| inspection.provenance.clone())
        .unwrap_or_else(|| artifact_provenance(&module.output_path, None, None))
}

fn write_manifest_json(path: &Path, manifest: &ConversionManifest) -> Result<(), String> {
    let manifest_json = serde_json::to_string_pretty(manifest)
        .map_err(|error| format!("failed to serialize conversion manifest: {error}"))?;
    write_new_file(path, format!("{manifest_json}\n").as_bytes())
        .map_err(|error| format!("failed to write conversion manifest: {error}"))
}

fn prepare_backend_path(backend: &Path) -> Result<PathBuf, String> {
    let metadata = fs::metadata(backend).map_err(|error| {
        if error.kind() == std::io::ErrorKind::NotFound {
            format!("backend executable '{}' does not exist", backend.display())
        } else {
            format!(
                "failed to inspect backend executable '{}': {error}",
                backend.display()
            )
        }
    })?;
    if !metadata.is_file() {
        return Err(format!(
            "backend executable '{}' is not a regular file",
            backend.display()
        ));
    }
    std::path::absolute(backend).map_err(|error| {
        format!(
            "failed to resolve backend executable '{}': {error}",
            backend.display()
        )
    })
}

#[derive(Clone)]
struct ArtifactInspection {
    provenance: ArtifactProvenance,
    hash_error: Option<String>,
}

fn inspect_artifact(path: &Path) -> ArtifactInspection {
    let metadata = fs::symlink_metadata(path)
        .ok()
        .filter(|metadata| metadata.file_type().is_file());
    let mut hash_error = None;
    let sha256 = if metadata.as_ref().is_some_and(|metadata| metadata.len() > 0) {
        match sha256_file(path) {
            Ok(hash) => Some(hash),
            Err(error) => {
                hash_error = Some(format!(
                    "backend exited successfully but its output could not be hashed: {error}"
                ));
                None
            }
        }
    } else {
        None
    };
    ArtifactInspection {
        provenance: ArtifactProvenance {
            path: path.to_string_lossy().into_owned(),
            sha256,
            size_bytes: metadata.map(|metadata| metadata.len()),
        },
        hash_error,
    }
}

fn validate_backend_revision(revision: &str) -> Result<(), String> {
    if (7..=40).contains(&revision.len()) && revision.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        Ok(())
    } else {
        Err(
            "--backend-revision must be an immutable hexadecimal commit revision (7-40 characters)"
                .to_owned(),
        )
    }
}

fn parse_version_output(stdout: &[u8]) -> Option<String> {
    let stdout = String::from_utf8_lossy(stdout);
    let mut parts = stdout.split_whitespace();
    if parts.next()? != "relinker" {
        return None;
    }
    let revision = parts.next()?.to_owned();
    if parts.next().is_some() || revision.is_empty() {
        return None;
    }
    Some(revision)
}

fn revision_matches(expected: &str, reported: &str) -> bool {
    let expected = expected.trim();
    let reported = reported.trim();
    if expected.eq_ignore_ascii_case(reported) {
        return true;
    }
    if !is_hex_revision(expected) || !is_hex_revision(reported) {
        return false;
    }
    let (long, short) = if expected.len() >= reported.len() {
        (expected, reported)
    } else {
        (reported, expected)
    };
    short.len() >= 7
        && long
            .get(..short.len())
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case(short))
}

fn is_hex_revision(value: &str) -> bool {
    !value.is_empty() && value.chars().all(|character| character.is_ascii_hexdigit())
}

#[cfg(test)]
mod tests {
    use super::{parse_version_output, revision_matches};

    #[test]
    fn parses_relinker_version() {
        assert_eq!(
            parse_version_output(b"relinker 62bd7dd\n"),
            Some("62bd7dd".to_owned())
        );
        assert_eq!(parse_version_output(b"other 62bd7dd\n"), None);
    }

    #[test]
    fn matches_exact_and_commit_prefix_revisions() {
        assert!(revision_matches("v0.1.5", "v0.1.5"));
        assert!(revision_matches(
            "62bd7dd61e2b8a7a59262c4c145edff549bae5b9",
            "62bd7dd"
        ));
        assert!(revision_matches(
            "62bd7dd",
            "62bd7dd61e2b8a7a59262c4c145edff549bae5b9"
        ));
        assert!(revision_matches(
            "62BD7DD61E2B8A7A59262C4C145EDFF549BAE5B9",
            "62bd7dd"
        ));
        assert!(!revision_matches("v0.1.5", "62bd7dd"));
        assert!(!revision_matches("62b", "62bd7dd"));
    }
}
