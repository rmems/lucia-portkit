// SPDX-License-Identifier: Apache-2.0

use crate::evidence::{
    artifact_entry_exists, artifact_stem, elapsed_millis, sha256_file, summarize_output,
    unix_seconds, write_new_file,
};
use crate::validate::validate_paths;
use serde::Serialize;
use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Instant;

#[derive(Debug)]
pub struct ConvertOptions {
    pub input: PathBuf,
    pub work_dir: PathBuf,
    pub backend: PathBuf,
    pub backend_revision: String,
    pub stub_backend: bool,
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
    output: ArtifactProvenance,
    command: CommandProvenance,
    logs: LogProvenance,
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
}

#[derive(Serialize)]
struct LogProvenance {
    stdout_path: String,
    stderr_path: String,
}

#[derive(Serialize)]
struct ResultProvenance {
    status: &'static str,
    failure_kind: Option<String>,
    exit_code: Option<i32>,
    elapsed_ms: u64,
    message: Option<String>,
}

pub fn convert(options: &ConvertOptions) -> Result<ConversionOutcome, String> {
    validate_backend_revision(&options.backend_revision)?;
    let prepared = prepare_conversion(options)?;
    let started = Instant::now();

    let mut assessment = probe_backend_revision(&prepared.backend_path, &options.backend_revision);
    if assessment.failure_kind.is_none() {
        run_backend_conversion(&prepared, &mut assessment);
    }
    if assessment.failure_kind.is_none() {
        verify_conversion_inputs(&prepared, &mut assessment);
    }

    write_new_file(&prepared.stdout_path, &assessment.stdout_bytes)
        .map_err(|error| format!("failed to write conversion stdout log: {error}"))?;
    write_new_file(&prepared.stderr_path, &assessment.stderr_bytes)
        .map_err(|error| format!("failed to write conversion stderr log: {error}"))?;

    let output_inspection = inspect_artifact(&prepared.output_path);
    if assessment.failure_kind.is_none() {
        assess_output_artifact(&output_inspection, &mut assessment);
    }

    assessment.elapsed_ms = elapsed_millis(started.elapsed());
    assessment.success = assessment.failure_kind.is_none();
    let success = assessment.success;
    let manifest = build_conversion_manifest(options, &prepared, &assessment, output_inspection);
    write_manifest_json(&prepared.manifest_path, &manifest)?;

    Ok(ConversionOutcome {
        success,
        output_path: prepared.output_path,
        manifest_path: prepared.manifest_path,
        failure_kind: assessment.failure_kind,
        message: assessment.message,
    })
}

struct PreparedConversion {
    input_path: PathBuf,
    input_size_bytes: u64,
    backend_path: PathBuf,
    output_path: PathBuf,
    manifest_path: PathBuf,
    stdout_path: PathBuf,
    stderr_path: PathBuf,
    input_hash: String,
    backend_hash: String,
    conversion_args: Vec<OsString>,
}

fn prepare_conversion(options: &ConvertOptions) -> Result<PreparedConversion, String> {
    let validated = validate_paths(&options.input, &options.work_dir)
        .map_err(|error| format!("validation error: {error}"))?;
    let backend_path = prepare_backend_path(&options.backend)?;
    let stem = artifact_stem(&validated.input_path, "input");
    let output_path = validated
        .work_dir_path
        .join(format!("{stem}.converted.exe"));
    let manifest_path = validated
        .work_dir_path
        .join(format!("{stem}.conversion-manifest.json"));
    let stdout_path = validated
        .work_dir_path
        .join(format!("{stem}.conversion.stdout.txt"));
    let stderr_path = validated
        .work_dir_path
        .join(format!("{stem}.conversion.stderr.txt"));

    for path in [&output_path, &manifest_path, &stdout_path, &stderr_path] {
        reject_existing_conversion_artifact(path)?;
    }

    let input_hash = sha256_file(&validated.input_path)
        .map_err(|error| format!("failed to hash input: {error}"))?;
    let backend_hash = sha256_file(&backend_path)
        .map_err(|error| format!("failed to hash backend executable: {error}"))?;
    let conversion_args = vec![
        OsString::from("--windows"),
        OsString::from("--skip-sce-module"),
        OsString::from("--no-patches"),
        validated.input_path.clone().into_os_string(),
        output_path.clone().into_os_string(),
    ];

    Ok(PreparedConversion {
        input_path: validated.input_path,
        input_size_bytes: validated.input_size_bytes,
        backend_path,
        output_path,
        manifest_path,
        stdout_path,
        stderr_path,
        input_hash,
        backend_hash,
        conversion_args,
    })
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
    stdout_bytes: Vec<u8>,
    stderr_bytes: Vec<u8>,
}

impl ConversionAssessment {
    fn fail(&mut self, kind: &str, message: String) {
        self.failure_kind = Some(kind.to_owned());
        self.message = Some(message);
    }

    fn capture_version_output(&mut self, output: &std::process::Output) {
        self.stdout_bytes = output.stdout.clone();
        self.stderr_bytes = output.stderr.clone();
    }
}

fn probe_backend_revision(backend_path: &Path, expected_revision: &str) -> ConversionAssessment {
    let mut assessment = ConversionAssessment::default();
    match Command::new(backend_path).arg("--version").output() {
        Ok(version_output) if version_output.status.success() => {
            assess_successful_version_output(&version_output, expected_revision, &mut assessment);
        }
        Ok(version_output) => {
            assessment.capture_version_output(&version_output);
            assessment.fail(
                "backend_version_check_failed",
                format!(
                    "backend --version exited with code {}: {}",
                    version_output
                        .status
                        .code()
                        .map_or_else(|| "unknown".to_owned(), |code| code.to_string()),
                    summarize_output(&version_output.stderr, "no stderr output")
                ),
            );
        }
        Err(error) => {
            assessment.fail(
                "backend_version_check_failed",
                format!("failed to launch backend --version: {error}"),
            );
        }
    }
    assessment
}

fn assess_successful_version_output(
    version_output: &std::process::Output,
    expected_revision: &str,
    assessment: &mut ConversionAssessment,
) {
    match parse_version_output(&version_output.stdout) {
        Some(reported) if revision_matches(expected_revision, &reported) => {
            assessment.reported_revision = Some(reported);
        }
        Some(reported) => {
            assessment.capture_version_output(version_output);
            assessment.reported_revision = Some(reported.clone());
            assessment.fail(
                "backend_revision_mismatch",
                format!(
                    "backend revision '{reported}' does not match expected pin '{expected_revision}'"
                ),
            );
        }
        None => {
            assessment.capture_version_output(version_output);
            assessment.fail(
                "backend_version_unrecognized",
                "backend --version output did not have the expected 'relinker <revision>' form"
                    .to_owned(),
            );
        }
    }
}

fn run_backend_conversion(prepared: &PreparedConversion, assessment: &mut ConversionAssessment) {
    match Command::new(&prepared.backend_path)
        .args(&prepared.conversion_args)
        .output()
    {
        Ok(process_output) => {
            assessment.exit_code = process_output.status.code();
            assessment.stdout_bytes = process_output.stdout;
            assessment.stderr_bytes = process_output.stderr;
            if !process_output.status.success() {
                assessment.fail(
                    "backend_exit_nonzero",
                    format!(
                        "backend exited with code {}: {}",
                        assessment
                            .exit_code
                            .map_or_else(|| "unknown".to_owned(), |code| code.to_string()),
                        summarize_output(&assessment.stderr_bytes, "no stderr output")
                    ),
                );
            }
        }
        Err(error) => {
            assessment.fail(
                "backend_spawn_failed",
                format!("failed to launch backend conversion process: {error}"),
            );
        }
    }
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
    } else if current_backend_hash != prepared.backend_hash {
        assessment.fail(
            "backend_changed",
            "backend executable changed while conversion was running".to_owned(),
        );
    }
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

fn build_conversion_manifest(
    options: &ConvertOptions,
    prepared: &PreparedConversion,
    assessment: &ConversionAssessment,
    output_inspection: ArtifactInspection,
) -> ConversionManifest {
    ConversionManifest {
        schema_version: 1,
        generated_at_unix_seconds: unix_seconds(),
        lucia_version: env!("CARGO_PKG_VERSION"),
        backend: BackendProvenance {
            kind: "anyps5-relinker",
            expected_revision: options.backend_revision.clone(),
            reported_revision: assessment.reported_revision.clone(),
            executable_path: prepared.backend_path.to_string_lossy().into_owned(),
            executable_sha256: Some(prepared.backend_hash.clone()),
            stub: options.stub_backend,
        },
        input: ArtifactProvenance {
            path: prepared.input_path.to_string_lossy().into_owned(),
            sha256: Some(prepared.input_hash.clone()),
            size_bytes: Some(prepared.input_size_bytes),
        },
        output: output_inspection.provenance,
        command: CommandProvenance {
            program: prepared.backend_path.to_string_lossy().into_owned(),
            args: prepared
                .conversion_args
                .iter()
                .map(|argument| argument.to_string_lossy().into_owned())
                .collect(),
            uses_shell: false,
        },
        logs: LogProvenance {
            stdout_path: prepared.stdout_path.to_string_lossy().into_owned(),
            stderr_path: prepared.stderr_path.to_string_lossy().into_owned(),
        },
        result: ResultProvenance {
            status: if assessment.success {
                "success"
            } else {
                "failure"
            },
            failure_kind: assessment.failure_kind.clone(),
            exit_code: assessment.exit_code,
            elapsed_ms: assessment.elapsed_ms,
            message: assessment.message.clone(),
        },
    }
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
