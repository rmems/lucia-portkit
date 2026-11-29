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
    let validated = validate_paths(&options.input, &options.work_dir)
        .map_err(|error| format!("validation error: {error}"))?;
    let backend_path = prepare_backend_path(&options.backend)?;
    let output_path = validated.work_dir_path.join(format!(
        "{}.converted.exe",
        artifact_stem(&validated.input_path, "input")
    ));
    let manifest_path = validated.work_dir_path.join(format!(
        "{}.conversion-manifest.json",
        artifact_stem(&validated.input_path, "input")
    ));
    let stdout_path = validated.work_dir_path.join(format!(
        "{}.conversion.stdout.txt",
        artifact_stem(&validated.input_path, "input")
    ));
    let stderr_path = validated.work_dir_path.join(format!(
        "{}.conversion.stderr.txt",
        artifact_stem(&validated.input_path, "input")
    ));

    for path in [&output_path, &manifest_path, &stdout_path, &stderr_path] {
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

    let mut reported_revision = None;
    let mut failure_kind = None;
    let mut message = None;
    let mut exit_code = None;
    let mut stdout_bytes = Vec::new();
    let mut stderr_bytes = Vec::new();
    let started = Instant::now();

    match Command::new(&backend_path).arg("--version").output() {
        Ok(version_output) if version_output.status.success() => {
            match parse_version_output(&version_output.stdout) {
                Some(reported) if revision_matches(&options.backend_revision, &reported) => {
                    reported_revision = Some(reported);
                }
                Some(reported) => {
                    stdout_bytes = version_output.stdout.clone();
                    stderr_bytes = version_output.stderr.clone();
                    reported_revision = Some(reported.clone());
                    failure_kind = Some("backend_revision_mismatch".to_owned());
                    message = Some(format!(
                        "backend revision '{reported}' does not match expected pin '{}'",
                        options.backend_revision
                    ));
                }
                None => {
                    stdout_bytes = version_output.stdout.clone();
                    stderr_bytes = version_output.stderr.clone();
                    failure_kind = Some("backend_version_unrecognized".to_owned());
                    message = Some(
                        "backend --version output did not have the expected 'relinker <revision>' form"
                            .to_owned(),
                    );
                }
            }
        }
        Ok(version_output) => {
            stdout_bytes = version_output.stdout.clone();
            stderr_bytes = version_output.stderr.clone();
            failure_kind = Some("backend_version_check_failed".to_owned());
            message = Some(format!(
                "backend --version exited with code {}: {}",
                version_output
                    .status
                    .code()
                    .map_or_else(|| "unknown".to_owned(), |code| code.to_string()),
                summarize_output(&version_output.stderr, "no stderr output")
            ));
        }
        Err(error) => {
            failure_kind = Some("backend_version_check_failed".to_owned());
            message = Some(format!("failed to launch backend --version: {error}"));
        }
    }

    if failure_kind.is_none() {
        match Command::new(&backend_path).args(&conversion_args).output() {
            Ok(process_output) => {
                let status_success = process_output.status.success();
                exit_code = process_output.status.code();
                stdout_bytes = process_output.stdout;
                stderr_bytes = process_output.stderr;

                if !status_success {
                    failure_kind = Some("backend_exit_nonzero".to_owned());
                    message = Some(format!(
                        "backend exited with code {}: {}",
                        exit_code.map_or_else(|| "unknown".to_owned(), |code| code.to_string()),
                        summarize_output(&stderr_bytes, "no stderr output")
                    ));
                }
            }
            Err(error) => {
                failure_kind = Some("backend_spawn_failed".to_owned());
                message = Some(format!(
                    "failed to launch backend conversion process: {error}"
                ));
            }
        }
    }

    if failure_kind.is_none() {
        let mut rehash_failure = None;
        let current_input_hash = match sha256_file(&validated.input_path) {
            Ok(hash) => Some(hash),
            Err(error) => {
                rehash_failure = Some((
                    "input_rehash_failed",
                    format!("failed to rehash input after conversion: {error}"),
                ));
                None
            }
        };
        let current_backend_hash = match sha256_file(&backend_path) {
            Ok(hash) => Some(hash),
            Err(error) => {
                if rehash_failure.is_none() {
                    rehash_failure = Some((
                        "backend_rehash_failed",
                        format!("failed to rehash backend after conversion: {error}"),
                    ));
                }
                None
            }
        };
        if let Some((kind, rehash_message)) = rehash_failure {
            failure_kind = Some(kind.to_owned());
            message = Some(rehash_message);
        } else if current_input_hash.as_deref() != Some(input_hash.as_str()) {
            failure_kind = Some("input_changed".to_owned());
            message = Some("input file changed while conversion was running".to_owned());
        } else if current_backend_hash.as_deref() != Some(backend_hash.as_str()) {
            failure_kind = Some("backend_changed".to_owned());
            message = Some("backend executable changed while conversion was running".to_owned());
        }
    }

    let elapsed_ms = elapsed_millis(started.elapsed());

    write_new_file(&stdout_path, &stdout_bytes)
        .map_err(|error| format!("failed to write conversion stdout log: {error}"))?;
    write_new_file(&stderr_path, &stderr_bytes)
        .map_err(|error| format!("failed to write conversion stderr log: {error}"))?;

    let output_inspection = inspect_artifact(&output_path);
    if failure_kind.is_none() {
        match output_inspection.provenance.size_bytes {
            Some(0) => {
                failure_kind = Some("output_empty".to_owned());
                message =
                    Some("backend exited successfully but produced an empty output".to_owned());
            }
            Some(_) if output_inspection.provenance.sha256.is_none() => {
                failure_kind = Some("output_hash_failed".to_owned());
                message = Some(output_inspection.hash_error.clone().unwrap_or_else(|| {
                    "backend exited successfully but its output could not be hashed".to_owned()
                }));
            }
            Some(_) => {}
            None => {
                failure_kind = Some("output_missing".to_owned());
                message = Some(
                    "backend exited successfully but did not produce the expected output"
                        .to_owned(),
                );
            }
        }
    }

    let success = failure_kind.is_none();
    let result = ResultProvenance {
        status: if success { "success" } else { "failure" },
        failure_kind: failure_kind.clone(),
        exit_code,
        elapsed_ms,
        message: message.clone(),
    };
    let manifest = ConversionManifest {
        schema_version: 1,
        generated_at_unix_seconds: unix_seconds(),
        lucia_version: env!("CARGO_PKG_VERSION"),
        backend: BackendProvenance {
            kind: "anyps5-relinker",
            expected_revision: options.backend_revision.clone(),
            reported_revision,
            executable_path: backend_path.to_string_lossy().into_owned(),
            executable_sha256: Some(backend_hash),
            stub: options.stub_backend,
        },
        input: ArtifactProvenance {
            path: validated.input_path.to_string_lossy().into_owned(),
            sha256: Some(input_hash),
            size_bytes: Some(validated.input_size_bytes),
        },
        output: output_inspection.provenance,
        command: CommandProvenance {
            program: backend_path.to_string_lossy().into_owned(),
            args: conversion_args
                .iter()
                .map(|argument| argument.to_string_lossy().into_owned())
                .collect(),
            uses_shell: false,
        },
        logs: LogProvenance {
            stdout_path: stdout_path.to_string_lossy().into_owned(),
            stderr_path: stderr_path.to_string_lossy().into_owned(),
        },
        result,
    };

    let manifest_json = serde_json::to_string_pretty(&manifest)
        .map_err(|error| format!("failed to serialize conversion manifest: {error}"))?;
    write_new_file(&manifest_path, format!("{manifest_json}\n").as_bytes())
        .map_err(|error| format!("failed to write conversion manifest: {error}"))?;

    Ok(ConversionOutcome {
        success,
        output_path,
        manifest_path,
        failure_kind,
        message,
    })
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
