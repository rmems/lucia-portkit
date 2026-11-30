// SPDX-License-Identifier: Apache-2.0

use super::{
    ConversionAssessment, ConvertOptions, LOG_DIAGNOSTIC_PREFIX_BYTES, PreparedConversion,
    VERSION_OUTPUT_MAX_BYTES,
};
use crate::evidence::summarize_output;
use crate::process::{ProcessCaptureConfig, ProcessCaptureOutcome, run_process_capture};
use std::ffi::OsString;
use std::fs;
use std::io::{self, Read};
use std::path::Path;
use std::process::ExitStatus;
use std::time::Duration;

pub(super) fn probe_backend_revision(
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
    assess_failed_backend_status(
        prepared,
        status,
        assessment,
        "backend_version_check_failed",
        "backend --version",
    );
}

fn assess_failed_backend_status(
    prepared: &PreparedConversion,
    status: ExitStatus,
    assessment: &mut ConversionAssessment,
    failure_kind: &str,
    process_description: &str,
) {
    let stderr_prefix = read_log_prefix(&prepared.stderr_path).unwrap_or_default();
    assessment.fail(
        failure_kind,
        format!(
            "{process_description} exited with code {}: {}",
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

pub(super) fn run_backend_conversion(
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
    assess_failed_backend_status(
        prepared,
        status,
        assessment,
        "backend_exit_nonzero",
        "backend",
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

pub(super) fn validate_backend_revision(revision: &str) -> Result<(), String> {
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
