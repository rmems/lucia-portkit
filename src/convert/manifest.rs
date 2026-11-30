// SPDX-License-Identifier: Apache-2.0

use super::{
    ArtifactInspection, ArtifactProvenance, ConversionArtifactEvidence, ConversionAssessment,
    ConvertOptions, LOG_DIAGNOSTIC_PREFIX_BYTES, PreparedConversion, PreparedModule,
};
use crate::evidence::unix_seconds;
use serde::Serialize;
use std::collections::HashMap;
use std::path::{Path, PathBuf};

#[derive(Serialize)]
pub(super) struct ConversionManifest {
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

pub(super) fn build_conversion_manifest(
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
