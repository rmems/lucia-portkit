// SPDX-License-Identifier: Apache-2.0

use crate::elf::{ElfModuleIdentity, elf_module_identity, is_elf_file};
use crate::evidence::sha256_file;
use std::ffi::OsString;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

pub(crate) const MODULE_DIRECTORY_NAMES: [&str; 3] = ["sce_module", "sce_modules", "prx"];

pub(crate) struct PreparedModule {
    pub(crate) input_path: PathBuf,
    pub(crate) output_path: PathBuf,
    pub(crate) source_directory: String,
    pub(crate) input_hash: String,
    pub(crate) input_size_bytes: u64,
    pub(crate) output_required: bool,
}

struct ModuleCandidate {
    input_path: PathBuf,
    file_name: OsString,
    input_hash: String,
    input_size_bytes: u64,
    identity: ElfModuleIdentity,
}

pub(crate) fn discover_module_inputs(
    input: &Path,
    work_dir: &Path,
) -> Result<Vec<PreparedModule>, String> {
    let Some(input_directory) = input.parent() else {
        return Ok(Vec::new());
    };
    let mut modules = Vec::new();
    for directory_name in MODULE_DIRECTORY_NAMES {
        modules.extend(read_named_module_directory(
            input,
            input_directory,
            directory_name,
            work_dir,
        )?);
    }
    if modules
        .iter()
        .any(|module| module.source_directory == "sce_module")
        && modules
            .iter()
            .any(|module| module.source_directory == "sce_modules")
    {
        return Err("sce_module and sce_modules both contain ELF modules; use one alias".into());
    }
    Ok(modules)
}

fn read_named_module_directory(
    input: &Path,
    input_directory: &Path,
    directory_name: &str,
    work_dir: &Path,
) -> Result<Vec<PreparedModule>, String> {
    let directory = input_directory.join(directory_name);
    match fs::symlink_metadata(&directory) {
        Ok(metadata) if is_link_or_reparse_point(&metadata) => Err(format!(
            "module directory '{}' must not be a symlink or junction; use a real directory",
            directory.display()
        )),
        Ok(metadata) if metadata.is_dir() => {
            read_module_directory(input, &directory, directory_name, work_dir)
        }
        Ok(_) => Ok(Vec::new()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(error) => Err(format!(
            "failed to inspect module directory '{}': {error}",
            directory.display()
        )),
    }
}

fn read_module_directory(
    input: &Path,
    directory: &Path,
    directory_name: &str,
    work_dir: &Path,
) -> Result<Vec<PreparedModule>, String> {
    let mut entries = fs::read_dir(directory)
        .and_then(Iterator::collect::<Result<Vec<_>, _>>)
        .map_err(|error| {
            format!(
                "failed to read module directory '{}': {error}",
                directory.display()
            )
        })?;
    entries.sort_by_key(fs::DirEntry::file_name);
    let mut candidates = Vec::new();
    for entry in entries {
        if let Some(candidate) = inspect_module_candidate(input, entry)? {
            candidates.push(candidate);
        }
    }
    Ok(candidates
        .iter()
        .map(|candidate| {
            prepare_module(
                candidate,
                directory_name,
                work_dir,
                !is_backup_copy(candidate, &candidates),
            )
        })
        .collect())
}

fn is_link_or_reparse_point(metadata: &fs::Metadata) -> bool {
    metadata.file_type().is_symlink() || is_platform_reparse_point(metadata)
}

#[cfg(windows)]
fn is_platform_reparse_point(metadata: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;

    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
    metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
}

#[cfg(not(windows))]
fn is_platform_reparse_point(_metadata: &fs::Metadata) -> bool {
    false
}

fn encoded_file_name(file_name: &OsString) -> &[u8] {
    file_name.as_os_str().as_encoded_bytes()
}

fn is_backend_output_file_name(file_name: &OsString) -> bool {
    encoded_file_name(file_name).ends_with(b".guest.prx")
}

fn is_output_namespace_artifact(file_name: &OsString) -> bool {
    let bytes = encoded_file_name(file_name);
    let suffix = b".guest.prx";
    if cfg!(windows) {
        bytes.len() >= suffix.len()
            && bytes[bytes.len() - suffix.len()..].eq_ignore_ascii_case(suffix)
    } else {
        bytes.ends_with(suffix)
    }
}

fn inspect_module_candidate(
    input: &Path,
    entry: fs::DirEntry,
) -> Result<Option<ModuleCandidate>, String> {
    let input_path = entry.path();
    let metadata = fs::symlink_metadata(&input_path).map_err(|error| {
        format!(
            "failed to inspect module artifact '{}': {error}",
            input_path.display()
        )
    })?;
    if is_link_or_reparse_point(&metadata) {
        return Err(format!(
            "module artifact '{}' must not be a symlink or reparse point; use a real file",
            input_path.display()
        ));
    }
    if !metadata.is_file() {
        return Ok(None);
    }
    let file_name = entry.file_name();
    if is_backend_output_file_name(&file_name)
        || !is_elf_file(&input_path).map_err(|error| {
            format!(
                "failed to read module artifact '{}': {error}",
                input_path.display()
            )
        })?
    {
        return Ok(None);
    }
    record_module_candidate(input, input_path, file_name, metadata)
}

fn record_module_candidate(
    input: &Path,
    input_path: PathBuf,
    file_name: OsString,
    metadata: fs::Metadata,
) -> Result<Option<ModuleCandidate>, String> {
    if same_file::is_same_file(input, &input_path).map_err(|error| {
        format!(
            "failed to compare module '{}': {error}",
            input_path.display()
        )
    })? {
        return Ok(None);
    }
    let input_hash = sha256_file(&input_path).map_err(|error| {
        format!(
            "failed to hash module artifact '{}': {error}",
            input_path.display()
        )
    })?;
    let input_size_bytes = metadata.len();
    Ok(Some(ModuleCandidate {
        identity: elf_module_identity(&input_path).unwrap_or_default(),
        input_path,
        file_name,
        input_hash,
        input_size_bytes,
    }))
}

fn is_backup_copy(candidate: &ModuleCandidate, candidates: &[ModuleCandidate]) -> bool {
    candidates.iter().any(|other| {
        other.file_name != candidate.file_name
            && encoded_file_name(&candidate.file_name)
                .starts_with(encoded_file_name(&other.file_name))
            && same_module_identity(&candidate.identity, &other.identity)
    })
}

fn same_module_identity(left: &ElfModuleIdentity, right: &ElfModuleIdentity) -> bool {
    match (&left.soname, &right.soname) {
        (Some(left), Some(right)) => left == right,
        _ => false,
    }
}

fn prepare_module(
    candidate: &ModuleCandidate,
    directory_name: &str,
    work_dir: &Path,
    output_required: bool,
) -> PreparedModule {
    PreparedModule {
        output_path: module_output_path(work_dir, directory_name, &candidate.file_name),
        input_path: candidate.input_path.clone(),
        source_directory: directory_name.to_owned(),
        input_hash: candidate.input_hash.clone(),
        input_size_bytes: candidate.input_size_bytes,
        output_required,
    }
}

fn module_output_path(work_dir: &Path, directory_name: &str, file_name: &OsString) -> PathBuf {
    let mut output_file_name = file_name.clone();
    output_file_name.push(".guest.prx");
    work_dir
        .join("app0")
        .join(directory_name)
        .join(output_file_name)
}

pub(crate) fn module_output_files(work_dir: &Path) -> Result<Vec<PathBuf>, String> {
    let app0 = work_dir.join("app0");
    reject_linked_output_directory(&app0)?;
    let mut outputs = Vec::new();
    for directory_name in MODULE_DIRECTORY_NAMES {
        let directory = app0.join(directory_name);
        reject_linked_output_directory(&directory)?;
        outputs.extend(read_module_output_files(&directory)?);
    }
    outputs.sort();
    Ok(outputs)
}

fn reject_linked_output_directory(directory: &Path) -> Result<(), String> {
    match fs::symlink_metadata(directory) {
        Ok(metadata) if is_link_or_reparse_point(&metadata) => Err(format!(
            "module output directory '{}' must not be a symlink or junction; use a real directory",
            directory.display()
        )),
        Ok(_) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(format!(
            "failed to inspect module output directory '{}': {error}",
            directory.display()
        )),
    }
}

fn read_module_output_files(directory: &Path) -> Result<Vec<PathBuf>, String> {
    let entries = match fs::read_dir(directory) {
        Ok(entries) => entries,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => {
            return Err(format!(
                "failed to read module output directory '{}': {error}",
                directory.display()
            ));
        }
    };
    let mut outputs = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|error| {
            format!(
                "failed to inspect module output directory '{}': {error}",
                directory.display()
            )
        })?;
        if let Some(output) = module_output_file(&entry) {
            outputs.push(output);
        }
    }
    Ok(outputs)
}

fn module_output_file(entry: &fs::DirEntry) -> Option<PathBuf> {
    is_output_namespace_artifact(&entry.file_name()).then(|| entry.path())
}

#[cfg(test)]
mod tests {
    use super::{is_backend_output_file_name, is_output_namespace_artifact};
    use std::ffi::OsString;

    #[test]
    fn input_suffix_filter_matches_backend_case_sensitive_rule() {
        assert!(is_backend_output_file_name(&OsString::from(
            "plugin.guest.prx"
        )));
        assert!(!is_backend_output_file_name(&OsString::from(
            "plugin.GUEST.PRX"
        )));
    }

    #[cfg(windows)]
    #[test]
    fn windows_output_scan_detects_case_variant_collisions() {
        assert!(is_output_namespace_artifact(&OsString::from(
            "plugin.GUEST.PRX"
        )));
    }
}
