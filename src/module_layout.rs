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
            input_directory,
            directory_name,
            work_dir,
        )?);
    }
    Ok(modules)
}

fn read_named_module_directory(
    input_directory: &Path,
    directory_name: &str,
    work_dir: &Path,
) -> Result<Vec<PreparedModule>, String> {
    let directory = input_directory.join(directory_name);
    match fs::symlink_metadata(&directory) {
        Ok(metadata) if metadata.is_dir() => {
            read_module_directory(&directory, directory_name, work_dir)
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
        if let Some(candidate) = inspect_module_candidate(entry)? {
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

fn inspect_module_candidate(entry: fs::DirEntry) -> Result<Option<ModuleCandidate>, String> {
    if !entry
        .file_type()
        .map_err(|error| {
            format!(
                "failed to inspect module artifact '{}': {error}",
                entry.path().display()
            )
        })?
        .is_file()
    {
        return Ok(None);
    }
    let input_path = entry.path();
    let file_name = entry.file_name();
    if file_name
        .as_os_str()
        .as_encoded_bytes()
        .ends_with(b".guest.prx")
        || !is_elf_file(&input_path).map_err(|error| {
            format!(
                "failed to read module artifact '{}': {error}",
                input_path.display()
            )
        })?
    {
        return Ok(None);
    }
    let input_hash = sha256_file(&input_path).map_err(|error| {
        format!(
            "failed to hash module artifact '{}': {error}",
            input_path.display()
        )
    })?;
    let input_size_bytes = entry
        .metadata()
        .map_err(|error| {
            format!(
                "failed to inspect module artifact '{}': {error}",
                input_path.display()
            )
        })?
        .len();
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
            && candidate
                .file_name
                .as_os_str()
                .as_encoded_bytes()
                .starts_with(other.file_name.as_os_str().as_encoded_bytes())
            && same_module_identity(&candidate.identity, &other.identity)
    })
}

fn same_module_identity(left: &ElfModuleIdentity, right: &ElfModuleIdentity) -> bool {
    if left.soname.is_some() || right.soname.is_some() {
        return left.soname == right.soname;
    }
    !left.module_names.is_empty() && left.module_names == right.module_names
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
    let mut outputs = Vec::new();
    for directory_name in MODULE_DIRECTORY_NAMES {
        outputs.extend(read_module_output_files(
            &work_dir.join("app0").join(directory_name),
        )?);
    }
    outputs.sort();
    Ok(outputs)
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
        if let Some(output) = module_output_file(&entry)? {
            outputs.push(output);
        }
    }
    Ok(outputs)
}

fn module_output_file(entry: &fs::DirEntry) -> Result<Option<PathBuf>, String> {
    let path = entry.path();
    let is_file = entry
        .file_type()
        .map_err(|error| {
            format!(
                "failed to inspect module output artifact '{}': {error}",
                path.display()
            )
        })?
        .is_file();
    let is_output = entry
        .file_name()
        .as_os_str()
        .as_encoded_bytes()
        .ends_with(b".guest.prx");
    Ok((is_file && is_output).then_some(path))
}
