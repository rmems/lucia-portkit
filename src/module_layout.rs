// SPDX-License-Identifier: Apache-2.0

use std::fs;
use std::path::{Path, PathBuf};

pub(crate) const MODULE_DIRECTORY_NAMES: [&str; 3] = ["sce_module", "sce_modules", "prx"];

pub(crate) fn module_output_files(work_dir: &Path) -> Vec<PathBuf> {
    let mut outputs = Vec::new();
    for directory_name in MODULE_DIRECTORY_NAMES {
        outputs.extend(read_module_output_files(
            &work_dir.join("app0").join(directory_name),
        ));
    }
    outputs.sort();
    outputs
}

fn read_module_output_files(directory: &Path) -> Vec<PathBuf> {
    let Ok(entries) = fs::read_dir(directory) else {
        return Vec::new();
    };
    entries
        .filter_map(Result::ok)
        .filter_map(module_output_file)
        .collect()
}

fn module_output_file(entry: fs::DirEntry) -> Option<PathBuf> {
    let path = entry.path();
    let is_file = entry.file_type().is_ok_and(|kind| kind.is_file());
    let is_output = entry.file_name().to_string_lossy().ends_with(".guest.prx");
    (is_file && is_output).then_some(path)
}
