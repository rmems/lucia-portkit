// SPDX-License-Identifier: Apache-2.0

use super::{PreparedModule, sha256_file};
use std::path::{Path, PathBuf};
use std::{fs, io};

pub(super) struct StagedInputs {
    directory: PathBuf,
    pub(super) input: PathBuf,
}

impl StagedInputs {
    pub(super) fn prepare(
        work_dir: &Path,
        input: &Path,
        input_hash: &str,
        modules: &[PreparedModule],
    ) -> Result<Option<Self>, String> {
        if modules.is_empty() {
            return Ok(None);
        }
        let directory = work_dir.join(".conversion-inputs");
        fs::create_dir(&directory)
            .map_err(|error| format!("cannot reserve '{}': {error}", directory.display()))?;
        let staged = Self {
            input: directory.join(input.file_name().expect("validated input has a filename")),
            directory,
        };
        for module in modules {
            let parent = staged.directory.join(&module.source_directory);
            fs::create_dir_all(&parent)
                .map_err(|error| format!("cannot create '{}': {error}", parent.display()))?;
            let name = module
                .input_path
                .file_name()
                .expect("discovered module has a filename");
            copy_verified(&module.input_path, &parent.join(name), &module.input_hash)?;
        }
        copy_verified(input, &staged.input, input_hash)?;
        Ok(Some(staged))
    }
}

impl Drop for StagedInputs {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.directory);
    }
}

fn copy_verified(source: &Path, destination: &Path, expected_hash: &str) -> Result<(), String> {
    copy_new(source, destination).map_err(|error| {
        format!(
            "cannot stage '{}' at '{}': {error}",
            source.display(),
            destination.display()
        )
    })?;
    let actual = sha256_file(destination)
        .map_err(|error| format!("cannot hash staged '{}': {error}", destination.display()))?;
    if actual != expected_hash {
        return Err(format!(
            "input '{}' changed while staging",
            source.display()
        ));
    }
    Ok(())
}

fn copy_new(source: &Path, destination: &Path) -> io::Result<()> {
    let mut source = fs::File::open(source)?;
    let mut destination = fs::File::create_new(destination)?;
    io::copy(&mut source, &mut destination)?;
    Ok(())
}
