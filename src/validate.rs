// SPDX-License-Identifier: Apache-2.0

use std::fmt;
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Path, PathBuf};

#[derive(Debug)]
pub struct ValidationReport {
    pub input_path: PathBuf,
    pub work_dir_path: PathBuf,
    pub input_size_bytes: u64,
}

#[derive(Debug)]
pub struct ValidationError(String);

impl ValidationError {
    pub(crate) fn new(message: String) -> Self {
        Self(message)
    }
}

impl fmt::Display for ValidationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl std::error::Error for ValidationError {}

pub fn validate_paths(input: &Path, work_dir: &Path) -> Result<ValidationReport, ValidationError> {
    let input_metadata = fs::metadata(input).map_err(|error| input_metadata_error(input, error))?;

    if !input_metadata.is_file() {
        return Err(ValidationError::new(format!(
            "input '{}' is not a regular file",
            input.display()
        )));
    }

    if input_metadata.len() == 0 {
        return Err(ValidationError::new(format!(
            "input '{}' is empty",
            input.display()
        )));
    }

    let extension = input
        .extension()
        .and_then(|extension| extension.to_str())
        .map(str::to_lowercase);
    if !matches!(extension.as_deref(), Some("elf" | "bin")) {
        return Err(ValidationError::new(format!(
            "unsupported input extension for '{}'; expected a PS5 ELF executable with .elf or .bin extension",
            input.display()
        )));
    }

    let mut input_file = File::open(input).map_err(|error| {
        ValidationError::new(format!(
            "failed to open input '{}': {error}",
            input.display()
        ))
    })?;
    let mut magic = [0_u8; 4];
    input_file.read_exact(&mut magic).map_err(|error| {
        ValidationError::new(format!(
            "failed to read input '{}': {error}",
            input.display()
        ))
    })?;
    if magic != *b"\x7fELF" {
        return Err(ValidationError::new(format!(
            "input '{}' is not an ELF executable",
            input.display()
        )));
    }

    let work_dir_metadata = fs::metadata(work_dir).map_err(|error| {
        if error.kind() == io::ErrorKind::NotFound {
            ValidationError::new(format!(
                "work directory '{}' does not exist",
                work_dir.display()
            ))
        } else {
            ValidationError::new(format!(
                "failed to inspect work directory '{}': {error}",
                work_dir.display()
            ))
        }
    })?;
    if !work_dir_metadata.is_dir() {
        return Err(ValidationError::new(format!(
            "work directory '{}' is not a directory",
            work_dir.display()
        )));
    }

    let input_path = std::path::absolute(input).map_err(|error| {
        ValidationError::new(format!(
            "failed to resolve input '{}': {error}",
            input.display()
        ))
    })?;
    let work_dir_path = std::path::absolute(work_dir).map_err(|error| {
        ValidationError::new(format!(
            "failed to resolve work directory '{}': {error}",
            work_dir.display()
        ))
    })?;

    Ok(ValidationReport {
        input_path,
        work_dir_path,
        input_size_bytes: input_metadata.len(),
    })
}

fn input_metadata_error(input: &Path, error: io::Error) -> ValidationError {
    if error.kind() == io::ErrorKind::NotFound {
        ValidationError::new(format!("input '{}' does not exist", input.display()))
    } else {
        ValidationError::new(format!(
            "failed to inspect input '{}': {error}",
            input.display()
        ))
    }
}
