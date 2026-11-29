// SPDX-License-Identifier: Apache-2.0

use sha2::{Digest, Sha256};
use std::ffi::OsStr;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub(crate) fn create_new_file(path: &Path) -> Result<File, std::io::Error> {
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
}

pub(crate) fn write_new_file(path: &Path, contents: &[u8]) -> Result<(), std::io::Error> {
    let mut file = create_new_file(path)?;
    file.write_all(contents)
}

pub(crate) fn artifact_entry_exists(path: &Path) -> Result<bool, std::io::Error> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    }
}

pub(crate) fn artifact_stem(path: &Path, fallback: &str) -> String {
    path.file_stem()
        .and_then(OsStr::to_str)
        .filter(|stem| !stem.is_empty())
        .unwrap_or(fallback)
        .to_owned()
}

pub(crate) fn sha256_file(path: &Path) -> Result<String, std::io::Error> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buffer = [0_u8; 64 * 1024];
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    Ok(format!("{:x}", hasher.finalize()))
}

pub(crate) fn summarize_output(output: &[u8], empty_message: &str) -> String {
    let text = String::from_utf8_lossy(output);
    let first_line = text.lines().next().unwrap_or(empty_message).trim();
    if first_line.is_empty() {
        empty_message.to_owned()
    } else {
        first_line.chars().take(240).collect()
    }
}

pub(crate) fn elapsed_millis(elapsed: Duration) -> u64 {
    elapsed.as_millis().min(u128::from(u64::MAX)) as u64
}

pub(crate) fn unix_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_secs())
}
