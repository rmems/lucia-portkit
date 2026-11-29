// SPDX-License-Identifier: Apache-2.0

use std::fs;
use std::io::{self, Read};
use std::path::Path;

const LOG_DIAGNOSTIC_PREFIX_BYTES: u64 = 8 * 1024;

pub(crate) struct LogDiagnostics {
    pub(crate) stdout_prefix: Vec<u8>,
    pub(crate) stderr_prefix: Vec<u8>,
    pub(crate) stdout_matches_expected: Option<bool>,
    pub(crate) read_error: Option<String>,
}

pub(crate) fn collect_log_diagnostics(
    stdout_path: &Path,
    stderr_path: &Path,
    expected_stdout: Option<&str>,
) -> LogDiagnostics {
    let mut read_error = None;
    let stdout_prefix = read_log_prefix(stdout_path).unwrap_or_else(|error| {
        read_error.get_or_insert_with(|| format!("failed to read launch stdout log: {error}"));
        Vec::new()
    });
    let stderr_prefix = read_log_prefix(stderr_path).unwrap_or_else(|error| {
        read_error.get_or_insert_with(|| format!("failed to read launch stderr log: {error}"));
        Vec::new()
    });
    let stdout_matches_expected = expected_stdout.map(|expected| {
        file_contents_equal(stdout_path, expected.as_bytes()).unwrap_or_else(|error| {
            read_error
                .get_or_insert_with(|| format!("failed to compare launch stdout log: {error}"));
            false
        })
    });

    LogDiagnostics {
        stdout_prefix,
        stderr_prefix,
        stdout_matches_expected,
        read_error,
    }
}

fn read_log_prefix(path: &Path) -> io::Result<Vec<u8>> {
    let mut contents = Vec::new();
    fs::File::open(path)?
        .take(LOG_DIAGNOSTIC_PREFIX_BYTES)
        .read_to_end(&mut contents)?;
    Ok(contents)
}

fn file_contents_equal(path: &Path, expected: &[u8]) -> io::Result<bool> {
    let mut file = fs::File::open(path)?;
    let mut buffer = [0_u8; 8 * 1024];
    let mut offset = 0;

    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            return Ok(offset == expected.len());
        }

        let remaining = expected.len().saturating_sub(offset);
        let comparable = read.min(remaining);
        if buffer[..comparable] != expected[offset..offset + comparable] {
            return Ok(false);
        }
        offset += comparable;
        if comparable < read {
            return Ok(false);
        }
    }
}
