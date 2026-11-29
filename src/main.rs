// SPDX-License-Identifier: Apache-2.0

use std::env;
use std::ffi::OsString;
use std::fmt;
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::process;

const USAGE: &str = "Usage:
  lucia-portkit validate --input <INPUT> --work-dir <DIR>
  lucia-portkit --help

Validate a PS5 ELF input before any backend process is launched.";

fn main() {
    process::exit(run(env::args_os().skip(1)));
}

fn run<I>(args: I) -> i32
where
    I: IntoIterator<Item = OsString>,
{
    match parse_args(args) {
        Ok(ParseOutcome::Help) => {
            println!("{USAGE}");
            0
        }
        Ok(ParseOutcome::Validate { input, work_dir }) => match validate_paths(&input, &work_dir) {
            Ok(report) => {
                println!("validation: ok");
                println!("input: {}", report.input_path.display());
                println!("work_dir: {}", report.work_dir_path.display());
                println!("input_size_bytes: {}", report.input_size_bytes);
                0
            }
            Err(error) => {
                eprintln!("validation error: {error}");
                1
            }
        },
        Err(error) => {
            eprintln!("error: {error}\n\n{USAGE}");
            2
        }
    }
}

#[derive(Debug)]
enum ParseOutcome {
    Help,
    Validate { input: PathBuf, work_dir: PathBuf },
}

fn parse_args<I>(args: I) -> Result<ParseOutcome, String>
where
    I: IntoIterator<Item = OsString>,
{
    let mut args = args.into_iter();
    let Some(command) = args.next() else {
        return Err("missing command".to_owned());
    };

    if command == "--help" || command == "-h" {
        return Ok(ParseOutcome::Help);
    }

    if command != "validate" {
        return Err(format!(
            "unsupported command '{}'; expected 'validate'",
            command.to_string_lossy()
        ));
    }

    let mut input = None;
    let mut work_dir = None;

    while let Some(argument) = args.next() {
        if argument == "--input" {
            input = Some(PathBuf::from(take_value(&mut args, "--input")?));
        } else if let Some(value) = inline_value(&argument, "--input") {
            input = Some(PathBuf::from(value));
        } else if argument == "--work-dir" {
            work_dir = Some(PathBuf::from(take_value(&mut args, "--work-dir")?));
        } else if let Some(value) = inline_value(&argument, "--work-dir") {
            work_dir = Some(PathBuf::from(value));
        } else if argument == "--help" || argument == "-h" {
            return Ok(ParseOutcome::Help);
        } else {
            return Err(format!(
                "unexpected argument '{}'",
                argument.to_string_lossy()
            ));
        }
    }

    let input = input.ok_or_else(|| "missing required --input <INPUT>".to_owned())?;
    let work_dir = work_dir.ok_or_else(|| "missing required --work-dir <DIR>".to_owned())?;

    Ok(ParseOutcome::Validate { input, work_dir })
}

fn take_value(args: &mut impl Iterator<Item = OsString>, flag: &str) -> Result<OsString, String> {
    args.next()
        .ok_or_else(|| format!("missing value for {flag}"))
}

fn inline_value(argument: &OsString, flag: &str) -> Option<OsString> {
    let argument = argument.to_str()?;
    argument
        .strip_prefix(flag)
        .and_then(|rest| rest.strip_prefix('='))
        .map(OsString::from)
}

#[derive(Debug)]
struct ValidationReport {
    input_path: PathBuf,
    work_dir_path: PathBuf,
    input_size_bytes: u64,
}

#[derive(Debug)]
struct ValidationError(String);

impl fmt::Display for ValidationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

fn validate_paths(input: &Path, work_dir: &Path) -> Result<ValidationReport, ValidationError> {
    let input_metadata = fs::metadata(input).map_err(|error| input_metadata_error(input, error))?;

    if !input_metadata.is_file() {
        return Err(ValidationError(format!(
            "input '{}' is not a regular file",
            input.display()
        )));
    }

    if input_metadata.len() == 0 {
        return Err(ValidationError(format!(
            "input '{}' is empty",
            input.display()
        )));
    }

    let extension = input
        .extension()
        .and_then(|extension| extension.to_str())
        .map(str::to_lowercase);
    if !matches!(extension.as_deref(), Some("elf" | "bin")) {
        return Err(ValidationError(format!(
            "unsupported input extension for '{}'; expected a PS5 ELF executable with .elf or .bin extension",
            input.display()
        )));
    }

    let mut input_file = File::open(input).map_err(|error| {
        ValidationError(format!(
            "failed to open input '{}': {error}",
            input.display()
        ))
    })?;
    let mut magic = [0_u8; 4];
    input_file.read_exact(&mut magic).map_err(|error| {
        ValidationError(format!(
            "failed to read input '{}': {error}",
            input.display()
        ))
    })?;
    if magic != *b"\x7fELF" {
        return Err(ValidationError(format!(
            "input '{}' is not an ELF executable",
            input.display()
        )));
    }

    let work_dir_metadata = fs::metadata(work_dir).map_err(|error| {
        if error.kind() == io::ErrorKind::NotFound {
            ValidationError(format!(
                "work directory '{}' does not exist",
                work_dir.display()
            ))
        } else {
            ValidationError(format!(
                "failed to inspect work directory '{}': {error}",
                work_dir.display()
            ))
        }
    })?;
    if !work_dir_metadata.is_dir() {
        return Err(ValidationError(format!(
            "work directory '{}' is not a directory",
            work_dir.display()
        )));
    }

    let input_path = fs::canonicalize(input).map_err(|error| {
        ValidationError(format!(
            "failed to canonicalize input '{}': {error}",
            input.display()
        ))
    })?;
    let work_dir_path = fs::canonicalize(work_dir).map_err(|error| {
        ValidationError(format!(
            "failed to canonicalize work directory '{}': {error}",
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
        ValidationError(format!("input '{}' does not exist", input.display()))
    } else {
        ValidationError(format!(
            "failed to inspect input '{}': {error}",
            input.display()
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::{ParseOutcome, inline_value, parse_args};
    use std::ffi::OsString;
    use std::path::PathBuf;

    #[test]
    fn parses_validate_command() {
        let parsed = parse_args([
            OsString::from("validate"),
            OsString::from("--input"),
            OsString::from("input file.elf"),
            OsString::from("--work-dir"),
            OsString::from("work dir"),
        ])
        .expect("validate command should parse");

        match parsed {
            ParseOutcome::Validate { input, work_dir } => {
                assert_eq!(input, PathBuf::from("input file.elf"));
                assert_eq!(work_dir, PathBuf::from("work dir"));
            }
            ParseOutcome::Help => panic!("expected validate command"),
        }
    }

    #[test]
    fn parses_inline_values() {
        assert_eq!(
            inline_value(&OsString::from("--input=input.elf"), "--input"),
            Some(OsString::from("input.elf"))
        );
        assert_eq!(inline_value(&OsString::from("--input"), "--input"), None);
    }

    #[test]
    fn rejects_missing_required_arguments() {
        let error = parse_args([OsString::from("validate")]).expect_err("missing input must fail");
        assert!(error.contains("missing required --input"));
    }
}
