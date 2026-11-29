// SPDX-License-Identifier: Apache-2.0

use lucia_portkit::convert::{
    ConversionOutcome, ConvertOptions, DEFAULT_CONVERSION_TIMEOUT_SECONDS,
    DEFAULT_VERSION_TIMEOUT_SECONDS, convert,
};
use lucia_portkit::launch::{DEFAULT_LAUNCH_TIMEOUT_SECONDS, LaunchOptions, LaunchOutcome, launch};
use lucia_portkit::validate::validate_paths;
use std::env;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process;

const USAGE: &str = "Usage:
  lucia-portkit validate --input <INPUT> --work-dir <DIR>
  lucia-portkit convert --input <INPUT> --work-dir <DIR> --backend <RELINKER> --backend-revision <REV> [--stub-backend] [--version-timeout-seconds <N>] [--conversion-timeout-seconds <N>]
  lucia-portkit launch --artifact <EXE> --work-dir <DIR> [--timeout-seconds <N>] [--expect-stdout <TEXT>] [--expect-exit-code <N>]
  lucia-portkit --help

Validate a PS5 ELF input before any backend process is launched.
Convert through a separately installed AnyPS5 relinker executable. Lucia never downloads the backend.";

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
        Ok(ParseOutcome::Validate { input, work_dir }) => run_validate(&input, &work_dir),
        Ok(ParseOutcome::Convert(options)) => run_convert(&options),
        Ok(ParseOutcome::Launch(options)) => run_launch(&options),
        Err(error) => {
            eprintln!(
                "error: {error}

{USAGE}"
            );
            2
        }
    }
}

fn run_validate(input: &Path, work_dir: &Path) -> i32 {
    match validate_paths(input, work_dir) {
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
    }
}

fn run_convert(options: &ConvertOptions) -> i32 {
    report_outcome(
        convert(options),
        "conversion",
        "output",
        "conversion failed without a backend diagnostic",
    )
}

fn run_launch(options: &LaunchOptions) -> i32 {
    report_outcome(
        launch(options),
        "launch",
        "artifact",
        "launch failed without a diagnostic",
    )
}

trait CliOutcome {
    fn success(&self) -> bool;
    fn result_path(&self) -> &Path;
    fn manifest_path(&self) -> &Path;
    fn message(&self) -> Option<&str>;
}

impl CliOutcome for ConversionOutcome {
    fn success(&self) -> bool {
        self.success
    }
    fn result_path(&self) -> &Path {
        &self.output_path
    }
    fn manifest_path(&self) -> &Path {
        &self.manifest_path
    }
    fn message(&self) -> Option<&str> {
        self.message.as_deref()
    }
}

impl CliOutcome for LaunchOutcome {
    fn success(&self) -> bool {
        self.success
    }
    fn result_path(&self) -> &Path {
        &self.artifact_path
    }
    fn manifest_path(&self) -> &Path {
        &self.manifest_path
    }
    fn message(&self) -> Option<&str> {
        self.message.as_deref()
    }
}

fn report_outcome<T: CliOutcome>(
    result: Result<T, String>,
    operation: &str,
    path_label: &str,
    fallback: &str,
) -> i32 {
    match result {
        Ok(outcome) if outcome.success() => {
            println!("{operation}: ok");
            println!("{path_label}: {}", outcome.result_path().display());
            println!("manifest: {}", outcome.manifest_path().display());
            0
        }
        Ok(outcome) => {
            eprintln!(
                "{operation} error: {}",
                outcome.message().unwrap_or(fallback)
            );
            eprintln!("manifest: {}", outcome.manifest_path().display());
            1
        }
        Err(error) => {
            eprintln!("{operation} error: {error}");
            1
        }
    }
}

#[derive(Debug)]
enum ParseOutcome {
    Help,
    Validate { input: PathBuf, work_dir: PathBuf },
    Convert(ConvertOptions),
    Launch(LaunchOptions),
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

    match command.to_string_lossy().as_ref() {
        "validate" => parse_validate_args(&mut args),
        "convert" => parse_convert_args(&mut args),
        "launch" => parse_launch_args(&mut args),
        _ => Err(format!(
            "unsupported command '{}'; expected 'validate', 'convert', or 'launch'",
            command.to_string_lossy()
        )),
    }
}

fn parse_validate_args(args: &mut impl Iterator<Item = OsString>) -> Result<ParseOutcome, String> {
    let mut input = None;
    let mut work_dir = None;

    while let Some(argument) = args.next() {
        if argument == "--input" {
            input = Some(PathBuf::from(take_value(args, "--input")?));
        } else if let Some(value) = inline_value(&argument, "--input") {
            input = Some(PathBuf::from(value));
        } else if argument == "--work-dir" {
            work_dir = Some(PathBuf::from(take_value(args, "--work-dir")?));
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

enum ConvertArgument {
    Input(OsString),
    WorkDir(OsString),
    Backend(OsString),
    BackendRevision(String),
    StubBackend,
    VersionTimeout(u64),
    ConversionTimeout(u64),
    Help,
}

struct ConvertParseState {
    input: Option<PathBuf>,
    work_dir: Option<PathBuf>,
    backend: Option<PathBuf>,
    backend_revision: Option<String>,
    stub_backend: bool,
    version_timeout_seconds: u64,
    conversion_timeout_seconds: u64,
}

impl ConvertParseState {
    fn new() -> Self {
        Self {
            input: None,
            work_dir: None,
            backend: None,
            backend_revision: None,
            stub_backend: false,
            version_timeout_seconds: DEFAULT_VERSION_TIMEOUT_SECONDS,
            conversion_timeout_seconds: DEFAULT_CONVERSION_TIMEOUT_SECONDS,
        }
    }

    fn apply(&mut self, argument: ConvertArgument) -> bool {
        match argument {
            ConvertArgument::Input(value) => self.input = Some(PathBuf::from(value)),
            ConvertArgument::WorkDir(value) => self.work_dir = Some(PathBuf::from(value)),
            ConvertArgument::Backend(value) => self.backend = Some(PathBuf::from(value)),
            ConvertArgument::BackendRevision(value) => self.backend_revision = Some(value),
            ConvertArgument::StubBackend => self.stub_backend = true,
            ConvertArgument::VersionTimeout(value) => self.version_timeout_seconds = value,
            ConvertArgument::ConversionTimeout(value) => self.conversion_timeout_seconds = value,
            ConvertArgument::Help => return true,
        }
        false
    }
}

fn parse_convert_args(args: &mut impl Iterator<Item = OsString>) -> Result<ParseOutcome, String> {
    let mut state = ConvertParseState::new();
    while let Some(argument) = args.next() {
        if state.apply(parse_convert_argument(args, &argument)?) {
            return Ok(ParseOutcome::Help);
        }
    }
    build_convert_outcome(state)
}

fn parse_convert_argument(
    args: &mut impl Iterator<Item = OsString>,
    argument: &OsString,
) -> Result<ConvertArgument, String> {
    if let Some(parsed) = parse_convert_path_argument(args, argument)? {
        return Ok(parsed);
    }
    if let Some(parsed) = parse_convert_value_argument(args, argument)? {
        return Ok(parsed);
    }
    if argument == "--stub-backend" {
        return Ok(ConvertArgument::StubBackend);
    }
    if argument == "--help" || argument == "-h" {
        return Ok(ConvertArgument::Help);
    }
    Err(format!(
        "unexpected argument '{}'",
        argument.to_string_lossy()
    ))
}

fn parse_convert_path_argument(
    args: &mut impl Iterator<Item = OsString>,
    argument: &OsString,
) -> Result<Option<ConvertArgument>, String> {
    if let Some(value) = option_value(args, argument, "--input")? {
        return Ok(Some(ConvertArgument::Input(value)));
    }
    if let Some(value) = option_value(args, argument, "--work-dir")? {
        return Ok(Some(ConvertArgument::WorkDir(value)));
    }
    if let Some(value) = option_value(args, argument, "--backend")? {
        return Ok(Some(ConvertArgument::Backend(value)));
    }
    Ok(None)
}

fn parse_convert_value_argument(
    args: &mut impl Iterator<Item = OsString>,
    argument: &OsString,
) -> Result<Option<ConvertArgument>, String> {
    if let Some(value) = option_value(args, argument, "--backend-revision")? {
        return Ok(Some(ConvertArgument::BackendRevision(
            value.to_string_lossy().into_owned(),
        )));
    }
    if let Some(value) = option_value(args, argument, "--version-timeout-seconds")? {
        return parse_timeout(&value, "--version-timeout-seconds")
            .map(|timeout| Some(ConvertArgument::VersionTimeout(timeout)));
    }
    if let Some(value) = option_value(args, argument, "--conversion-timeout-seconds")? {
        return parse_timeout(&value, "--conversion-timeout-seconds")
            .map(|timeout| Some(ConvertArgument::ConversionTimeout(timeout)));
    }
    Ok(None)
}

fn build_convert_outcome(state: ConvertParseState) -> Result<ParseOutcome, String> {
    let input = state
        .input
        .ok_or_else(|| "missing required --input <INPUT>".to_owned())?;
    let work_dir = state
        .work_dir
        .ok_or_else(|| "missing required --work-dir <DIR>".to_owned())?;
    let backend = state
        .backend
        .ok_or_else(|| "missing required --backend <RELINKER>".to_owned())?;
    let backend_revision = state
        .backend_revision
        .ok_or_else(|| "missing required --backend-revision <REV>".to_owned())?;
    if backend_revision.trim().is_empty() {
        return Err("--backend-revision must not be empty".to_owned());
    }

    Ok(ParseOutcome::Convert(ConvertOptions {
        input,
        work_dir,
        backend,
        backend_revision,
        stub_backend: state.stub_backend,
        version_timeout_seconds: state.version_timeout_seconds,
        conversion_timeout_seconds: state.conversion_timeout_seconds,
    }))
}

fn parse_launch_args(args: &mut impl Iterator<Item = OsString>) -> Result<ParseOutcome, String> {
    let mut artifact = None;
    let mut work_dir = None;
    let mut timeout_seconds = DEFAULT_LAUNCH_TIMEOUT_SECONDS;
    let mut expected_stdout = None;
    let mut expected_exit_code = 0;

    while let Some(argument) = args.next() {
        match parse_launch_argument(args, &argument)? {
            LaunchArgument::Artifact(value) => artifact = Some(value),
            LaunchArgument::WorkDir(value) => work_dir = Some(value),
            LaunchArgument::Timeout(value) => timeout_seconds = value,
            LaunchArgument::ExpectedStdout(value) => expected_stdout = Some(value),
            LaunchArgument::ExpectedExitCode(value) => expected_exit_code = value,
            LaunchArgument::Help => return Ok(ParseOutcome::Help),
        }
    }

    build_launch_outcome(
        artifact,
        work_dir,
        timeout_seconds,
        expected_stdout,
        expected_exit_code,
    )
}

fn build_launch_outcome(
    artifact: Option<PathBuf>,
    work_dir: Option<PathBuf>,
    timeout_seconds: u64,
    expected_stdout: Option<String>,
    expected_exit_code: i32,
) -> Result<ParseOutcome, String> {
    let artifact = artifact.ok_or_else(|| "missing required --artifact <EXE>".to_owned())?;
    let work_dir = work_dir.ok_or_else(|| "missing required --work-dir <DIR>".to_owned())?;
    Ok(ParseOutcome::Launch(LaunchOptions {
        artifact,
        work_dir,
        timeout_seconds,
        expected_stdout,
        expected_exit_code,
    }))
}

enum LaunchArgument {
    Artifact(PathBuf),
    WorkDir(PathBuf),
    Timeout(u64),
    ExpectedStdout(String),
    ExpectedExitCode(i32),
    Help,
}

fn parse_launch_argument(
    args: &mut impl Iterator<Item = OsString>,
    argument: &OsString,
) -> Result<LaunchArgument, String> {
    if let Some(parsed) = parse_launch_path_argument(args, argument)? {
        return Ok(parsed);
    }
    parse_other_launch_argument(args, argument)
}

fn parse_launch_path_argument(
    args: &mut impl Iterator<Item = OsString>,
    argument: &OsString,
) -> Result<Option<LaunchArgument>, String> {
    if let Some(value) = option_value(args, argument, "--artifact")? {
        return Ok(Some(LaunchArgument::Artifact(PathBuf::from(value))));
    }
    if let Some(value) = option_value(args, argument, "--work-dir")? {
        return Ok(Some(LaunchArgument::WorkDir(PathBuf::from(value))));
    }
    Ok(None)
}

fn parse_other_launch_argument(
    args: &mut impl Iterator<Item = OsString>,
    argument: &OsString,
) -> Result<LaunchArgument, String> {
    if let Some(value) = option_value(args, argument, "--timeout-seconds")? {
        return parse_timeout(&value, "--timeout-seconds").map(LaunchArgument::Timeout);
    }
    if let Some(value) = option_value(args, argument, "--expect-stdout")? {
        return Ok(LaunchArgument::ExpectedStdout(
            value.to_string_lossy().into_owned(),
        ));
    }
    if let Some(value) = option_value(args, argument, "--expect-exit-code")? {
        return value
            .to_str()
            .and_then(|value| value.parse::<i32>().ok())
            .map(LaunchArgument::ExpectedExitCode)
            .ok_or_else(|| "--expect-exit-code must be an integer".to_owned());
    }
    if argument == "--help" || argument == "-h" {
        return Ok(LaunchArgument::Help);
    }
    Err(format!(
        "unexpected argument '{}'",
        argument.to_string_lossy()
    ))
}

fn option_value(
    args: &mut impl Iterator<Item = OsString>,
    argument: &OsString,
    flag: &str,
) -> Result<Option<OsString>, String> {
    if argument == flag {
        return take_value(args, flag).map(Some);
    }
    Ok(inline_value(argument, flag))
}

fn parse_timeout(value: &OsString, flag: &str) -> Result<u64, String> {
    let timeout = value
        .to_str()
        .ok_or_else(|| format!("{flag} must be a positive integer"))?
        .parse::<u64>()
        .map_err(|_| format!("{flag} must be a positive integer"))?;
    if timeout == 0 {
        return Err(format!("{flag} must be greater than zero"));
    }
    Ok(timeout)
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
            _ => panic!("expected validate command"),
        }
    }

    #[test]
    fn parses_convert_command() {
        let parsed = parse_args([
            OsString::from("convert"),
            OsString::from("--input=input file.elf"),
            OsString::from("--work-dir=work dir"),
            OsString::from("--backend"),
            OsString::from("backend dir/relinker.exe"),
            OsString::from("--backend-revision"),
            OsString::from("62bd7dd"),
            OsString::from("--stub-backend"),
            OsString::from("--version-timeout-seconds=7"),
            OsString::from("--conversion-timeout-seconds"),
            OsString::from("11"),
        ])
        .expect("convert command should parse");

        match parsed {
            ParseOutcome::Convert(options) => {
                assert_eq!(options.input, PathBuf::from("input file.elf"));
                assert_eq!(options.work_dir, PathBuf::from("work dir"));
                assert_eq!(options.backend, PathBuf::from("backend dir/relinker.exe"));
                assert_eq!(options.backend_revision, "62bd7dd");
                assert!(options.stub_backend);
                assert_eq!(options.version_timeout_seconds, 7);
                assert_eq!(options.conversion_timeout_seconds, 11);
            }
            _ => panic!("expected convert command"),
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
    fn parses_launch_command() {
        let parsed = parse_args([
            OsString::from("launch"),
            OsString::from("--artifact=fixture input.converted.exe"),
            OsString::from("--work-dir"),
            OsString::from("work dir"),
            OsString::from("--timeout-seconds=7"),
            OsString::from("--expect-stdout"),
            OsString::from("expected output\n"),
        ])
        .expect("launch command should parse");

        match parsed {
            ParseOutcome::Launch(options) => {
                assert_eq!(
                    options.artifact,
                    PathBuf::from("fixture input.converted.exe")
                );
                assert_eq!(options.work_dir, PathBuf::from("work dir"));
                assert_eq!(options.timeout_seconds, 7);
                assert_eq!(
                    options.expected_stdout.as_deref(),
                    Some("expected output\n")
                );
            }
            _ => panic!("expected launch command"),
        }
    }

    #[test]
    fn rejects_invalid_launch_timeout() {
        for value in ["0", "not-a-number"] {
            let error = parse_args([
                OsString::from("launch"),
                OsString::from("--artifact"),
                OsString::from("fixture.exe"),
                OsString::from("--work-dir"),
                OsString::from("work"),
                OsString::from("--timeout-seconds"),
                OsString::from(value),
            ])
            .expect_err("invalid timeout must fail");
            assert!(error.contains("--timeout-seconds"));
        }
    }

    #[test]
    fn rejects_missing_required_arguments() {
        let error = parse_args([OsString::from("validate")]).expect_err("missing input must fail");
        assert!(error.contains("missing required --input"));

        let error = parse_args([OsString::from("launch")]).expect_err("missing artifact must fail");
        assert!(error.contains("missing required --artifact"));
    }
}
