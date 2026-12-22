// SPDX-License-Identifier: Apache-2.0

use std::env;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process;
use std::thread;
use std::time::Duration;

fn main() {
    process::exit(run());
}

fn run() -> i32 {
    let args: Vec<_> = env::args_os().skip(1).collect();
    if args.iter().any(|argument| argument == "--version") {
        return run_version_probe();
    }

    sleep_from_env("LUCIA_STUB_SLEEP_MS");
    if env::var_os("LUCIA_STUB_FAIL_CONVERSION").is_some() {
        eprintln!("stub backend conversion failure");
        return 2;
    }
    if let Some(exit_code) = delete_input_if_requested(&args) {
        return exit_code;
    }
    if env::var_os("LUCIA_STUB_OMIT_OUTPUT").is_none()
        && let Some(exit_code) = write_conversion_output(&args)
    {
        return exit_code;
    }

    write_verbose_output();
    println!("Conversion complete");
    0
}

fn run_version_probe() -> i32 {
    sleep_from_env("LUCIA_STUB_VERSION_SLEEP_MS");
    if env::var_os("LUCIA_STUB_FAIL_VERSION").is_some() {
        eprintln!("stub backend version failure");
        return 3;
    }
    let version = env::var("LUCIA_STUB_VERSION").unwrap_or_else(|_| "62bd7dd".to_owned());
    println!("relinker {version}");
    write_version_trailing_output();
    0
}

fn write_version_trailing_output() {
    let Some(bytes) = env_usize("LUCIA_STUB_VERSION_TRAILING_BYTES") else {
        return;
    };
    if write_repeated_stdout_bytes(b' ', bytes) {
        let _ = io::stdout().lock().write_all(b" trailing\n");
    }
}

fn delete_input_if_requested(args: &[std::ffi::OsString]) -> Option<i32> {
    if env::var_os("LUCIA_STUB_DELETE_INPUT").is_none() || args.len() < 2 {
        return None;
    }
    remove_file_or_report(&PathBuf::from(&args[args.len() - 2]), "input")
}

fn remove_file_or_report(target: &Path, description: &str) -> Option<i32> {
    match fs::remove_file(target) {
        Ok(()) => None,
        Err(error) => {
            eprintln!(
                "stub backend failed to delete {description} '{}': {error}",
                target.display()
            );
            Some(2)
        }
    }
}

fn write_conversion_output(args: &[std::ffi::OsString]) -> Option<i32> {
    let Some(output) = args.last().map(PathBuf::from) else {
        eprintln!("stub backend missing output argument");
        return Some(1);
    };
    if let Err(error) = write_module_outputs(args, &output) {
        eprintln!("stub backend failed to write module output: {error}");
        return Some(2);
    }
    if let Err(error) = replace_module_output_directory_if_requested(&output) {
        eprintln!("stub backend failed to replace module output directory: {error}");
        return Some(2);
    }
    if let Err(error) = replace_module_output_file_if_requested(&output) {
        eprintln!("stub backend failed to replace module output file: {error}");
        return Some(2);
    }
    if let Err(error) = fs::write(&output, b"lucia stub converted artifact\n") {
        eprintln!(
            "stub backend failed to write output '{}': {error}",
            output.display()
        );
        return Some(2);
    }
    if let Some(exit_code) = delete_sce_module_after_output_if_requested(args) {
        return Some(exit_code);
    }
    create_manifest_collision_if_requested(&output)
}

fn replace_module_output_directory_if_requested(output: &std::path::Path) -> std::io::Result<()> {
    if env::var_os("LUCIA_STUB_REPLACE_MODULE_OUTPUT_DIRECTORY").is_none() {
        return Ok(());
    }
    let directory = output
        .parent()
        .expect("stub output should have a parent")
        .join("app0")
        .join("sce_module");
    fs::remove_dir_all(&directory)?;
    fs::write(directory, b"scan blocked")
}

fn replace_module_output_file_if_requested(output: &std::path::Path) -> std::io::Result<()> {
    if env::var_os("LUCIA_STUB_MODULE_OUTPUT_IS_DIRECTORY").is_none() {
        return Ok(());
    }
    let path = output
        .parent()
        .expect("stub output should have a parent")
        .join("app0/sce_module/lucia-module.prx.guest.prx");
    fs::remove_file(&path)?;
    fs::create_dir(path)
}

fn write_module_outputs(
    args: &[std::ffi::OsString],
    output: &std::path::Path,
) -> std::io::Result<()> {
    if env::var_os("LUCIA_STUB_OMIT_MODULE_OUTPUT").is_some()
        || args.iter().any(|arg| arg == "--skip-sce-module")
    {
        return Ok(());
    }
    let [.., input, _] = args else {
        return Ok(());
    };
    let input = PathBuf::from(input);
    let (Some(input_directory), Some(output_directory)) = (input.parent(), output.parent()) else {
        return Ok(());
    };
    for directory_name in ["sce_module", "sce_modules", "prx"] {
        write_module_directory(input_directory, output_directory, directory_name)?;
    }
    Ok(())
}

fn write_module_directory(
    input_directory: &std::path::Path,
    output_directory: &std::path::Path,
    directory_name: &str,
) -> std::io::Result<()> {
    let directory = input_directory.join(directory_name);
    if !directory.is_dir() {
        return Ok(());
    }
    for entry in fs::read_dir(directory)? {
        let entry = entry?;
        if entry.file_type()?.is_file() {
            write_module_output(&entry, output_directory, directory_name)?;
        }
    }
    Ok(())
}

fn write_module_output(
    entry: &fs::DirEntry,
    output_directory: &std::path::Path,
    directory_name: &str,
) -> std::io::Result<()> {
    let path = entry.path();
    let file_name = path
        .file_name()
        .expect("module path should have a file name")
        .to_string_lossy();
    if should_skip_module_file(&file_name, &path)? {
        return Ok(());
    }
    let target = output_directory
        .join("app0")
        .join(directory_name)
        .join(format!("{file_name}.guest.prx"));
    fs::create_dir_all(target.parent().expect("module output should have a parent"))?;
    fs::write(target, b"lucia stub converted module\n")
}

fn should_skip_module_file(file_name: &str, path: &std::path::Path) -> std::io::Result<bool> {
    if file_name.ends_with(".guest.prx") || skips_backup_module(file_name) {
        return Ok(true);
    }
    is_elf_file(path).map(|is_elf| !is_elf)
}

fn skips_backup_module(file_name: &str) -> bool {
    if env::var_os("LUCIA_STUB_CONVERT_BACKUP_MODULES").is_some() {
        return false;
    }
    file_name.ends_with(".esbak") || file_name.ends_with(".prxbak")
}

fn is_elf_file(path: &std::path::Path) -> std::io::Result<bool> {
    let mut magic = [0_u8; 4];
    match File::open(path)?.read_exact(&mut magic) {
        Ok(()) => Ok(magic == *b"ELF"),
        Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => Ok(false),
        Err(error) => Err(error),
    }
}

fn delete_sce_module_after_output_if_requested(args: &[std::ffi::OsString]) -> Option<i32> {
    let file_name = env::var_os("LUCIA_STUB_DELETE_SCE_MODULE_AFTER_OUTPUT")?;
    if args.len() < 2 {
        return Some(1);
    }
    let input = PathBuf::from(&args[args.len() - 2]);
    let target = input.parent()?.join("sce_module").join(file_name);
    remove_file_or_report(&target, "module input")
}

fn create_manifest_collision_if_requested(output: &std::path::Path) -> Option<i32> {
    env::var_os("LUCIA_STUB_CREATE_MANIFEST_COLLISION")?;
    let manifest = output.with_file_name(
        output
            .file_name()
            .expect("stub output should have a file name")
            .to_string_lossy()
            .replace(".converted.partial.exe", ".conversion-manifest.json"),
    );
    match fs::write(&manifest, b"collision\n") {
        Ok(()) => None,
        Err(error) => {
            eprintln!(
                "stub backend failed to create manifest collision '{}': {error}",
                manifest.display()
            );
            Some(2)
        }
    }
}

fn sleep_from_env(name: &str) {
    let milliseconds = env::var(name)
        .ok()
        .and_then(|value| value.parse::<u64>().ok())
        .unwrap_or(0);
    if milliseconds > 0 {
        thread::sleep(Duration::from_millis(milliseconds));
    }
}

fn write_verbose_output() {
    if let Some(bytes) = env_usize("LUCIA_STUB_VERBOSE_BYTES") {
        let _ = write_repeated_stdout_bytes(b'x', bytes);
    }
}

fn env_usize(name: &str) -> Option<usize> {
    env::var(name).ok()?.parse::<usize>().ok()
}

fn write_repeated_stdout_bytes(fill: u8, bytes: usize) -> bool {
    let mut stdout = io::stdout().lock();
    let chunk = [fill; 4096];
    let mut remaining = bytes;
    while remaining > 0 {
        let length = remaining.min(chunk.len());
        if stdout.write_all(&chunk[..length]).is_err() {
            return false;
        }
        remaining -= length;
    }
    true
}
