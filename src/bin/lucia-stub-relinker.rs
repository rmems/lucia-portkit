// SPDX-License-Identifier: Apache-2.0

use std::env;
use std::fs;
use std::io::{self, Write};
use std::path::PathBuf;
use std::process;
use std::thread;
use std::time::Duration;

fn main() {
    process::exit(run());
}

fn run() -> i32 {
    let args: Vec<_> = env::args_os().skip(1).collect();

    if args.iter().any(|argument| argument == "--version") {
        sleep_from_env("LUCIA_STUB_VERSION_SLEEP_MS");
        if env::var_os("LUCIA_STUB_FAIL_VERSION").is_some() {
            eprintln!("stub backend version failure");
            return 3;
        }
        let version = env::var("LUCIA_STUB_VERSION").unwrap_or_else(|_| "62bd7dd".to_owned());
        println!("relinker {version}");
        return 0;
    }

    sleep_from_env("LUCIA_STUB_SLEEP_MS");

    if env::var_os("LUCIA_STUB_FAIL_CONVERSION").is_some() {
        eprintln!("stub backend conversion failure");
        return 2;
    }

    if env::var_os("LUCIA_STUB_DELETE_INPUT").is_some() && args.len() >= 2 {
        let input = PathBuf::from(&args[args.len() - 2]);
        if let Err(error) = fs::remove_file(&input) {
            eprintln!(
                "stub backend failed to delete input '{}': {error}",
                input.display()
            );
            return 2;
        }
    }

    if env::var_os("LUCIA_STUB_OMIT_OUTPUT").is_none() {
        let Some(output) = args.last().map(PathBuf::from) else {
            eprintln!("stub backend missing output argument");
            return 1;
        };
        if let Err(error) = fs::write(&output, b"lucia stub converted artifact\n") {
            eprintln!(
                "stub backend failed to write output '{}': {error}",
                output.display()
            );
            return 2;
        }
        if env::var_os("LUCIA_STUB_CREATE_MANIFEST_COLLISION").is_some() {
            let manifest = output.with_file_name(
                output
                    .file_name()
                    .expect("stub output should have a file name")
                    .to_string_lossy()
                    .replace(".converted.partial.exe", ".conversion-manifest.json"),
            );
            if let Err(error) = fs::write(&manifest, b"collision\n") {
                eprintln!(
                    "stub backend failed to create manifest collision '{}': {error}",
                    manifest.display()
                );
                return 2;
            }
        }
    }

    write_verbose_output();
    println!("Conversion complete");
    0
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
    let Some(bytes) = env::var("LUCIA_STUB_VERBOSE_BYTES")
        .ok()
        .and_then(|value| value.parse::<usize>().ok())
    else {
        return;
    };
    let mut stdout = io::stdout().lock();
    let chunk = [b'x'; 4096];
    let mut remaining = bytes;
    while remaining > 0 {
        let length = remaining.min(chunk.len());
        if stdout.write_all(&chunk[..length]).is_err() {
            return;
        }
        remaining -= length;
    }
}
