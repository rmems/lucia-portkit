// SPDX-License-Identifier: Apache-2.0

use std::env;
use std::fs;
use std::path::PathBuf;
use std::process;

fn main() {
    process::exit(run());
}

fn run() -> i32 {
    let args: Vec<_> = env::args_os().skip(1).collect();

    if args.iter().any(|argument| argument == "--version") {
        if env::var_os("LUCIA_STUB_FAIL_VERSION").is_some() {
            eprintln!("stub backend version failure");
            return 3;
        }
        let version = env::var("LUCIA_STUB_VERSION").unwrap_or_else(|_| "62bd7dd".to_owned());
        println!("relinker {version}");
        return 0;
    }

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
    }

    println!("Conversion complete");
    0
}
