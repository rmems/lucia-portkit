// SPDX-License-Identifier: Apache-2.0

use std::env;
use std::process;
use std::thread;
use std::time::Duration;

fn main() {
    process::exit(run());
}

fn run() -> i32 {
    if env::var_os("LUCIA_LAUNCH_FIXTURE_HANG").is_some() {
        loop {
            thread::sleep(Duration::from_secs(60));
        }
    }

    println!("Transferring control to ELF entry point");
    let exit_code = env::var("LUCIA_LAUNCH_FIXTURE_EXIT")
        .ok()
        .and_then(|value| value.parse::<i32>().ok())
        .unwrap_or(0);
    if exit_code != 0 {
        eprintln!("fixture exiting with status {exit_code}");
    }
    exit_code
}
