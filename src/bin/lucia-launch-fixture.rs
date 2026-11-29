// SPDX-License-Identifier: Apache-2.0

use std::env;
use std::fs;
use std::path::PathBuf;
use std::process;
use std::thread;
use std::time::Duration;

fn main() {
    process::exit(run());
}

fn run() -> i32 {
    if env::var_os("LUCIA_LAUNCH_FIXTURE_SPAWN_HANGING_CHILD").is_some() {
        let mut child = process::Command::new(
            env::current_exe().expect("fixture should resolve its own executable"),
        );
        child
            .env_remove("LUCIA_LAUNCH_FIXTURE_SPAWN_HANGING_CHILD")
            .env_remove("LUCIA_LAUNCH_FIXTURE_CHILD_DELAYED_WRITE")
            .env("LUCIA_LAUNCH_FIXTURE_HANG", "1");
        if let Some(path) = env::var_os("LUCIA_LAUNCH_FIXTURE_CHILD_DELAYED_WRITE") {
            child.env("LUCIA_LAUNCH_FIXTURE_DELAYED_WRITE", path);
        }
        if let Err(error) = child.spawn() {
            eprintln!("fixture failed to spawn child: {error}");
        }
    }

    if let Some(path) = env::var_os("LUCIA_LAUNCH_FIXTURE_DELAYED_WRITE") {
        thread::sleep(Duration::from_secs(2));
        if let Err(error) = fs::write(PathBuf::from(path), b"descendant survived\n") {
            eprintln!("fixture failed to write delayed marker: {error}");
        }
    }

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
