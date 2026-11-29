// SPDX-License-Identifier: Apache-2.0

use process_wrap::std::{ChildWrapper, CommandWrap};
#[cfg(windows)]
use process_wrap::std::{JobObject, KillOnDrop};
use std::ffi::OsString;
use std::fs;
use std::io;
use std::path::Path;
use std::process::{ExitStatus, Stdio};
use std::thread;
use std::time::{Duration, Instant};

pub(crate) enum ProcessCaptureOutcome {
    Completed { status: ExitStatus },
    Timeout { status: Option<ExitStatus> },
    SpawnFailed { error: io::Error },
    WaitFailed { error: io::Error },
}

pub(crate) fn run_process_capture(
    program: &Path,
    args: &[OsString],
    timeout: Duration,
    stdout_log: fs::File,
    stderr_log: fs::File,
) -> ProcessCaptureOutcome {
    let mut command = CommandWrap::with_new(program, |command| {
        command
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::from(stdout_log))
            .stderr(Stdio::from(stderr_log));
    });
    #[cfg(windows)]
    command.wrap(JobObject).wrap(KillOnDrop);
    let mut child = match command.spawn() {
        Ok(child) => child,
        Err(error) => return ProcessCaptureOutcome::SpawnFailed { error },
    };

    let started = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return ProcessCaptureOutcome::Completed { status },
            Ok(None) => {}
            Err(error) => {
                terminate_process_tree(child.as_mut());
                let _ = child.wait();
                return ProcessCaptureOutcome::WaitFailed { error };
            }
        }
        if started.elapsed() >= timeout {
            terminate_process_tree(child.as_mut());
            let status = child.wait().ok();
            return ProcessCaptureOutcome::Timeout { status };
        }
        thread::sleep(Duration::from_millis(1));
    }
}

fn terminate_process_tree(child: &mut dyn ChildWrapper) {
    let _ = child.start_kill();
}
