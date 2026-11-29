// SPDX-License-Identifier: Apache-2.0

#[cfg(unix)]
use process_wrap::std::KillOnDrop as UnixKillOnDrop;
#[cfg(unix)]
use process_wrap::std::ProcessGroup;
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

pub(crate) struct ProcessCaptureConfig<'a> {
    pub(crate) program: &'a Path,
    pub(crate) args: &'a [OsString],
    pub(crate) timeout: Duration,
    pub(crate) stdout_log: fs::File,
    pub(crate) stderr_log: fs::File,
}

pub(crate) fn run_process_capture(config: ProcessCaptureConfig<'_>) -> ProcessCaptureOutcome {
    let mut command = CommandWrap::with_new(config.program, |command| {
        command
            .args(config.args)
            .stdin(Stdio::null())
            .stdout(Stdio::from(config.stdout_log))
            .stderr(Stdio::from(config.stderr_log));
    });
    #[cfg(windows)]
    command.wrap(JobObject).wrap(KillOnDrop);
    #[cfg(unix)]
    command.wrap(ProcessGroup::leader()).wrap(UnixKillOnDrop);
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
        if started.elapsed() >= config.timeout {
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
