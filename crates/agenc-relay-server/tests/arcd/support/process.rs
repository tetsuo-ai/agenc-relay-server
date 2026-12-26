//! `arcd` as a child process.

use std::fs::OpenOptions;
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::Path;
use std::process::{Child, Command, ExitStatus, Output, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use rustix::process::{Pid, Signal, WaitOptions, kill_process, waitpid};

use super::{AdminClient, NodeFixture, TestResult, failure};

/// A daemon with live peers may take longer than its configured shutdown
/// budget on a loaded host.
const STOP_TIMEOUT: Duration = Duration::from_secs(60);

/// One `arcd` command line, ready to run.
pub(crate) fn arcd() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_arcd"));
    command.stdin(Stdio::null());
    command
}

/// What a command that has to succeed prints.
pub(crate) fn printed(output: Output) -> TestResult<String> {
    if output.status.success() {
        Ok(String::from_utf8(output.stdout)?)
    } else {
        Err(failure(format!(
            "arcd exited with {}: {}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        )))
    }
}

/// What a command that ends with `code` says about it. It prints nothing else.
pub(crate) fn refusal(output: Output, code: i32) -> TestResult<String> {
    assert_eq!(output.status.code(), Some(code));
    assert!(output.stdout.is_empty());
    Ok(String::from_utf8(output.stderr)?)
}

/// One `arcd` command line that runs under a limit, written as for the `ulimit` of the shell.
pub(crate) fn limited_arcd(limit: &str) -> Command {
    let mut command = Command::new("sh");
    command
        .args(["-c", &format!("ulimit {limit} && exec \"$0\" \"$@\"")])
        .arg(arcd().get_program())
        .stdin(Stdio::null());
    command
}

/// One running daemon, killed when it is dropped.
pub(crate) struct DaemonProcess {
    child: Option<Child>,
}

impl DaemonProcess {
    pub(crate) fn start(config_path: &Path) -> TestResult<Self> {
        Self::spawn(arcd(), config_path, Stdio::inherit())
    }

    /// Starts the daemon under a limit, written as for the `ulimit` of the shell.
    pub(crate) fn start_limited(config_path: &Path, limit: &str) -> TestResult<Self> {
        Self::spawn(limited_arcd(limit), config_path, Stdio::inherit())
    }

    /// Starts the daemon and appends its standard error to `stderr`.
    pub(crate) fn start_logged(config_path: &Path, stderr: &Path) -> TestResult<Self> {
        let log = OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .open(stderr)?;
        Self::spawn(arcd(), config_path, Stdio::from(log))
    }

    fn spawn(mut arcd: Command, config_path: &Path, stderr: Stdio) -> TestResult<Self> {
        let child = arcd
            .arg("serve")
            .arg("--config")
            .arg(config_path)
            .stdout(Stdio::null())
            .stderr(stderr)
            .spawn()?;
        Ok(Self { child: Some(child) })
    }

    fn child(&mut self) -> TestResult<&mut Child> {
        self.child
            .as_mut()
            .ok_or_else(|| failure("daemon was already joined"))
    }

    pub(crate) const fn is_running(&self) -> bool {
        self.child.is_some()
    }

    fn pid(&mut self) -> TestResult<Pid> {
        Ok(Pid::from_child(self.child()?))
    }

    /// The status of a daemon that has already exited by itself.
    pub(crate) fn exited(&mut self) -> TestResult<Option<ExitStatus>> {
        let status = self.child()?.try_wait()?;
        if status.is_some() {
            self.child = None;
        }
        Ok(status)
    }

    /// Ends the process abruptly, as a crash would.
    pub(crate) fn kill(&mut self) -> TestResult {
        let child = self.child()?;
        child.kill()?;
        let _status = child.wait()?;
        self.child = None;
        Ok(())
    }

    /// Asks the daemon to stop with SIGTERM.
    pub(crate) fn terminate(&mut self) -> TestResult {
        self.signal(Signal::TERM)
    }

    /// Lets the daemon read its configuration again, without an answer.
    pub(crate) fn hang_up(&mut self) -> TestResult {
        self.signal(Signal::HUP)
    }

    /// Lets the daemon keep its connections and do nothing.
    pub(crate) fn pause(&mut self) -> TestResult {
        self.signal(Signal::STOP)?;
        // On a busy computer it still works for a moment after the signal.
        match waitpid(Some(self.pid()?), WaitOptions::UNTRACED)? {
            Some((_, status)) if status.stopped() => Ok(()),
            _ => Err(failure("the daemon has ended")),
        }
    }

    fn signal(&mut self, signal: Signal) -> TestResult {
        Ok(kill_process(self.pid()?, signal)?)
    }

    /// Stops the daemon with SIGTERM and waits for it.
    pub(crate) fn stop(&mut self) -> TestResult<ExitStatus> {
        self.terminate()?;
        self.wait()
    }

    /// Lets the operator stop the daemon and requires a clean exit.
    pub(crate) fn shut_down(&mut self, fixture: &NodeFixture, reason: &str) -> TestResult {
        AdminClient::connect(fixture)?.run(&format!("DIE {reason}"))?;
        let status = self.wait()?;
        if status.success() {
            Ok(())
        } else {
            Err(failure(format!(
                "daemon exited with {status}; log: {}",
                fixture.log_text()
            )))
        }
    }

    /// Waits for a daemon that was asked to stop.
    pub(crate) fn wait(&mut self) -> TestResult<ExitStatus> {
        let deadline = Instant::now() + STOP_TIMEOUT;
        loop {
            if let Some(status) = self.exited()? {
                return Ok(status);
            }
            if Instant::now() >= deadline {
                self.kill()?;
                return Err(failure("daemon did not stop within its total budget"));
            }
            thread::sleep(Duration::from_millis(25));
        }
    }
}

impl Drop for DaemonProcess {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _terminated = child.kill();
            let _status = child.wait();
        }
    }
}
