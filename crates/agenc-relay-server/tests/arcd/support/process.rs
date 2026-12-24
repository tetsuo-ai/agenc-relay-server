//! `arcd` as a child process.

use std::fs::OpenOptions;
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::Path;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::thread;
use std::time::{Duration, Instant};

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

/// One running daemon, killed when it is dropped.
pub(crate) struct DaemonProcess {
    child: Option<Child>,
}

impl DaemonProcess {
    pub(crate) fn start(config_path: &Path) -> TestResult<Self> {
        Self::spawn(config_path, Stdio::inherit())
    }

    /// Starts the daemon and appends its standard error to `stderr`.
    pub(crate) fn start_logged(config_path: &Path, stderr: &Path) -> TestResult<Self> {
        let log = OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .open(stderr)?;
        Self::spawn(config_path, Stdio::from(log))
    }

    fn spawn(config_path: &Path, stderr: Stdio) -> TestResult<Self> {
        let child = arcd()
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

    pub(crate) fn pid(&mut self) -> TestResult<u32> {
        Ok(self.child()?.id())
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
        self.signal("-TERM")
    }

    /// Lets the daemon keep its connections and do nothing.
    pub(crate) fn pause(&mut self) -> TestResult {
        self.signal("-STOP")
    }

    fn signal(&mut self, signal: &str) -> TestResult {
        let pid = self.pid()?.to_string();
        if Command::new("kill")
            .args([signal, &pid])
            .status()?
            .success()
        {
            Ok(())
        } else {
            Err(failure("could not signal the daemon"))
        }
    }

    /// Stops the daemon with SIGTERM and waits for it.
    pub(crate) fn stop(&mut self) -> TestResult<ExitStatus> {
        self.terminate()?;
        self.wait()
    }

    /// Stops the daemon with a signed `DIE` and requires a clean exit. The
    /// reason has several words: a canonical one-word parameter takes no
    /// colon, and the daemon refuses any other spelling.
    pub(crate) fn shut_down(&mut self, fixture: &NodeFixture, reason: &str) -> TestResult {
        AdminClient::connect(fixture)?.confirm_process(&format!("DIE :{reason}"))?;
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
