//! The tasks that run as long as the relay, the signals, the end after a panic, and the four
//! phases of a stop.
//!
//! The supervisor starts the owners, tells them to end, and waits until they have. While they run,
//! the daemon watches them. The tasks of connections belong to the listeners, and those of links to
//! the owner of the links.

pub mod panic;
pub mod shutdown;
pub mod signal;

use std::fmt;
use std::future::Future;

use tokio::task::JoinHandle;

pub(crate) use panic::contain;
pub use panic::{CRASH_EXIT_CODE, CrashReporter, exit_process};
pub use shutdown::{ShutdownHooks, ShutdownPhase, ShutdownProblem, ShutdownReport, run_shutdown};
pub use signal::{SIGNAL_EVENT_CAPACITY, SignalEvent, collect_hangups, run_signal_task};

use crate::RuntimeError;
use crate::cancel::CancellationToken;

/// The parts of the relay that have a task of their own.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Part {
    /// Carries out the commands of the operators.
    Administration,
    /// Has all state and decides about every change.
    StateOwner,
    /// The links to other relays.
    Links,
    /// Hands on the signals.
    Signals,
    /// Wakes the others for the work that comes with time.
    Maintenance,
    /// The listeners with their connections.
    Listeners,
}

impl fmt::Display for Part {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Administration => "the administration",
            Self::StateOwner => "the state owner",
            Self::Links => "the links to other relays",
            Self::Signals => "the handling of signals",
            Self::Maintenance => "the maintenance",
            Self::Listeners => "the listeners",
        })
    }
}

/// Starts the owners and waits for their ends.
pub struct Supervisor {
    root: CancellationToken,
    tasks: Vec<(Part, JoinHandle<Result<(), RuntimeError>>)>,
}

impl Default for Supervisor {
    fn default() -> Self {
        Self::new()
    }
}

impl Supervisor {
    /// A supervisor without a task.
    #[must_use]
    pub fn new() -> Self {
        Self {
            root: CancellationToken::root(),
            tasks: Vec::new(),
        }
    }

    /// The token that tells all owners to end.
    #[must_use]
    pub fn root_token(&self) -> CancellationToken {
        self.root.clone()
    }

    /// Starts an owner. `make` gets the token that tells it to end, and returns its task.
    pub fn spawn<F, Fut>(&mut self, part: Part, make: F) -> Result<(), RuntimeError>
    where
        F: FnOnce(CancellationToken) -> Fut,
        Fut: Future<Output = Result<(), RuntimeError>> + Send + 'static,
    {
        let task = make(self.root.child()?);
        self.tasks.push((part, tokio::spawn(task)));
        Ok(())
    }

    /// Tells all owners to end.
    pub fn cancel(&self) {
        self.root.cancel();
    }

    /// Waits until all owners have ended, and names the first of them that failed.
    pub async fn join_all(&mut self) -> Result<(), Part> {
        let mut ended = Ok(());
        for (part, task) in self.tasks.drain(..) {
            if !matches!(task.await, Ok(Ok(()))) {
                ended = ended.and(Err(part));
            }
        }
        ended
    }
}

#[cfg(test)]
mod tests {
    use std::future::ready;
    use std::sync::atomic::{AtomicBool, Ordering};

    use super::*;
    use crate::sync::Arc;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    #[tokio::test]
    async fn every_owner_is_told_to_end_and_waited_for() -> TestResult {
        let mut supervisor = Supervisor::new();
        let mut ends = Vec::new();
        for part in [Part::Listeners, Part::Administration] {
            let has_ended = Arc::new(AtomicBool::new(false));
            ends.push(Arc::clone(&has_ended));
            supervisor.spawn(part, |token| async move {
                token.cancelled().await;
                tokio::task::yield_now().await;
                has_ended.store(true, Ordering::Release);
                Ok(())
            })?;
        }
        supervisor.cancel();
        assert_eq!(supervisor.join_all().await, Ok(()));
        assert!(
            ends.iter()
                .all(|has_ended| has_ended.load(Ordering::Acquire))
        );
        Ok(())
    }

    #[tokio::test]
    async fn the_first_owner_that_failed_is_named() -> TestResult {
        let mut supervisor = Supervisor::new();
        let failed = || ready(Err(RuntimeError::InvalidValue));
        supervisor.spawn(Part::Maintenance, |_| ready(Ok(())))?;
        supervisor.spawn(Part::StateOwner, |_| failed())?;
        supervisor.spawn(Part::Links, |_| failed())?;
        assert_eq!(supervisor.join_all().await, Err(Part::StateOwner));
        Ok(())
    }

    #[tokio::test]
    async fn an_owner_that_panics_has_failed() -> TestResult {
        let mut supervisor = Supervisor::new();
        supervisor.spawn(Part::Signals, |token| async move {
            assert!(token.is_cancelled(), "this task panics");
            Ok(())
        })?;
        assert_eq!(supervisor.join_all().await, Err(Part::Signals));
        Ok(())
    }
}
