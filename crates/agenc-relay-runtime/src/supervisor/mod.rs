//! The tasks that run as long as the relay, the signals, the end after a panic, and the four
//! phases of a shutdown.
//!
//! The supervisor starts the owners, tells them to end, and joins them. While they run, the daemon
//! watches them. The tasks of connections belong to the listeners, and those of links to the owner
//! of the links.

pub mod panic;
pub mod shutdown;
pub mod signal;

use std::collections::BTreeMap;
use std::future::Future;
use std::time::Duration;

use tokio::task::{Id, JoinSet};

pub(crate) use panic::contain;
pub use panic::{CRASH_EXIT_CODE, CrashReporter, exit_process};
pub use shutdown::{
    DEFAULT_DRAIN, DEFAULT_FLUSH, DEFAULT_QUIESCE, DEFAULT_STOP, MAX_DRAIN, MAX_FLUSH, MAX_QUIESCE,
    MAX_STOP, MAX_TOTAL, PhaseOutcome, ShutdownFailure, ShutdownHooks, ShutdownPhase, ShutdownPlan,
    ShutdownProblem, ShutdownProblemKind, ShutdownReport, run_shutdown,
};
pub use signal::{
    ReceivedSignal, SIGNAL_EVENT_CAPACITY, SignalClassifier, SignalEvent, collect_hangups,
    run_signal_task,
};

use crate::RuntimeError;
use crate::cancel::CancellationToken;

/// The owners that have a task of their own.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ChildName {
    /// Hands on the signals.
    SignalTask,
    /// The state owner.
    StateCoreTask,
    /// The listeners with their connections.
    ListenerSet,
    /// The timers.
    MaintenanceTask,
    /// The administration.
    AdminOwner,
    /// The links to other relays.
    FederationLinks,
}

/// Why a child did not complete normally.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ChildFailure {
    /// The child returned a runtime error.
    Failed(RuntimeError),
    /// The child panicked; the panic hook has already reported it.
    Panicked,
    /// The child was cancelled by the runtime before it finished.
    Cancelled,
}

/// One joined child.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ChildExit {
    /// The child's name.
    pub name: ChildName,
    /// How it ended.
    pub outcome: Result<(), ChildFailure>,
}

/// The record of a bounded join.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct JoinReport {
    /// Children joined within the deadline, in completion order.
    pub exits: Vec<ChildExit>,
    /// Children still running when the deadline expired.
    pub unfinished: usize,
}

/// Starts the owners and joins them.
pub struct Supervisor {
    root: CancellationToken,
    children: JoinSet<Result<(), RuntimeError>>,
    names: BTreeMap<Id, ChildName>,
}

impl Default for Supervisor {
    fn default() -> Self {
        Self::new()
    }
}

impl Supervisor {
    /// Creates a supervisor with a fresh root token.
    #[must_use]
    pub fn new() -> Self {
        Self {
            root: CancellationToken::root(),
            children: JoinSet::new(),
            names: BTreeMap::new(),
        }
    }

    /// Returns a handle to the root token.
    #[must_use]
    pub fn root_token(&self) -> CancellationToken {
        self.root.clone()
    }

    /// Starts an owner. `make` gets the token that tells it to end, and returns its task.
    pub fn spawn<F, Fut>(&mut self, name: ChildName, make: F) -> Result<(), RuntimeError>
    where
        F: FnOnce(CancellationToken) -> Fut,
        Fut: Future<Output = Result<(), RuntimeError>> + Send + 'static,
    {
        let task = make(self.root.child()?);
        let handle = self.children.spawn(task);
        self.names.insert(handle.id(), name);
        Ok(())
    }

    /// Returns how many children have not been joined.
    #[must_use]
    pub fn live_children(&self) -> usize {
        self.children.len()
    }

    /// Cancels every child through the root token.
    pub fn cancel(&self) {
        self.root.cancel();
    }

    /// Aborts every child that did not honor cooperative cancellation.
    pub fn abort_all(&mut self) {
        self.children.abort_all();
    }

    /// Joins the next child that ends. `None` means that none is left.
    pub async fn next_exit(&mut self) -> Option<ChildExit> {
        let (id, outcome) = match self.children.join_next_with_id().await? {
            Ok((id, outcome)) => (id, outcome.map_err(ChildFailure::Failed)),
            Err(error) if error.is_cancelled() => (error.id(), Err(ChildFailure::Cancelled)),
            Err(error) => (error.id(), Err(ChildFailure::Panicked)),
        };
        // Every child got its name when it was started.
        let name = self.names.remove(&id)?;
        Some(ChildExit { name, outcome })
    }

    /// Joins every child within `deadline`, reporting how many remain.
    pub async fn join_all(&mut self, deadline: Duration) -> JoinReport {
        let mut report = JoinReport::default();
        let collect = async {
            while let Some(exit) = self.next_exit().await {
                report.exits.push(exit);
            }
        };
        let _ = tokio::time::timeout(deadline, collect).await;
        report.unfinished = self.children.len();
        report
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    /// Joins every child and says how it ended.
    async fn ends(supervisor: &mut Supervisor) -> Vec<(ChildName, Result<(), ChildFailure>)> {
        let report = supervisor.join_all(Duration::from_secs(10)).await;
        assert_eq!(report.unfinished, 0);
        assert!(supervisor.next_exit().await.is_none());
        let exits = report.exits.iter();
        exits.map(|exit| (exit.name, exit.outcome)).collect()
    }

    #[tokio::test]
    async fn every_child_is_told_to_end() -> TestResult {
        let mut supervisor = Supervisor::new();
        for name in [ChildName::ListenerSet, ChildName::AdminOwner] {
            supervisor.spawn(name, |token| async move {
                token.cancelled().await;
                Ok(())
            })?;
        }
        let waiting = supervisor.join_all(Duration::from_millis(50)).await;
        assert_eq!((waiting.exits.len(), waiting.unfinished), (0, 2));

        supervisor.cancel();
        let mut names: Vec<_> = Vec::new();
        for (name, outcome) in ends(&mut supervisor).await {
            assert_eq!(outcome, Ok(()));
            names.push(name);
        }
        assert_eq!(names.len(), 2);
        assert!(names.contains(&ChildName::ListenerSet) && names.contains(&ChildName::AdminOwner));
        Ok(())
    }

    #[tokio::test]
    async fn the_end_of_a_child_has_its_name_and_its_cause() -> TestResult {
        let mut supervisor = Supervisor::new();
        let failure = RuntimeError::InvalidValue;
        supervisor.spawn(ChildName::StateCoreTask, |_| async move { Err(failure) })?;
        let failed = (ChildName::StateCoreTask, Err(ChildFailure::Failed(failure)));
        assert_eq!(ends(&mut supervisor).await, [failed]);

        supervisor.spawn(ChildName::SignalTask, |token| async move {
            assert!(token.is_cancelled(), "this child panics");
            Ok(())
        })?;
        let panicked = (ChildName::SignalTask, Err(ChildFailure::Panicked));
        assert_eq!(ends(&mut supervisor).await, [panicked]);

        supervisor.spawn(ChildName::MaintenanceTask, |_| std::future::pending())?;
        supervisor.abort_all();
        let aborted = (ChildName::MaintenanceTask, Err(ChildFailure::Cancelled));
        assert_eq!(ends(&mut supervisor).await, [aborted]);
        assert_eq!(supervisor.live_children(), 0);
        assert_eq!(supervisor.root_token().live_children(), 0);
        Ok(())
    }
}
