//! Stops the daemon: in phases after a run, at once after a failed start.

use std::future::Future;
use std::pin::{Pin, pin};
use std::time::Duration;

use agenc_relay_storage::{StorageError, StorageOwner, StorageShutdown};
use tokio::sync::oneshot;

use super::recovery::LiveStorage;
use super::reload::PendingReloadWork;
use super::{DaemonError, LiveState};
use crate::RuntimeError;
use crate::admin::AdminLifecycleControl;
use crate::bridge::crypto::CryptoBridge;
use crate::bridge::storage::StorageBridge;
use crate::listener::ListenerControl;
use crate::observe::adapter::RuntimeObserver;
use crate::observe::health::{ReadinessGate, ReadinessStage};
use crate::observe::log::{FileLogControl, FileLogOwner, FileLogShutdown};
use crate::state_core::inbox::{LifecycleControl, LifecycleFailure, LifecyclePhase};
use crate::supervisor::{
    CRASH_EXIT_CODE, ChildFailure, ChildName, JoinReport, ShutdownFailure, ShutdownHooks,
    ShutdownPhase, ShutdownProblemKind, ShutdownReport, Supervisor, exit_process,
};
use crate::sync::Arc;

const OWNER_SHUTDOWN_POLL_INTERVAL: Duration = Duration::from_millis(1);

type LogFlushFuture = Pin<Box<dyn Future<Output = Result<(), ShutdownFailure>> + Send + 'static>>;

#[derive(Default)]
pub(super) struct TrackedLogFlush {
    pub(super) future: Option<LogFlushFuture>,
    pub(super) result: Option<Result<(), ShutdownFailure>>,
}

impl TrackedLogFlush {
    fn start(&mut self, control: &FileLogControl) {
        if self.future.is_none() && self.result.is_none() {
            let control = control.clone();
            self.future = Some(Box::pin(async move {
                control.flush().await.map_err(|_| ShutdownFailure::Writer)
            }));
        }
    }

    pub(super) async fn finish(&mut self) -> Result<(), ShutdownFailure> {
        if let Some(future) = self.future.as_mut() {
            let result = future.as_mut().await;
            self.future = None;
            self.result = Some(result);
        }
        self.result.unwrap_or(Ok(()))
    }
}

#[derive(Default)]
pub(super) struct NestedOwnerJoins {
    admin: bool,
    state_core: bool,
    listeners: bool,
}

impl NestedOwnerJoins {
    fn observe(&mut self, name: ChildName) {
        match name {
            ChildName::AdminOwner => self.admin = true,
            ChildName::StateCoreTask => self.state_core = true,
            ChildName::ListenerSet => self.listeners = true,
            ChildName::SignalTask | ChildName::MaintenanceTask | ChildName::FederationLinks => {}
        }
    }

    pub(super) fn observe_report(&mut self, report: &JoinReport) {
        for exit in &report.exits {
            self.observe(exit.name);
        }
    }

    const fn all_joined(&self) -> bool {
        self.admin && self.state_core && self.listeners
    }
}

pub(super) async fn join_or_abort_supervised_remainder(
    supervisor: &mut Supervisor,
    deadline: tokio::time::Instant,
    mut nested_owners: NestedOwnerJoins,
) -> JoinReport {
    let mut report = JoinReport::default();
    loop {
        if supervisor.live_children() == 0 {
            return report;
        }
        if nested_owners.all_joined() {
            supervisor.abort_all();
            let forced = supervisor
                .join_all(deadline.saturating_duration_since(tokio::time::Instant::now()))
                .await;
            report.exits.extend(forced.exits);
            report.unfinished = forced.unfinished;
            return report;
        }
        match tokio::time::timeout_at(deadline, supervisor.next_exit()).await {
            Ok(Some(exit)) => {
                nested_owners.observe(exit.name);
                report.exits.push(exit);
            }
            Ok(None) | Err(_) => {
                report.unfinished = supervisor.live_children();
                return report;
            }
        }
    }
}

/// Everything that a shutdown stops, phase by phase.
pub(super) struct RuntimeShutdownHooks<'a> {
    pub(super) storage_shutdown: StorageShutdown,
    pub(super) supervisor: &'a mut Supervisor,
    pub(super) listeners: &'a ListenerControl,
    pub(super) lifecycle: &'a LifecycleControl,
    pub(super) admin: &'a AdminLifecycleControl,
    pub(super) listener_exited: &'a mut oneshot::Receiver<()>,
    pub(super) listener_joined: bool,
    pub(super) readiness: Arc<ReadinessGate>,
    pub(super) observer: Arc<RuntimeObserver>,
    pub(super) log_control: FileLogControl,
    pub(super) log_shutdown: FileLogShutdown,
    pub(super) pending_reload: PendingReloadWork,
    pub(super) log_flush: TrackedLogFlush,
    pub(super) stop_failure: Option<ShutdownFailure>,
}

impl ShutdownHooks for RuntimeShutdownHooks<'_> {
    async fn run(&mut self, phase: ShutdownPhase, budget: Duration) -> Result<(), ShutdownFailure> {
        self.observer.shutdown_phase(phase);
        match phase {
            ShutdownPhase::Quiesce => {
                self.readiness.clear(ReadinessStage::StateCore);
                self.listeners.stop_accepting();
                self.finish_pending_reload().await;
                self.listeners.wait_accept_stopped().await;
                // Both have to stop, whatever becomes of the other one.
                let admin = self.admin.quiesce().await;
                request_lifecycle(self.lifecycle, LifecyclePhase::Quiesce).await?;
                admin.map_err(|_| ShutdownFailure::Administration)
            }
            ShutdownPhase::Drain => {
                let admin = self.admin.drain().await;
                request_lifecycle(self.lifecycle, LifecyclePhase::Drain).await?;
                admin.map_err(|_| ShutdownFailure::Administration)
            }
            ShutdownPhase::Flush => {
                self.end_connections(budget / 2).await?;
                self.log_flush.start(&self.log_control);
                self.log_flush.finish().await
            }
            ShutdownPhase::Stop => self.stop(budget).await,
        }
    }

    fn stop_deadline_expired(&mut self) {
        fail_stop_shutdown();
    }
}

impl RuntimeShutdownHooks<'_> {
    /// Waits until all connections have ended. Clients that take longer than `patience` to read
    /// their last lines are cut off, because nobody but the operator decides when a relay stops.
    async fn end_connections(&mut self, patience: Duration) -> Result<(), ShutdownFailure> {
        let listeners = self.listeners;
        let mut ended = pin!(self.wait_for_connections());
        match tokio::time::timeout(patience, &mut ended).await {
            Ok(ended) => ended,
            Err(_) => {
                listeners.cancel_connections();
                ended.await
            }
        }
    }

    async fn wait_for_connections(&mut self) -> Result<(), ShutdownFailure> {
        request_lifecycle(self.lifecycle, LifecyclePhase::Flush).await?;
        // The listeners end when every connection has written its last line.
        if !self.listener_joined {
            (&mut *self.listener_exited)
                .await
                .map_err(|_| ShutdownFailure::Writer)?;
            self.listener_joined = true;
        }
        Ok(())
    }

    async fn stop(&mut self, budget: Duration) -> Result<(), ShutdownFailure> {
        if budget.is_zero() {
            fail_stop_shutdown();
        }
        let deadline = tokio::time::Instant::now() + budget;
        self.listeners.stop_accepting();
        self.finish_pending_reload().await;
        if let Err(failure) = self.log_flush.finish().await {
            self.retain_stop_failure(failure);
        }
        let control_budget =
            (budget / 5).min(deadline.saturating_duration_since(tokio::time::Instant::now()));
        let stopped = tokio::time::timeout(
            control_budget,
            request_lifecycle(self.lifecycle, LifecyclePhase::Stop),
        )
        .await;
        if let Err(failure) = stopped.unwrap_or(Err(ShutdownFailure::StateCore)) {
            self.retain_stop_failure(failure);
        }
        self.supervisor.cancel();
        let cooperative_budget =
            (budget / 3).min(deadline.saturating_duration_since(tokio::time::Instant::now()));
        let report = self.supervisor.join_all(cooperative_budget).await;
        if validate_join_report(&report).is_err() {
            self.retain_stop_failure(ShutdownFailure::Join);
        }
        if report.unfinished != 0 {
            let mut nested_owners = NestedOwnerJoins::default();
            nested_owners.observe_report(&report);
            let forced =
                join_or_abort_supervised_remainder(self.supervisor, deadline, nested_owners).await;
            if validate_join_report(&forced).is_err() {
                self.retain_stop_failure(ShutdownFailure::Join);
            }
            if forced.unfinished != 0 {
                fail_stop_shutdown();
            }
        }
        if self.storage_shutdown.start().is_err() {
            self.retain_stop_failure(ShutdownFailure::Storage);
            fail_stop_shutdown();
        }
        if self.log_shutdown.start().is_err() {
            self.retain_stop_failure(ShutdownFailure::Writer);
            fail_stop_shutdown();
        }
        self.wait_for_blocking_owners(deadline).await;
        self.stop_failure.map_or(Ok(()), Err)
    }

    async fn wait_for_blocking_owners(&mut self, deadline: tokio::time::Instant) {
        loop {
            let storage = self.storage_shutdown.try_complete();
            if matches!(storage, Some(Err(_))) {
                self.retain_stop_failure(ShutdownFailure::Storage);
            }
            let logs = self.log_shutdown.try_complete();
            if matches!(logs, Some(Err(_))) {
                self.retain_stop_failure(ShutdownFailure::Writer);
            }
            if storage.is_some() && logs.is_some() {
                return;
            }
            let now = tokio::time::Instant::now();
            if now >= deadline {
                fail_stop_shutdown();
            }
            tokio::time::sleep_until(deadline.min(now + OWNER_SHUTDOWN_POLL_INTERVAL)).await;
        }
    }

    async fn finish_pending_reload(&mut self) {
        self.pending_reload.finish(&self.observer).await;
    }

    fn retain_stop_failure(&mut self, failure: ShutdownFailure) {
        if self.stop_failure.is_none() {
            self.stop_failure = Some(failure);
        }
    }
}

pub(super) fn fail_stop_shutdown() -> ! {
    exit_process(CRASH_EXIT_CODE)
}

async fn request_lifecycle(
    control: &LifecycleControl,
    phase: LifecyclePhase,
) -> Result<(), ShutdownFailure> {
    control
        .request(phase)
        .await
        .map_err(|_failure: LifecycleFailure| ShutdownFailure::StateCore)
}

pub(super) fn validate_shutdown_report(report: ShutdownReport) -> Result<(), DaemonError> {
    match report.first_problem() {
        None => Ok(()),
        Some(problem) => match problem.kind {
            ShutdownProblemKind::TimedOut => Err(DaemonError::ShutdownPhaseTimeout(problem.phase)),
            ShutdownProblemKind::Failed(failure) => {
                Err(DaemonError::ShutdownFailed(problem.phase, failure))
            }
        },
    }
}

fn validate_join_report(report: &JoinReport) -> Result<(), DaemonError> {
    if report.unfinished != 0 {
        return Err(DaemonError::ShutdownTimeout);
    }
    for exit in &report.exits {
        if matches!(
            exit.outcome,
            Err(ChildFailure::Failed(_) | ChildFailure::Panicked | ChildFailure::Cancelled)
        ) {
            return Err(DaemonError::TaskFailed);
        }
    }
    Ok(())
}

pub(super) async fn unwind_live_storage_and_log(
    storage: LiveStorage,
    log_owner: FileLogOwner,
    deadline: tokio::time::Instant,
    first_failure: DaemonError,
) -> DaemonError {
    let LiveStorage { owner, .. } = storage;
    let _closed = shutdown_blocking_owners(owner, log_owner, deadline).await;
    first_failure
}

pub(super) async fn unwind_live_state_and_log(
    live: LiveState,
    log_owner: FileLogOwner,
    deadline: tokio::time::Instant,
    first_failure: DaemonError,
) -> DaemonError {
    let LiveState {
        owner,
        state,
        completions,
    } = live;
    drop(completions);
    let (storage_bridge, crypto_bridge) = state.into_bridges();
    tokio::select! {
        _closed = join_bridges(storage_bridge, crypto_bridge) => {}
        () = tokio::time::sleep_until(deadline) => fail_stop_shutdown(),
    }
    let _closed = shutdown_blocking_owners(owner, log_owner, deadline).await;
    first_failure
}

/// Joins the threads that work for the state owner.
pub(super) async fn join_bridges(
    storage_bridge: StorageBridge,
    crypto_bridge: CryptoBridge,
) -> (Result<(), RuntimeError>, Result<(), RuntimeError>) {
    let mut storage_shutdown = storage_bridge.into_shutdown();
    let storage = async {
        loop {
            if let Some(result) = storage_shutdown.try_complete() {
                return result;
            }
            tokio::time::sleep(OWNER_SHUTDOWN_POLL_INTERVAL).await;
        }
    };
    tokio::join!(storage, crypto_bridge.shutdown())
}

pub(super) async fn shutdown_blocking_owners(
    owner: StorageOwner,
    log_owner: FileLogOwner,
    deadline: tokio::time::Instant,
) -> (Result<(), StorageError>, Result<(), RuntimeError>) {
    let mut storage = owner.into_shutdown();
    let mut logs = log_owner.into_shutdown();
    if storage.start().is_err() || logs.start().is_err() {
        fail_stop_shutdown();
    }
    let mut storage_result = None;
    let mut log_result = None;
    loop {
        if storage_result.is_none() {
            storage_result = storage.try_complete();
        }
        if log_result.is_none() {
            log_result = logs.try_complete();
        }
        if let (Some(storage_result), Some(log_result)) = (storage_result, log_result) {
            return (storage_result, log_result);
        }
        let now = tokio::time::Instant::now();
        if now >= deadline {
            fail_stop_shutdown();
        }
        tokio::time::sleep_until(deadline.min(now + OWNER_SHUTDOWN_POLL_INTERVAL)).await;
    }
}
