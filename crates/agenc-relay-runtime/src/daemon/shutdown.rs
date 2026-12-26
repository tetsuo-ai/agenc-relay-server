//! Stops the daemon in phases.

use std::io::{self, Write as _};
use std::path::Path;
use std::pin::pin;
use std::time::Duration;

use agenc_relay_config::ShutdownPhases;
use agenc_relay_storage::StorageShutdown;
use tokio::sync::{mpsc, oneshot};
use tokio::time::{sleep, timeout};

use super::watch::ShutdownTrigger;
use super::{DaemonError, DaemonExit, finish_daemon_run};
use crate::admin::AdminLifecycleControl;
use crate::bridge::crypto::CryptoBridge;
use crate::bridge::storage::StorageBridge;
use crate::listener::ListenerControl;
use crate::observe::adapter::RuntimeObserver;
use crate::observe::health::{ReadinessGate, ReadinessStage};
use crate::observe::log::FileLogOwner;
use crate::offline::describe_daemon_error;
use crate::state_core::StateCoreExit;
use crate::state_core::inbox::{LifecycleControl, LifecyclePhase};
use crate::supervisor::{
    CRASH_EXIT_CODE, Part, ShutdownHooks, ShutdownPhase, SignalEvent, Supervisor, exit_process,
    run_shutdown,
};
use crate::sync::Arc;

/// The time between two looks at whether a thread has ended.
const POLL_INTERVAL: Duration = Duration::from_millis(1);

/// Everything that a stop ends.
pub(super) struct RuntimeShutdownHooks {
    pub(super) storage: StorageShutdown,
    pub(super) log: FileLogOwner,
    pub(super) supervisor: Supervisor,
    pub(super) listeners: ListenerControl,
    pub(super) listener_exited: oneshot::Receiver<()>,
    pub(super) admin: AdminLifecycleControl,
    pub(super) lifecycle: LifecycleControl,
    pub(super) state_exited: oneshot::Receiver<StateCoreExit>,
    pub(super) readiness: Arc<ReadinessGate>,
    pub(super) observer: Arc<RuntimeObserver>,
}

impl ShutdownHooks for RuntimeShutdownHooks {
    async fn run(&mut self, phase: ShutdownPhase, limit: Duration) -> Result<(), Part> {
        self.observer.shutdown_phase(phase);
        match phase {
            ShutdownPhase::Quiesce => {
                self.readiness.clear(ReadinessStage::StateCore);
                self.listeners.stop_accepting();
                self.listeners.wait_accept_stopped().await;
                // Both have to stop, whatever becomes of the other one.
                let administration = self.admin.quiesce().await;
                self.ask_state_owner(LifecyclePhase::Quiesce).await?;
                administration.map_err(|_| Part::Administration)
            }
            ShutdownPhase::Drain => {
                let administration = self.admin.drain().await;
                self.ask_state_owner(LifecyclePhase::Drain).await?;
                administration.map_err(|_| Part::Administration)
            }
            ShutdownPhase::Flush => self.end_connections(limit / 2).await,
            ShutdownPhase::Stop => self.stop().await,
        }
    }
}

impl RuntimeShutdownHooks {
    /// Goes through the phases, and says how the run of the daemon has ended. It does not return if
    /// a part of the relay still runs after the last phase.
    pub(super) async fn shut_down(
        mut self,
        trigger: Result<ShutdownTrigger, DaemonError>,
        phases: ShutdownPhases,
        signals: &mut mpsc::Receiver<SignalEvent>,
        config_file: &Path,
    ) -> Result<DaemonExit, DaemonError> {
        let report = run_shutdown(phases, &mut self, signals).await;
        let stopped = match (self.state_exited.try_recv(), report.problem) {
            // Why it ended says more than which phase has missed it.
            (Ok(exit), _) if !exit.is_in_order() => Err(DaemonError::StateCore(exit)),
            (_, Some(problem)) => Err(DaemonError::Shutdown(problem)),
            _ => Ok(()),
        };
        match finish_daemon_run(trigger, stopped) {
            Err(error) if !report.is_over => give_up(config_file, &error),
            ended => ended,
        }
    }

    /// Waits until the state owner is done with a phase.
    async fn ask_state_owner(&self, phase: LifecyclePhase) -> Result<(), Part> {
        let done = self.lifecycle.request(phase).await;
        done.map_err(|_| Part::StateOwner)
    }

    /// Waits until all connections have ended. Clients that take longer than `patience` to read
    /// their last lines are cut off, because nobody but the operator decides when a relay stops.
    async fn end_connections(&mut self, patience: Duration) -> Result<(), Part> {
        let listeners = self.listeners.clone();
        let mut ended = pin!(self.wait_for_connections());
        match timeout(patience, &mut ended).await {
            Ok(ended) => ended,
            Err(_) => {
                listeners.cancel_connections();
                ended.await
            }
        }
    }

    async fn wait_for_connections(&mut self) -> Result<(), Part> {
        self.ask_state_owner(LifecyclePhase::Flush).await?;
        // The listeners end when every connection has written its last line. If they had ended
        // before the stop, the daemon has heard of it already.
        if self.listener_exited.is_terminated() {
            return Ok(());
        }
        let ended = (&mut self.listener_exited).await;
        ended.map_err(|_| Part::Listeners)
    }

    /// Ends all tasks, and closes the database and the log.
    async fn stop(&mut self) -> Result<(), Part> {
        // The state owner leaves unfinished what it does. If it is gone already, its task says how
        // it ended.
        let _stopped = self.ask_state_owner(LifecyclePhase::Stop).await;
        self.supervisor.cancel();
        let joined = self.supervisor.join_all().await;
        self.close_files().await;
        joined
    }

    /// Closes the database and writes the log out, each as fast as its disk is.
    async fn close_files(&mut self) {
        loop {
            let is_closed = self.storage.is_complete();
            let has_log_ended = self.log.try_stop();
            if is_closed && has_log_ended {
                return;
            }
            sleep(POLL_INTERVAL).await;
        }
    }
}

/// Ends the process although a part of the relay still runs, perhaps because a disk hangs. Every
/// other way to end would wait for that part.
fn give_up(config_file: &Path, reason: &DaemonError) -> ! {
    let reason = describe_daemon_error(config_file, reason);
    let _written = writeln!(io::stderr(), "arcd: {reason}");
    exit_process(CRASH_EXIT_CODE)
}

/// Waits for the threads that work for the state owner.
pub(super) async fn join_bridges(storage_bridge: StorageBridge, crypto_bridge: CryptoBridge) {
    let storage_shutdown = storage_bridge.into_shutdown();
    let storage = async {
        while !storage_shutdown.is_complete() {
            sleep(POLL_INTERVAL).await;
        }
    };
    tokio::join!(storage, crypto_bridge.shutdown());
}
