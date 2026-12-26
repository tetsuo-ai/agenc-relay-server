//! Watches the owners while the daemon serves.

use std::pin::pin;
use std::time::Duration;

use agenc_relay_types::MonotonicClock as _;
use tokio::sync::{Notify, mpsc, oneshot};

use super::DaemonError;
use super::reload::Reloads;
use crate::RuntimeError;
use crate::admin::{AdminProcessAction, AdminProcessInbox};
use crate::clock::SystemMonotonicClock;
use crate::observe::adapter::RuntimeObserver;
use crate::observe::health::Liveness;
use crate::state_core::StateCoreExit;
use crate::supervisor::SignalEvent;
use crate::sync::Arc;

/// What the daemon watches while it runs.
pub(super) struct ShutdownWaitInputs<'a> {
    pub(super) reloads: Reloads,
    pub(super) admin_exited: &'a mut oneshot::Receiver<Result<(), RuntimeError>>,
    pub(super) admin_process: &'a mut AdminProcessInbox,
    pub(super) signals: &'a mut mpsc::Receiver<SignalEvent>,
    pub(super) maintenance_exited: &'a mut oneshot::Receiver<Result<(), RuntimeError>>,
    pub(super) state_exited: &'a mut oneshot::Receiver<StateCoreExit>,
    pub(super) listener_exited: &'a mut oneshot::Receiver<()>,
    pub(super) liveness: Arc<Liveness>,
    pub(super) monotonic: SystemMonotonicClock,
    pub(super) observer: Arc<RuntimeObserver>,
}

/// Serves reloads until a signal, an operator or a failed owner ends the run. A reload that is
/// under way then is given up: the next start reads the configuration anyway.
pub(super) async fn wait_for_shutdown(
    inputs: ShutdownWaitInputs<'_>,
) -> Result<ShutdownTrigger, DaemonError> {
    let ShutdownWaitInputs {
        reloads,
        admin_exited,
        admin_process,
        signals,
        maintenance_exited,
        state_exited,
        listener_exited,
        liveness,
        monotonic,
        observer,
    } = inputs;
    let mut progress = tokio::time::interval(Duration::from_secs(5));
    progress.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut maintenance_running = true;
    // Signals that come during a reload ask for one more, however many they are.
    let reload_signal = Notify::new();
    let mut reloads = pin!(reloads.serve(&reload_signal));
    loop {
        tokio::select! {
            biased;
            signal = signals.recv() => match signal {
                Some(SignalEvent::Reload) => reload_signal.notify_one(),
                Some(SignalEvent::Terminate | SignalEvent::Interrupt) => {
                    return Ok(ShutdownTrigger::Signal);
                }
                None => return Err(DaemonError::TaskFailed),
            },
            never = &mut reloads => match never {},
            exit = &mut *admin_exited => return Err(admin_exit_failure(exit)),
            action = admin_process.recv() => {
                return match action {
                    Some(AdminProcessAction::Die) => Ok(ShutdownTrigger::CommittedDie),
                    Some(AdminProcessAction::Restart) => Ok(ShutdownTrigger::CommittedRestart),
                    None => Err(DaemonError::TaskFailed),
                };
            }
            exit = &mut *state_exited => return Err(state_completion_failure(exit, &observer)),
            exit = &mut *maintenance_exited, if maintenance_running => {
                if let Some(error) = maintenance_completion_failure(exit) {
                    return Err(error);
                }
                maintenance_running = false;
            }
            _ended = &mut *listener_exited => return Err(DaemonError::TaskFailed),
            _ = progress.tick() => liveness.record_supervisor(monotonic.now()),
        }
    }
}

/// The administration serves as long as the daemon does.
pub(super) const fn admin_exit_failure(
    exit: Result<Result<(), RuntimeError>, oneshot::error::RecvError>,
) -> DaemonError {
    match exit {
        Ok(Err(error)) => DaemonError::Administration(error),
        Ok(Ok(())) | Err(_) => DaemonError::TaskFailed,
    }
}

pub(super) fn maintenance_completion_failure(
    completion: Result<Result<(), RuntimeError>, oneshot::error::RecvError>,
) -> Option<DaemonError> {
    match completion {
        Ok(Ok(())) => None,
        Ok(Err(_)) | Err(_) => Some(DaemonError::TaskFailed),
    }
}

pub(super) fn state_completion_failure(
    completion: Result<StateCoreExit, oneshot::error::RecvError>,
    observer: &RuntimeObserver,
) -> DaemonError {
    if matches!(completion, Ok(StateCoreExit::Indeterminate(_))) {
        observer.storage_indeterminate();
    }
    match completion {
        Ok(exit) => DaemonError::StateCore(exit),
        Err(_) => DaemonError::TaskFailed,
    }
}

/// What ended the run, if nothing failed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum ShutdownTrigger {
    Signal,
    CommittedDie,
    CommittedRestart,
}
