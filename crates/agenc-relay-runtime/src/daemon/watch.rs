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
use crate::observe::health::Liveness;
use crate::state_core::StateCoreExit;
use crate::supervisor::{Part, SignalEvent};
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
                Some(SignalEvent::Stop) => return Ok(ShutdownTrigger::Signal),
                None => return Err(DaemonError::Ended(Part::Signals)),
            },
            never = &mut reloads => match never {},
            exit = &mut *admin_exited => return Err(admin_exit_failure(exit)),
            action = admin_process.recv() => {
                return match action {
                    Some(AdminProcessAction::Die) => Ok(ShutdownTrigger::CommittedDie),
                    Some(AdminProcessAction::Restart) => Ok(ShutdownTrigger::CommittedRestart),
                    None => Err(DaemonError::Ended(Part::Administration)),
                };
            }
            exit = &mut *state_exited => {
                let gone = DaemonError::Ended(Part::StateOwner);
                return Err(exit.map_or(gone, DaemonError::StateCore));
            }
            exit = &mut *maintenance_exited, if maintenance_running => {
                // It also ends when the state owner is gone, which says itself why.
                if !matches!(exit, Ok(Ok(()))) {
                    return Err(DaemonError::Ended(Part::Maintenance));
                }
                maintenance_running = false;
            }
            _ended = &mut *listener_exited => return Err(DaemonError::Ended(Part::Listeners)),
            _ = progress.tick() => liveness.record_supervisor(monotonic.now()),
        }
    }
}

/// The administration serves as long as the daemon does.
const fn admin_exit_failure(
    exit: Result<Result<(), RuntimeError>, oneshot::error::RecvError>,
) -> DaemonError {
    match exit {
        Ok(Err(error)) => DaemonError::Administration(error),
        Ok(Ok(())) | Err(_) => DaemonError::Ended(Part::Administration),
    }
}

/// What ended the run, if nothing failed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum ShutdownTrigger {
    Signal,
    CommittedDie,
    CommittedRestart,
}
