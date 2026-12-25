//! Watches the owners while the daemon serves.

use std::path::Path;
use std::time::Duration;

use agenc_relay_storage::StoragePort;
use agenc_relay_types::MonotonicClock as _;
use tokio::sync::{mpsc, oneshot};

use super::DaemonError;
use super::reload::{
    PendingReloadWork, ReloadActivationFuture, ReloadPreparationFuture, observe_activation,
    reload_activation_future, reload_preparation_future,
};
use crate::RuntimeError;
use crate::admin::{AdminProcessAction, AdminProcessInbox};
use crate::clock::SystemMonotonicClock;
use crate::observe::adapter::RuntimeObserver;
use crate::observe::events::ReloadRefusalReason;
use crate::observe::health::Liveness;
use crate::runtime_config::{
    PreparedReload, ReloadOutcome, ReloadPort, ReloadPreparationInbox, ReloadPreparationReply,
    ReloadPrepareFailure, RuntimeConfigHandle,
};
use crate::state_core::StateCoreExit;
use crate::supervisor::SignalEvent;
use crate::sync::Arc;

/// What the daemon watches while it runs.
pub(super) struct ShutdownWaitInputs<'a> {
    pub(super) config_path: &'a Path,
    pub(super) runtime_config: &'a RuntimeConfigHandle,
    pub(super) reload: &'a ReloadPort,
    pub(super) reload_preparation: &'a mut ReloadPreparationInbox,
    pub(super) admin_exited: &'a mut oneshot::Receiver<Result<(), RuntimeError>>,
    pub(super) admin_process: &'a mut AdminProcessInbox,
    pub(super) storage: &'a StoragePort,
    pub(super) signals: &'a mut mpsc::Receiver<SignalEvent>,
    pub(super) maintenance_exited: &'a mut oneshot::Receiver<Result<(), RuntimeError>>,
    pub(super) state_exited: &'a mut oneshot::Receiver<StateCoreExit>,
    pub(super) listener_exited: &'a mut oneshot::Receiver<()>,
    pub(super) liveness: Arc<Liveness>,
    pub(super) monotonic: SystemMonotonicClock,
    pub(super) observer: Arc<RuntimeObserver>,
}

/// Why the run ends, and the reload that was under way.
pub(super) struct ShutdownWaitResult {
    pub(super) trigger: Result<ShutdownTrigger, DaemonError>,
    pub(super) pending_reload: PendingReloadWork,
}

/// Serves reloads until a signal, an operator or a failed owner ends the run.
pub(super) async fn wait_for_shutdown(inputs: ShutdownWaitInputs<'_>) -> ShutdownWaitResult {
    let ShutdownWaitInputs {
        config_path,
        runtime_config,
        reload,
        reload_preparation,
        admin_exited,
        admin_process,
        storage,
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
    progress.tick().await;
    liveness.record_supervisor(monotonic.now());
    let mut preparation: Option<ReloadPreparationFuture> = None;
    let mut preparation_origin = None;
    let mut activation: Option<ReloadActivationFuture> = None;
    let mut pending_sighup = false;
    let mut maintenance_running = true;
    let trigger = loop {
        let event = tokio::select! {
            biased;
            signal = signals.recv() => Some(SupervisorEvent::Signal(signal)),
            request = reload_preparation.recv() => {
                Some(SupervisorEvent::ReloadPreparation(request))
            },
            result = async {
                match preparation.as_mut() {
                    Some(future) => future.await,
                    None => std::future::pending().await,
                }
            }, if preparation.is_some() => Some(SupervisorEvent::Prepared(result)),
            outcome = async {
                match activation.as_mut() {
                    Some(future) => future.await,
                    None => std::future::pending().await,
                }
            }, if activation.is_some() => Some(SupervisorEvent::Activated(outcome)),
            () = runtime_config.wait_for_reload_idle(),
                if pending_sighup && preparation.is_none() && activation.is_none() => {
                    Some(SupervisorEvent::ReloadIdle)
                },
            exit = &mut *admin_exited => Some(SupervisorEvent::Admin(exit)),
            process = admin_process.recv() => Some(SupervisorEvent::AdminProcess(process)),
            exit = &mut *state_exited => Some(SupervisorEvent::State(exit)),
            maintenance = &mut *maintenance_exited, if maintenance_running => {
                Some(SupervisorEvent::Maintenance(maintenance))
            },
            _listener = &mut *listener_exited => Some(SupervisorEvent::Listener),
            _ = progress.tick() => None,
        };
        let Some(event) = event else {
            liveness.record_supervisor(monotonic.now());
            continue;
        };
        match event {
            SupervisorEvent::Signal(Some(SignalEvent::Reload)) => {
                if preparation.is_some() || activation.is_some() || pending_sighup {
                    pending_sighup = true;
                } else {
                    preparation = Some(reload_preparation_future(
                        config_path,
                        runtime_config,
                        storage,
                    ));
                    preparation_origin = Some(ReloadPreparationOrigin::Signal);
                }
            }
            SupervisorEvent::ReloadPreparation(Some(reply)) => {
                if preparation.is_some() || activation.is_some() || pending_sighup {
                    reply.send(Err(ReloadPrepareFailure::Busy));
                } else {
                    preparation = Some(reload_preparation_future(
                        config_path,
                        runtime_config,
                        storage,
                    ));
                    preparation_origin = Some(ReloadPreparationOrigin::Admin(reply));
                }
            }
            SupervisorEvent::Prepared(result) => {
                preparation = None;
                match preparation_origin.take() {
                    Some(ReloadPreparationOrigin::Signal) => match result {
                        Ok(prepared) => match prepared.raised_limit() {
                            None => activation = Some(reload_activation_future(reload, prepared)),
                            raised => {
                                observer.reload_refused(ReloadRefusalReason::LimitRaised, raised);
                            }
                        },
                        Err(ReloadPrepareFailure::Busy) => pending_sighup = true,
                        Err(failure) => {
                            observer.reload_refused(failure.reason(), failure.setting());
                        }
                    },
                    Some(ReloadPreparationOrigin::Admin(reply)) => reply.send(result),
                    None => break Err(DaemonError::TaskFailed),
                }
            }
            SupervisorEvent::Activated(outcome) => {
                observe_activation(&observer, outcome);
                activation = None;
            }
            SupervisorEvent::ReloadIdle => {
                pending_sighup = false;
                preparation = Some(reload_preparation_future(
                    config_path,
                    runtime_config,
                    storage,
                ));
                preparation_origin = Some(ReloadPreparationOrigin::Signal);
            }
            SupervisorEvent::Signal(Some(SignalEvent::Terminate | SignalEvent::Interrupt)) => {
                break Ok(ShutdownTrigger::Signal);
            }
            SupervisorEvent::AdminProcess(Some(AdminProcessAction::Die)) => {
                break Ok(ShutdownTrigger::CommittedDie);
            }
            SupervisorEvent::AdminProcess(Some(AdminProcessAction::Restart)) => {
                break Ok(ShutdownTrigger::CommittedRestart);
            }
            SupervisorEvent::Admin(exit) => {
                break Err(admin_exit_failure(exit));
            }
            SupervisorEvent::State(completion) => {
                break Err(state_completion_failure(completion, observer.as_ref()));
            }
            SupervisorEvent::Maintenance(completion) => {
                if let Some(error) = maintenance_completion_failure(completion) {
                    break Err(error);
                }
                maintenance_running = false;
            }
            SupervisorEvent::Signal(None)
            | SupervisorEvent::ReloadPreparation(None)
            | SupervisorEvent::AdminProcess(None)
            | SupervisorEvent::Listener => {
                break Err(DaemonError::TaskFailed);
            }
        }
    };
    let observe_discarded_signal_preparation =
        matches!(preparation_origin, Some(ReloadPreparationOrigin::Signal));
    if let Some(ReloadPreparationOrigin::Admin(reply)) = preparation_origin {
        reply.send(Err(ReloadPrepareFailure::Unavailable));
    }
    ShutdownWaitResult {
        trigger,
        pending_reload: PendingReloadWork {
            preparation,
            observe_discarded_signal_preparation,
            activation,
        },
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
pub(super) enum ShutdownTrigger {
    Signal,
    CommittedDie,
    CommittedRestart,
}

enum SupervisorEvent {
    Signal(Option<SignalEvent>),
    ReloadPreparation(Option<ReloadPreparationReply>),
    Prepared(Result<PreparedReload, ReloadPrepareFailure>),
    Activated(ReloadOutcome),
    ReloadIdle,
    AdminProcess(Option<AdminProcessAction>),
    Admin(Result<Result<(), RuntimeError>, oneshot::error::RecvError>),
    Maintenance(Result<Result<(), RuntimeError>, oneshot::error::RecvError>),
    State(Result<StateCoreExit, oneshot::error::RecvError>),
    Listener,
}

enum ReloadPreparationOrigin {
    Signal,
    Admin(ReloadPreparationReply),
}
