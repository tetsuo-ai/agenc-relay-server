//! Starts the owners, each in its own supervised task.

use std::future::Future;

use tokio::signal::unix::Signal;
use tokio::sync::{mpsc, oneshot};

use super::DaemonError;
use super::live::Completions;
use super::maintenance::run_maintenance;
use super::shutdown::join_bridges;
use crate::RuntimeError;
use crate::admin::{AdminInbox, AdminLifecycleControl, AdminOwner, admin_lifecycle_channel};
use crate::admission::TransportAdmission;
use crate::cancel::CancellationToken;
use crate::federation::AcceptedFederationSocket;
use crate::federation::owner::{
    DialOwnerPlan, FederationControl, LinkOwnerShared, run_accept_owner, run_dial_owner,
};
use crate::listener::{ListenerContext, ListenerControl, ListenerSet, ListenerSpec};
use crate::observe::adapter::RuntimeObserver;
use crate::observe::health::{Liveness, ReadinessGate, ReadinessStage};
use crate::state_core::inbox::{
    ConnectionCloseInbox, LifecycleControl, LifecycleRequest, MAINTENANCE_EVENT_CAPACITY,
    StateCoreMessage, lifecycle_channel,
};
use crate::state_core::{StateCore, StateCoreExit};
use crate::supervisor::{Part, SIGNAL_EVENT_CAPACITY, SignalEvent, Supervisor, run_signal_task};
use crate::sync::Arc;

/// Everything that the owners start with.
pub(super) struct Owners {
    pub(super) listeners: Vec<ListenerSpec>,
    pub(super) context: ListenerContext,
    pub(super) inbox: mpsc::Receiver<StateCoreMessage>,
    pub(super) connection_closes: ConnectionCloseInbox,
    pub(super) admission: Arc<TransportAdmission>,
    pub(super) admin: AdminOwner,
    pub(super) admin_inbox: AdminInbox,
    pub(super) federation: Option<FederationOwner>,
    pub(super) readiness: Arc<ReadinessGate>,
    pub(super) liveness: Arc<Liveness>,
    pub(super) observer: Arc<RuntimeObserver>,
}

/// The owner of the federation links.
pub(super) struct FederationOwner {
    pub(super) shared: Arc<LinkOwnerShared>,
    pub(super) control: FederationControl,
    pub(super) role: FederationRoleOwner,
}

pub(super) enum FederationRoleOwner {
    /// The coordinator takes the connections of its edges.
    Accept(mpsc::Receiver<AcceptedFederationSocket>),
    /// An edge connects to its coordinator.
    Dial(Box<DialOwnerPlan>),
}

/// The running owners: how to reach them and how to notice that one ended.
pub(super) struct RunningOwners {
    pub(super) listeners: ListenerControl,
    pub(super) lifecycle: LifecycleControl,
    pub(super) admin_lifecycle: AdminLifecycleControl,
    pub(super) signals: mpsc::Receiver<SignalEvent>,
    pub(super) admin_exited: oneshot::Receiver<Result<(), RuntimeError>>,
    pub(super) maintenance_exited: oneshot::Receiver<Result<(), RuntimeError>>,
    pub(super) state_exited: oneshot::Receiver<StateCoreExit>,
    pub(super) listener_exited: oneshot::Receiver<()>,
}

impl Owners {
    /// Starts them all. If one does not start, those before it run until the supervisor ends them.
    ///
    /// The order matters: the state owner runs before a link or a listener sends to it, and
    /// signals are handled before the first client connects, so that a stop always goes through
    /// all phases.
    pub(super) async fn start(
        self,
        supervisor: &mut Supervisor,
        mut state: StateCore,
        completions: Completions,
        hangups: Signal,
    ) -> Result<RunningOwners, DaemonError> {
        let (maintenance, maintenance_inbox) = mpsc::channel(MAINTENANCE_EVENT_CAPACITY);
        state.install_maintenance_inbox(maintenance_inbox);
        let (admin_lifecycle, admin_lifecycle_inbox) = admin_lifecycle_channel();
        let (admin, admin_inbox) = (self.admin, self.admin_inbox);
        let (admin_exit, admin_exited) = oneshot::channel();
        supervisor.spawn(Part::Administration, |token| {
            report_exit(
                admin.run(admin_inbox, admin_lifecycle_inbox, token),
                admin_exit,
            )
        })?;
        let (lifecycle, lifecycle_inbox) = lifecycle_channel();
        let (exited, state_exited) = oneshot::channel();
        let (started, state_started) = oneshot::channel();
        let owner = StateOwner {
            state,
            inbox: self.inbox,
            connection_closes: self.connection_closes,
            lifecycle: lifecycle_inbox,
            completions,
            readiness: self.readiness,
            liveness: self.liveness,
            observer: self.observer,
        };
        supervisor.spawn(Part::StateOwner, |token| owner.run(token, started, exited))?;
        let started = state_started.await;
        started.map_err(|_| DaemonError::Ended(Part::StateOwner))?;
        if let Some(federation) = self.federation {
            federation.spawn(supervisor)?;
        }
        let (signal, signals) = mpsc::channel(SIGNAL_EVENT_CAPACITY);
        supervisor.spawn(Part::Signals, |token| {
            run_signal_task(token, hangups, signal)
        })?;
        let (maintenance_exit, maintenance_exited) = oneshot::channel();
        let admission = self.admission;
        supervisor.spawn(Part::Maintenance, |token| {
            report_exit(
                run_maintenance(token, maintenance, admission),
                maintenance_exit,
            )
        })?;
        let set = ListenerSet::start(self.listeners, self.context, &supervisor.root_token())?;
        let listeners = set.control();
        let (listener_exit, listener_exited) = oneshot::channel();
        supervisor.spawn(Part::Listeners, |_token| async move {
            let ended = set.join().await;
            let _sent = listener_exit.send(());
            ended
        })?;
        Ok(RunningOwners {
            listeners,
            lifecycle,
            admin_lifecycle,
            signals,
            admin_exited,
            maintenance_exited,
            state_exited,
            listener_exited,
        })
    }
}

impl FederationOwner {
    fn spawn(self, supervisor: &mut Supervisor) -> Result<(), DaemonError> {
        let Self {
            shared,
            control,
            role,
        } = self;
        supervisor.spawn(Part::Links, |token| async move {
            match role {
                FederationRoleOwner::Accept(sockets) => {
                    run_accept_owner(sockets, shared, control, token).await
                }
                FederationRoleOwner::Dial(plan) => {
                    run_dial_owner(*plan, shared, control, token).await
                }
            }
        })?;
        Ok(())
    }
}

/// Runs an owner and tells how it ended. The daemon learns it before it joins the task.
pub(super) async fn report_exit<F>(
    owner: F,
    exit: oneshot::Sender<Result<(), RuntimeError>>,
) -> Result<(), RuntimeError>
where
    F: Future<Output = Result<(), RuntimeError>>,
{
    let result = owner.await;
    let _sent = exit.send(result);
    result
}

pub(super) struct StateOwner {
    pub(super) state: StateCore,
    pub(super) inbox: mpsc::Receiver<StateCoreMessage>,
    pub(super) connection_closes: ConnectionCloseInbox,
    pub(super) lifecycle: mpsc::Receiver<LifecycleRequest>,
    pub(super) completions: Completions,
    pub(super) readiness: Arc<ReadinessGate>,
    pub(super) liveness: Arc<Liveness>,
    pub(super) observer: Arc<RuntimeObserver>,
}

impl StateOwner {
    /// Runs the state owner to its end, and says when it has started and why it has ended.
    pub(super) async fn run(
        self,
        token: CancellationToken,
        started: oneshot::Sender<()>,
        exited: oneshot::Sender<StateCoreExit>,
    ) -> Result<(), RuntimeError> {
        let Self {
            mut state,
            inbox,
            connection_closes,
            lifecycle,
            completions,
            readiness,
            liveness,
            observer,
        } = self;
        readiness.mark(ReadinessStage::StateCore);
        liveness.record_state_core(state.context().now());
        let _sent = started.send(());
        let exit = state
            .run(
                inbox,
                connection_closes,
                lifecycle,
                completions.storage,
                completions.storage_reads,
                completions.checkpoints,
                completions.crypto,
                token,
            )
            .await;
        readiness.clear(ReadinessStage::StateCore);
        if matches!(exit, StateCoreExit::Indeterminate(_)) {
            observer.storage_indeterminate();
        }
        let (storage_bridge, crypto_bridge) = state.into_bridges();
        join_bridges(storage_bridge, crypto_bridge).await;
        let _sent = exited.send(exit);
        if exit.is_in_order() {
            Ok(())
        } else {
            Err(RuntimeError::InvalidValue)
        }
    }
}
