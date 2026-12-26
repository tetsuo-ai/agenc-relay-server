//! What there is of a relay while it runs.
#![forbid(unsafe_code)]

use std::future::poll_fn;
use std::pin::pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::Context;

use agenc_relay_admin::{AdminClient, AdminPeer, AdminTransport, RelayIdentity};
use agenc_relay_crypto::SigningKey;
use tokio::sync::{Semaphore, mpsc};
use tokio::task::JoinHandle;

use super::super::*;
use super::operator::{Operator, Wire};
use super::support::{OPERATOR, Person, soon};
use super::tap::Tap;
use crate::budget::{BoundedMemoryCharges, MemoryBudget, MemoryBudgetPort as _, MemoryCharge};
use crate::cancel::CancellationToken;
use crate::connection::{ConnectionGeneration, ConnectionResources};
use crate::purpose::ListenerPurpose;
use crate::runtime_config::ReloadOrder;
use crate::state_core::StateCoreExit;
use crate::state_core::inbox::{
    CloseReason, ConnectionClosePort, LifecycleControl, StateCoreMessage, connection_close_channel,
    lifecycle_channel,
};
use crate::sync::Arc;
use crate::test_support::{Observed, StateCoreFixture, TestResult};

/// The state owner while it runs.
pub(super) struct Core {
    task: JoinHandle<StateCoreExit>,
    token: CancellationToken,
    /// It would stop without these.
    _inbox: mpsc::Sender<StateCoreMessage>,
    _closes: ConnectionClosePort,
    _lifecycle: LifecycleControl,
}

impl Core {
    pub(super) fn start(
        fixture: &mut StateCoreFixture,
        token: CancellationToken,
    ) -> TestResult<Self> {
        let mut parts = fixture.take_run_parts()?;
        let (inbox, inbox_receiver) = mpsc::channel(8);
        let (closes, close_inbox) = connection_close_channel();
        let (lifecycle, lifecycle_receiver) = lifecycle_channel();
        let own_token = token.clone();
        let task = tokio::spawn(async move {
            let run = parts.state.run(
                inbox_receiver,
                close_inbox,
                lifecycle_receiver,
                parts.storage,
                parts.storage_reads,
                parts.checkpoints,
                parts.crypto,
                own_token,
            );
            Box::pin(run).await
        });
        Ok(Self {
            task,
            token,
            _inbox: inbox,
            _closes: closes,
            _lifecycle: lifecycle,
        })
    }

    async fn stop(self) -> TestResult {
        self.token.cancel();
        match soon(self.task).await?? {
            StateCoreExit::Cancelled => Ok(()),
            exit => Err(format!("{exit:?}").into()),
        }
    }
}

/// What there is of a relay while it runs.
pub(super) struct Running {
    pub(super) identity: RelayIdentity,
    pub(super) port: AdminTransportPort,
    pub(super) control: AdminLifecycleControl,
    /// What the owner wants of the process.
    pub(super) orders: AdminProcessInbox,
    /// The daemon gets the reloads that operators ask for.
    pub(super) reloads: mpsc::Receiver<ReloadOrder>,
    pub(super) observed: Observed,
    pub(super) tap: Tap,
    pub(super) owner: JoinHandle<Result<(), RuntimeError>>,
    /// How often the owner has looked whether there is something to do.
    pub(super) turns: Arc<AtomicU64>,
    pub(super) carrier: JoinHandle<()>,
    pub(super) core: Core,
    pub(super) token: CancellationToken,
    pub(super) connections: AtomicU64,
}

impl Running {
    /// The operator who may do everything, logged in.
    pub(super) async fn operator(&self) -> TestResult<Operator<'static>> {
        self.log_in(&OPERATOR).await
    }

    pub(super) async fn log_in<'a>(&self, person: &'a Person) -> TestResult<Operator<'a>> {
        let wire = self.connect(person.peer())?;
        Operator::log_in(wire, self.identity, &person.key).await
    }

    /// Tries to log in to a relay without being welcome. The result is what this one says at the
    /// end, and why the connection ends.
    pub(super) async fn fail_to_log_in(
        &self,
        peer: AdminPeer,
        relay: RelayIdentity,
        key: &SigningKey,
    ) -> TestResult<(String, CloseReason)> {
        let mut wire = self.connect(peer)?;
        let challenge = wire.line().await?;
        let transport = AdminTransport::Local;
        let login = AdminClient::log_in(challenge.as_bytes(), relay, transport, key)?;
        wire.send(&login.1).await?;
        let answer = wire.line().await?;
        if answer.starts_with("NOTE") {
            return Err(format!("a login: {answer}").into());
        }
        let (rest, reason) = wire.end().await?;
        Ok((answer + &rest, reason))
    }

    /// A connection on which nobody has said anything.
    pub(super) fn connect(&self, peer: AdminPeer) -> TestResult<Wire> {
        let number = self.connections.fetch_add(1, Ordering::SeqCst);
        let start = AdminConnectionStart {
            generation: ConnectionGeneration::new(number),
            purpose: ListenerPurpose::AdminLocal,
            resources: resources(&MemoryBudget::new(1))?,
            peer,
            port: self.port.clone(),
            token: self.token.child()?,
        };
        let (stream, relay) = tokio::io::duplex(64 * 1_024);
        Ok(Wire {
            stream: tokio::io::BufReader::new(stream),
            task: tokio::spawn(run_admin_connection(relay, start)),
        })
    }

    /// Stops the relay as the daemon does, and returns what was observed.
    pub(super) async fn stop(self) -> TestResult<Observed> {
        soon(self.control.quiesce())
            .await?
            .map_err(|_| "no owner")?;
        soon(self.control.drain()).await?.map_err(|_| "no owner")?;
        soon(self.owner).await???;
        soon(self.carrier).await??;
        self.core.stop().await?;
        Ok(self.observed)
    }

    /// Waits until the owner gives up, and stops the rest. The result is the reason.
    pub(super) async fn ended(self) -> TestResult<(Result<(), RuntimeError>, Observed)> {
        let result = soon(self.owner).await??;
        soon(self.carrier).await??;
        self.core.task.abort();
        let _aborted = self.core.task.await;
        Ok((result, self.observed))
    }

    /// Ends everything at once, as a loss of power does.
    pub(super) async fn crash(self) {
        self.owner.abort();
        self.carrier.abort();
        self.core.task.abort();
        let _aborted = self.owner.await;
        let _aborted = self.carrier.await;
        let _aborted = self.core.task.await;
    }
}

/// Runs a task and counts its turns.
pub(super) async fn counting<T>(turns: Arc<AtomicU64>, task: impl Future<Output = T>) -> T {
    let mut task = pin!(task);
    let turn = |context: &mut Context<'_>| {
        turns.fetch_add(1, Ordering::SeqCst);
        task.as_mut().poll(context)
    };
    poll_fn(turn).await
}

/// What a connection holds. Its memory comes from this budget.
pub(super) fn resources(budget: &MemoryBudget) -> TestResult<ConnectionResources> {
    let charges = BoundedMemoryCharges::new(&[MemoryCharge::fixed(1)])?;
    Ok(ConnectionResources {
        permits: budget.try_acquire_batch(charges)?,
        global_slot: None,
        listener_slot: Arc::new(Semaphore::new(1)).try_acquire_owned()?,
    })
}
