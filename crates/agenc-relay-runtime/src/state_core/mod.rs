//! The single state owner and its inbound message contract.
//!
//! `StateCore` is one actor that owns every mutable protocol datum: the
//! domain state, the session table, the rate buckets, the timer heap, the
//! durable before-image index, and the one pending mutation batch. It
//! consumes the bounded inbox, the sole storage completion receiver, the
//! crypto completion receiver, and its own timers. Command handling is
//! delegated to a [`CommandRouter`] so registration, channel, and admin
//! composition plug in without touching the loop or the durable path.

pub(crate) mod admin;
mod admin_history;
mod admin_show;
pub mod client_input;
pub(crate) mod close_notice;
pub mod durable;
pub(crate) mod edge_checkpoint;
pub mod fanout;
pub(crate) mod history;
pub mod inbox;
pub(crate) mod local_join;
mod pending;
pub(crate) mod presence;
pub mod projector;
pub(crate) mod query_usage;
pub mod reconstruct;
mod refusals;
mod requests;
pub(crate) mod secret_floor;
pub mod session;
pub mod timers;
pub(crate) mod whowas;

use std::fmt;
use std::time::Duration;

use agenc_relay_admin::{
    AdminAuditCheckpoint, AdminAuditEvent, AdminAuditEventTbs, AdminAuditPhase, AdminCommand,
};
use agenc_relay_client_wire::{MessageParseError, ParsedMessage, WireMessage, numeric_reply};
use agenc_relay_crypto::OpenedStoragePlaintext;
use agenc_relay_domain::{
    ApplyReceipt, DomainError, DomainEvent, DomainState, MutationPlan, OperationalLimits,
    OperationalUsage, PersistencePolicy,
};
use agenc_relay_storage::{
    CheckpointOutcome, CheckpointReceipt, CommitOutcome, CommitReceipt, ReadPlan, SealedRecord,
    StorageError, StorageLimitWriter, StoredKey, TableId,
};
use agenc_relay_types::{
    ClockError, EntropySource, MonotonicClock, MonotonicTick, ServerId, TransactionId, UserId,
    UtcMillisecond, UtcSecond, WallClock,
};
use tokio::sync::{mpsc, oneshot};
use tokio::time::Instant;

pub(crate) use admin::{
    AdminCoreFailure, AdminCoreInbox, AdminCorePort, AdminCoreResult, AdminCoreSnapshot,
    AdminMutation, PeerLink, PeerLinks, admin_core_channel,
};
pub(crate) use admin_show::{Shown, ShownAccount, ShownChannel, ShownEncryptedChannel, ShownUser};
pub use pending::StagedOrigin;
#[cfg(test)]
mod fixture;

use crate::RuntimeError;
use crate::admission::{
    BucketDemand, BucketKey, BucketKind, BucketTable, OverloadClass, PrefixRegistry, RateLimits,
    has_evicted_enough, sort_for_eviction,
};
use crate::bridge::crypto::{CryptoBridge, CryptoJobOutput};
use crate::bridge::storage::{BridgeFailure, STORAGE_HANDOFF_CAPACITY, StorageBridge, SubmitError};
use crate::bridge::{
    CryptoCompletionMessage, StorageCheckpointCompletionMessage, StorageCheckpointId,
    StorageCompletionMessage, StorageReadCompletionMessage, StorageReadId,
};
use crate::budget::{
    BoundedMemoryCharges, MemoryBudget, MemoryBudgetPort, MemoryCharge, MemoryPermitBatch,
};
use crate::cancel::CancellationToken;
use crate::connection::objects::RequestPort;
use crate::connection::reader::ClientLinePermit;
use crate::connection::sink::{QuerySnapshotPermit, QueryTotals};
use crate::connection::{ConnectionGeneration, FlushAcknowledgement, ServiceRequest};
use crate::conversations::{CONVERSATION_FIGURES, Conversations, KeepLimits, Update};
use crate::federation::FederationInbound;
use crate::federation::link::{INBOUND_QUEUE_ITEMS, LinkHandle, room_on_any};
use crate::mutation_render::session_end_notice;
use crate::observe::adapter::RuntimeObserver;
use crate::observe::health::Liveness;
use crate::observe::metrics::ResultClass;
use crate::runtime_config::{
    AuditedReloadResult, AuditedReloadStart, PreparedReload, ReloadActivation, ReloadCoreInbox,
    ReloadCoreRequest, ReloadOutcome, ReloadRejection, RuntimeConfigHandle, RuntimeConfigSnapshot,
    RuntimeResourceLimits,
};
use crate::state_core::admin::AdminCoreRequest;
use crate::state_core::durable::{
    AccountingCeilings, AdminMutationAfterImage, DurableIndex, HeadCounters, IndexUpdate,
    KeyDeriver, ProjectedBatch, RecordWrite, project_admin_audit_retention, project_admin_event,
    project_batch,
};
use crate::state_core::fanout::{
    FanoutCommitReport, FanoutFrame, FanoutRefused, FanoutRequest, FanoutReservation, FanoutTarget,
    reserve_bounded, reserve_query,
};
use crate::state_core::inbox::{
    CloseReason, ConnectionCloseInbox, ConnectionOpenOutcome, LifecycleFailure, LifecyclePhase,
    LifecycleRequest, LifecycleResult, MaintenanceEvent, PhysicalCloseNotice, SourceAddressKey,
    StateCoreMessage,
};
use crate::state_core::pending::{PendingBatch, StagedPlan};
use crate::state_core::projector::{FederationProjector, OutboundEvent, PendingProjection};
use crate::state_core::reconstruct::Reconstruction;
use crate::state_core::refusals::StorageRefusals;
use crate::state_core::requests::{Turns, next_request};
use crate::state_core::session::SessionTable;
use crate::state_core::timers::{DriftMonitor, DriftTransition, TimerEntry, TimerHeap};
use crate::sync::Arc;
use agenc_relay_domain::federation::{EdgeReplica, MutationContext, SessionHideKind};

/// The numeric a registered session receives for an unknown command.
const ERR_UNKNOWNCOMMAND: u16 = 421;
/// The numeric an unregistered connection receives for a post-registration
/// command.
const ERR_NOTREGISTERED: u16 = 451;
/// Owner progress cadence used by authenticated liveness.
const PROGRESS_INTERVAL: Duration = Duration::from_secs(5);
/// Bounded cadence used only while orderly connection flushes are pending.
const SHUTDOWN_FLUSH_POLL: Duration = Duration::from_millis(10);
/// How long the relay's own work waits after storage has refused some of it.
const TIDYING_PAUSE_MILLIS: u64 = 1_000;

/// Fixed configuration the state owner runs with.
pub struct StateCoreConfig {
    /// The server prefix used on every rendered frame.
    pub server_prefix: String,
    /// The configured rate rows.
    pub rate_limits: RateLimits,
    /// The configured storage ceilings.
    pub ceilings: AccountingCeilings,
    /// How much is kept of encrypted conversations.
    pub(crate) conversation_limits: KeepLimits,
    /// Content-loaded public message of the day.
    pub motd: Option<Arc<str>>,
    /// Content-loaded public ADMIN/INFO text.
    pub public_info: Option<Arc<str>>,
    /// `privacy.secret_lookup_floor_milliseconds`: the
    /// minimum time a concealed or missing JOIN, NAMES, TOPIC, or MODE
    /// target takes to answer. Restart-only; zero disables the floor.
    pub secret_lookup_floor_millis: u64,
}

/// The explicit clocks StateCore consults.
pub struct StateCoreClocks {
    /// Monotonic ticks for every duration and deadline.
    pub monotonic: Box<dyn MonotonicClock + Send>,
    /// Wall time only for displayed and durable timestamps.
    pub wall: Box<dyn WallClock + Send>,
}

/// Everything a state owner is built from.
pub struct StateCoreInputs {
    /// Fixed configuration.
    pub config: StateCoreConfig,
    /// The reconstructed domain state, index, and head counters.
    pub reconstruction: Reconstruction,
    /// The key deriver bound to the open database.
    pub keys: KeyDeriver,
    /// The storage bridge; its completion receiver is passed to `run`.
    pub bridge: StorageBridge,
    /// The crypto bridge; its completion receiver is passed to `run`.
    pub crypto: CryptoBridge,
    /// The process-wide memory budget.
    pub budget: Arc<MemoryBudget>,
    /// Process-wide progress counters shared with authenticated health.
    pub liveness: Arc<Liveness>,
    /// The explicit clocks.
    pub clocks: StateCoreClocks,
    /// The entropy source for identities and keys.
    pub entropy: Box<dyn EntropySource + Send>,
    /// The command router.
    pub router: Box<dyn CommandRouter>,
    /// The sole writer for storage ceilings applied at reload safe points.
    pub storage_limit_writer: StorageLimitWriter,
    /// The message history, if this node keeps one.
    pub(crate) history: Option<history::HistoryState>,
    /// What tells the edges of a coordinator about every change.
    pub(crate) projector: Option<FederationProjector>,
    /// Keeps the figures and the log of the relay. The router may have something to tell as soon
    /// as it starts.
    pub observer: Option<Arc<RuntimeObserver>>,
}

/// What a router asks the loop to do after handling one line.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RouteOutcome {
    /// Keep serving the connection.
    Continue,
    /// Close the connection for the given reason.
    Close(CloseReason),
}

/// How a line of a client counts for the figures.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum LineKind {
    Command,
    /// A command that is a step of a login.
    Login,
    /// The end of a connection is no command.
    End,
}

/// What stays of a client's line until it is answered: how it counts for the figures, and its
/// place among the lines that the reader of its connection may have taken.
#[must_use = "a command observation must be completed or transferred to pending work"]
pub struct CommandObservation {
    kind: LineKind,
    _place: Option<ClientLinePermit>,
}

impl CommandObservation {
    pub(crate) fn of(message: &ParsedMessage, place: Option<ClientLinePermit>) -> Self {
        let kind = if message.fault() == Some(MessageParseError::EndOfStream) {
            LineKind::End
        } else if message.command() == "AUTHENTICATE" {
            LineKind::Login
        } else {
            LineKind::Command
        };
        Self {
            kind,
            _place: place,
        }
    }

    /// Some command.
    #[cfg(test)]
    const fn command() -> Self {
        Self {
            kind: LineKind::Command,
            _place: None,
        }
    }
}

/// The command boundary composition stages plug into.
///
/// Every method receives the state owner's context; the loop itself never
/// interprets a command. Default hooks do nothing so a router only
/// implements what it owns.
pub trait CommandRouter: Send {
    /// Starts fail-closed work reconstructed before the live loop accepts
    /// command authority.
    fn startup(&mut self, _context: &mut StateCoreContext) {}

    /// The node shuts down, and all storage work that was admitted is settled.
    fn begin_shutdown(&mut self, _context: &mut StateCoreContext) {}

    /// Handles one parsed line from an admitted connection.
    fn route(
        &mut self,
        context: &mut StateCoreContext,
        generation: ConnectionGeneration,
        message: ParsedMessage,
        observation: CommandObservation,
    ) -> RouteOutcome;

    /// A connection was admitted and recorded.
    fn connection_opened(
        &mut self,
        _context: &mut StateCoreContext,
        _generation: ConnectionGeneration,
    ) {
    }

    /// Whether lines of a client are still being carried out. If it has left, its connection is
    /// removed after them.
    fn has_lines_of(&self, _context: &StateCoreContext, _generation: ConnectionGeneration) -> bool {
        false
    }

    /// A connection left and was removed.
    fn connection_closed(
        &mut self,
        _context: &mut StateCoreContext,
        _generation: ConnectionGeneration,
        _reason: CloseReason,
    ) {
    }

    /// A crypto job completed. The loop only calls this with no batch
    /// pending, so the router may stage a plan.
    fn crypto_completed(
        &mut self,
        _context: &mut StateCoreContext,
        _message: CryptoCompletionMessage<CryptoJobOutput>,
    ) {
    }

    /// A bounded storage read completed. The loop only calls this with no
    /// batch pending, so the router may stage a plan.
    fn storage_read_completed(
        &mut self,
        _context: &mut StateCoreContext,
        _message: StorageReadCompletionMessage,
    ) {
    }

    /// A timer became due.
    fn timer_fired(&mut self, _context: &mut StateCoreContext, _entry: TimerEntry) {}

    /// Storage has refused the batch, and nothing has changed.
    fn batch_rejected(
        &mut self,
        _context: &mut StateCoreContext,
        _origin: Option<StagedOrigin>,
        _error: StorageError,
    ) {
    }

    /// The plan of a batch is stored and visible.
    fn batch_applied(&mut self, _context: &mut StateCoreContext) {}

    /// Storage is free for the next batch: the last one is applied or
    /// rejected, or an administrative change is done. Whoever was refused
    /// with [`StageRefused::Busy`] can try again.
    fn batch_settled(&mut self, _context: &mut StateCoreContext) {}

    /// A client sends a request for the encrypted chats. The answer goes to its
    /// sink and carries the number of the request. The next request of this
    /// client comes only once that answer is written. The loop only calls this
    /// with no batch pending, so the router may stage a plan.
    fn requested(&mut self, _context: &mut StateCoreContext, _request: ServiceRequest) {}

    /// Whether [`Self::work`] has something to do now.
    fn has_work(&self, _context: &StateCoreContext) -> bool {
        false
    }

    /// Does a piece of the work that is not a line of a client. The loop only
    /// calls this with no batch pending, so the router may stage a plan. This
    /// and the requests on one side and the lines of the clients on the other
    /// take turns.
    fn work(&mut self, _context: &mut StateCoreContext) {}

    /// Applies already prepared router policy at the same safe point as the
    /// StateCore-owned ceilings. Implementations must not allocate or await.
    fn config_reloaded(
        &mut self,
        _context: &mut StateCoreContext,
        _snapshot: &RuntimeConfigSnapshot,
    ) {
    }

    /// Whether no router-owned asynchronous operation straddles a reload.
    fn reload_ready(&self) -> bool {
        true
    }

    /// Maintenance is due.
    fn maintenance(&mut self, _context: &mut StateCoreContext, _event: MaintenanceEvent) {}

    /// One federation link delivered an event, frame, or object. The loop
    /// only calls this at a safe point with no batch pending, so the router
    /// may stage exactly one durable plan per message.
    fn federation_inbound(&mut self, _context: &mut StateCoreContext, _message: FederationInbound) {
    }

    /// What an edge knows of the network. No other relay has a copy.
    fn edge_replica(&self) -> Option<&EdgeReplica> {
        None
    }

    /// Whether something waits for the turn of the links: what they have
    /// brought, or other work for them. The loop then calls
    /// [`Self::continue_federation`].
    fn has_federation_work(&self) -> bool {
        false
    }

    /// Whether the loop may take the next messages of the links before that.
    fn takes_link_messages(&self) -> bool {
        !self.has_federation_work()
    }

    /// The links with something to send that waits until they have room. The
    /// loop calls [`Self::continue_federation`] when one of them has it.
    fn links_without_room(&self) -> Vec<LinkHandle> {
        Vec::new()
    }

    /// The link messages that had arrived together are handed over. The
    /// router can store what they have in common in one batch, unless the
    /// last of them opened one.
    fn continue_federation(&mut self, _context: &mut StateCoreContext) {}

    /// Whether there is something to do that nobody waits for. The loop calls
    /// [`Self::continue_idle_work`] when it has nothing else to do.
    fn has_idle_work(&self) -> bool {
        false
    }

    /// Does a part of the work that nobody waits for, at most one batch.
    fn continue_idle_work(&mut self, _context: &mut StateCoreContext) {}

    /// The six `STATS FEDERATION` values when a federation role is
    /// attached; `None` keeps every field zero.
    fn federation_stats(&self) -> Option<[u64; 6]> {
        None
    }

    /// How many bytes wait for the links, and how many may wait.
    fn link_queue_bytes(&self) -> [u64; 2] {
        [0; 2]
    }

    /// The figures of `STATS CONVERSATIONS`. They are zero where the relay does not keep the
    /// conversations.
    fn conversation_stats(&self, _context: &StateCoreContext) -> [u64; CONVERSATION_FIGURES] {
        [0; CONVERSATION_FIGURES]
    }

    /// Locks a relay out, or lets it in again. Only a coordinator can. The answer comes when this
    /// is stored.
    fn set_quarantine(
        &mut self,
        _context: &mut StateCoreContext,
        _server: ServerId,
        _is_locked_out: bool,
        reply: oneshot::Sender<AdminCoreResult>,
    ) {
        let _sent = reply.send(Err(AdminCoreFailure::InvalidTarget));
    }

    /// What the links to the other relays do.
    fn peer_links(&self) -> PeerLinks {
        PeerLinks::new()
    }

    /// An operator ends the session of a user who is connected to an edge.
    /// `false` if there is none.
    fn end_user_of_edge(&mut self, _context: &mut StateCoreContext, _user: UserId) -> bool {
        false
    }
}

/// The router installed before composition: every line is unknown.
pub struct DefaultRouter;

impl CommandRouter for DefaultRouter {
    fn route(
        &mut self,
        context: &mut StateCoreContext,
        generation: ConnectionGeneration,
        message: ParsedMessage,
        observation: CommandObservation,
    ) -> RouteOutcome {
        let registered = context
            .sessions()
            .connection(generation)
            .is_some_and(|entry| entry.session().is_some());
        let reply = if registered {
            numeric_reply(
                context.server_prefix(),
                ERR_UNKNOWNCOMMAND,
                "*",
                &[message.command()],
                Some("Unknown command"),
            )
        } else {
            numeric_reply(
                context.server_prefix(),
                ERR_NOTREGISTERED,
                "*",
                &[],
                Some("You have not registered"),
            )
        };
        let result = match reply {
            Ok(frame) => {
                if context.send_to(generation, vec![frame]).is_ok() {
                    ResultClass::Rejected
                } else {
                    ResultClass::Busy
                }
            }
            Err(_) => ResultClass::Error,
        };
        context.complete_command_observation(observation, result);
        RouteOutcome::Continue
    }
}

/// Why the state owner stopped.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StateCoreExit {
    /// The owning token was cancelled.
    Cancelled,
    /// Every inbox sender was dropped.
    InboxClosed,
    /// The lifecycle driver completed the ordered stop request.
    Stopped,
    /// Durable state may or may not have changed; the supervisor restarts
    /// into offline recovery.
    Indeterminate(IndeterminateCause),
    /// Applying an already committed plan failed; the process terminates
    /// and startup reconstructs authoritative state.
    Corrupt(CorruptionCause),
}

/// The exact reason a durable outcome is unknowable.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IndeterminateCause {
    /// The storage owner reported `Indeterminate`.
    StorageIndeterminate,
    /// The receipt named a different transaction than the one in flight.
    TransactionMismatch,
    /// A receipt arrived while nothing was in flight.
    UnexpectedCompletion,
    /// The completion channel closed while a batch was pending.
    CompletionChannelClosed,
    /// The bridge refused or failed.
    Bridge(BridgeFailure),
}

/// The exact reason committed state could not be applied.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CorruptionCause {
    /// A plan could not be applied after the storage owner had committed it.
    ApplyFailed,
    /// A plan projection failed for a reason other than a storage ceiling.
    ProjectionFailed,
    /// A physical close named a generation StateCore had not admitted.
    ConnectionStateFailed,
}

impl IndeterminateCause {
    /// The closed label an operator sees for this cause.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::StorageIndeterminate => "storage reported an indeterminate commit",
            Self::TransactionMismatch => "a receipt named another transaction",
            Self::UnexpectedCompletion => "a receipt arrived with nothing in flight",
            Self::CompletionChannelClosed => "the completion channel closed with a batch pending",
            Self::Bridge(_) => "the storage bridge refused or failed",
        }
    }
}

impl CorruptionCause {
    /// The closed label an operator sees for this cause.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::ApplyFailed => "committed rows could not be applied",
            Self::ProjectionFailed => "a plan projection failed",
            Self::ConnectionStateFailed => "a physical close named an unknown connection",
        }
    }
}

impl fmt::Display for StateCoreExit {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Cancelled => formatter.write_str("state core cancelled"),
            Self::InboxClosed => formatter.write_str("state core inbox closed"),
            Self::Stopped => formatter.write_str("state core stopped"),
            Self::Indeterminate(cause) => write!(
                formatter,
                "state core durable outcome indeterminate: {}",
                cause.label()
            ),
            Self::Corrupt(cause) => write!(
                formatter,
                "state core committed state unusable: {}",
                cause.label()
            ),
        }
    }
}

/// One fully prepared durable staging request.
struct Staging {
    plan: MutationPlan,
    request: FanoutRequest,
    origin: Option<StagedOrigin>,
    record_writes: Vec<RecordWrite>,
    conversations: Update,
    admission: DurableAdmission,
    projection: Option<PendingProjection>,
    history: Option<history::HistoryMutation>,
}

/// Why a durable plan could not be staged; nothing changed.
#[derive(Debug)]
pub enum StageRefused {
    /// The fanout could not be represented.
    Fanout(FanoutRefused),
    /// Another change is staged or with storage; plan again after it.
    Busy,
    /// The owner is quiescing and accepts no new mutation.
    Quiescing,
    /// An empty-projection plan failed to prepare or apply.
    Domain(DomainError),
}

/// How a staged plan was accepted.
pub enum StageAccepted {
    /// The plan waits on the storage receipt.
    Staged,
    /// The plan produced no persisted delta and was applied in this step.
    AppliedInStep(Box<ApplyReceipt>),
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum DurableAdmission {
    Ordinary,
    ShutdownSessionClose,
}

/// One rejected staged plan, reported to the router.
struct Rejection {
    origin: Option<StagedOrigin>,
    error: StorageError,
}

/// Everything the loop and the router share.
pub struct StateCoreContext {
    domain: DomainState,
    conversations: Conversations,
    history: Option<history::HistoryState>,
    whowas: whowas::WhowasHistory,
    local_joins: local_join::LocalJoins,
    sessions: SessionTable,
    buckets: BucketTable,
    prefixes: PrefixRegistry,
    timers: TimerHeap,
    drift: DriftMonitor,
    pending: Option<PendingBatch>,
    /// Storage has refused something that the relay does of its own accord.
    /// Until this time it leaves storage to those who wait for it.
    tidying_from: Option<MonotonicTick>,
    refusals: StorageRefusals,
    /// An administrative change that is with storage. It moves the revision
    /// when it is applied, so no plan may be made before.
    admin_commit: Option<PendingAdminCommit>,
    index: DurableIndex,
    keys: KeyDeriver,
    head: HeadCounters,
    ceilings: AccountingCeilings,
    budget: Arc<MemoryBudget>,
    runtime_resource_limits: RuntimeResourceLimits,
    bridge: StorageBridge,
    crypto: CryptoBridge,
    entropy: Box<dyn EntropySource + Send>,
    monotonic: Box<dyn MonotonicClock + Send>,
    wall: Box<dyn WallClock + Send>,
    server_prefix: String,
    motd: Option<Arc<str>>,
    public_info: Option<Arc<str>>,
    quiescing: bool,
    observer: Option<Arc<RuntimeObserver>>,
    federation: Option<FederationProjector>,
    next_mutation: MutationContext,
    secret_floor: secret_floor::SecretFloor,
    close_notice: close_notice::CloseNotice,
    outbound_events: Vec<OutboundEvent>,
    /// Whether other input waited when the last batch was stored.
    others_wait: bool,
}

/// A side-effect-free query allocation reservation sealed only after the
/// immutable projection reports its exact row count and requested backing.
pub(crate) struct PreparedQuerySnapshot {
    max_rows: u64,
    max_backing_capacity: u64,
    permits: MemoryPermitBatch,
    totals: Arc<QueryTotals>,
}

impl PreparedQuerySnapshot {
    pub(crate) fn finish(
        mut self,
        rows: usize,
        backing_capacity: usize,
    ) -> Result<QuerySnapshotPermit, RuntimeError> {
        let rows = u64::try_from(rows).map_err(|_| RuntimeError::Overflow)?;
        let backing_capacity =
            u64::try_from(backing_capacity).map_err(|_| RuntimeError::Overflow)?;
        if rows > self.max_rows || backing_capacity > self.max_backing_capacity {
            return Err(RuntimeError::LimitExceeded);
        }
        let charge = MemoryCharge::allocation(backing_capacity)?;
        let permit = self
            .permits
            .split_exact(charge.bytes())
            .ok_or(RuntimeError::InvalidValue)?;
        Ok(QuerySnapshotPermit::new(rows, permit, self.totals))
    }
}

impl StateCoreContext {
    /// Reports the check that refused an account or authentication request.
    pub(crate) fn account_request_refused(
        &self,
        reason: crate::observe::events::AccountRefusalReason,
    ) {
        if let Some(observer) = &self.observer {
            observer.account_request_refused(reason);
        }
    }

    /// Reports rows of encrypted conversations that cannot be read.
    pub(crate) fn conversation_rows_damaged(&self, count: u64) {
        if let Some(observer) = &self.observer {
            observer.conversation_rows_damaged(count);
        }
    }

    /// Reports a request for encrypted conversations whose check panicked.
    pub(crate) fn conversation_check_failed(&self) {
        if let Some(observer) = &self.observer {
            observer.conversation_check_failed();
        }
    }

    /// Counts a login that has begun.
    pub(crate) fn login_started(&self) {
        if let Some(observer) = &self.observer {
            observer.login_started();
        }
    }

    pub(crate) fn complete_command_observation(
        &self,
        observation: CommandObservation,
        result: ResultClass,
    ) {
        let Some(observer) = &self.observer else {
            return;
        };
        if observation.kind != LineKind::End {
            observer.command_handled(result);
        }
        let is_refused = !matches!(result, ResultClass::Ok | ResultClass::Closed);
        if observation.kind == LineKind::Login && is_refused {
            observer.login_rejected();
        }
    }

    /// Borrows the committed domain state.
    #[must_use]
    pub const fn domain(&self) -> &DomainState {
        &self.domain
    }

    /// The encrypted conversations. An edge has none.
    pub(crate) const fn conversations(&self) -> &Conversations {
        &self.conversations
    }

    pub(crate) const fn conversations_mut(&mut self) -> &mut Conversations {
        &mut self.conversations
    }

    /// The notices about conversations since the last call, each with the
    /// sessions that get it.
    pub(crate) fn take_conversation_notices(&mut self) -> Vec<(Vec<UserId>, Arc<[u8]>)> {
        self.conversations.take_notices(&self.domain)
    }

    pub(crate) const fn whowas(&self) -> &whowas::WhowasHistory {
        &self.whowas
    }

    /// Borrows the session table.
    #[must_use]
    pub const fn sessions(&self) -> &SessionTable {
        &self.sessions
    }

    /// Installs the committed peer authority fence before exposing later work.
    pub(crate) fn fence_federation_peer(&mut self, peer: ServerId) {
        self.domain.fence_federation_peer(peer);
    }

    /// Publishes a peer's committed READY after the previous incarnation was cleaned.
    pub(crate) fn resume_federation_peer(&mut self, peer: ServerId) {
        self.domain.resume_federation_peer(peer);
    }

    /// Applies immediate grace authority restrictions after link loss or RESET.
    pub(crate) fn suspend_federation_peer(&mut self, peer: ServerId) {
        self.domain.suspend_federation_peer(peer);
    }

    /// Mutably borrows the session table for registration composition.
    pub const fn sessions_mut(&mut self) -> &mut SessionTable {
        &mut self.sessions
    }

    /// Mutably borrows the rate buckets.
    pub const fn buckets_mut(&mut self) -> &mut BucketTable {
        &mut self.buckets
    }

    /// Mutably borrows the timer heap.
    pub const fn timers_mut(&mut self) -> &mut TimerHeap {
        &mut self.timers
    }

    /// Mutably borrows the bounded crypto submission bridge.
    pub const fn crypto_mut(&mut self) -> &mut CryptoBridge {
        &mut self.crypto
    }

    /// Submits one bounded live read through the storage owner without
    /// blocking the state actor.
    pub fn submit_storage_read(&mut self, plan: ReadPlan) -> Result<StorageReadId, StorageError> {
        self.bridge.submit_read(plan)
    }

    /// The result of a read has been taken. The log says if it has failed, and what waits for
    /// storage goes on.
    pub(crate) fn storage_result_taken(&mut self, message: &StorageReadCompletionMessage) {
        let now = self.now();
        if let (Err(error), Some(observer)) = (&message.result, &self.observer) {
            self.refusals.read_failed(*error, now, observer);
        }
        self.bridge.continue_reads();
    }

    /// Authenticates one asynchronously read row under the active database
    /// binding before an owning record codec sees its plaintext.
    pub(crate) fn open_storage_plaintext(
        &self,
        table: TableId,
        key: &StoredKey,
        sealed_record: &[u8],
    ) -> Result<OpenedStoragePlaintext, RuntimeError> {
        let sealed = SealedRecord::decode(sealed_record)?;
        self.keys.open(table, key, &sealed)
    }

    /// Borrows the drift monitor.
    #[must_use]
    pub const fn drift(&self) -> &DriftMonitor {
        &self.drift
    }

    /// Mutably borrows the entropy source.
    pub fn entropy_mut(&mut self) -> &mut dyn EntropySource {
        self.entropy.as_mut()
    }

    /// Random bytes for a new identifier or a challenge.
    pub(crate) fn random<const N: usize>(&mut self) -> Result<[u8; N], RuntimeError> {
        let mut bytes = [0; N];
        self.entropy
            .fill_exact(&mut bytes)
            .map_err(|_| RuntimeError::InvalidValue)?;
        Ok(bytes)
    }

    /// Takes one token from a bucket. `false` means that the limit is reached.
    pub(crate) fn charge(&mut self, kind: BucketKind, key: BucketKey) -> bool {
        let now = self.now();
        BucketDemand::new(kind, key, 1)
            .is_ok_and(|demand| self.buckets.charge_all_or_nothing(now, &[demand]).is_ok())
    }

    /// Returns the current monotonic tick.
    #[must_use]
    pub fn now(&self) -> MonotonicTick {
        self.monotonic.now()
    }

    /// Reads the wall clock.
    pub fn utc_now(&self) -> Result<UtcSecond, ClockError> {
        self.wall.utc_now()
    }

    /// Reads the wall clock for something whose time is told to the millisecond.
    pub fn utc_milliseconds(&self) -> Result<UtcMillisecond, ClockError> {
        self.wall.utc_milliseconds()
    }

    /// Returns the server prefix for rendering.
    #[must_use]
    pub fn server_prefix(&self) -> &str {
        &self.server_prefix
    }

    /// Borrows the published public MOTD content.
    #[must_use]
    pub fn motd(&self) -> Option<&str> {
        self.motd.as_deref()
    }

    /// Borrows the published public ADMIN/INFO content.
    #[must_use]
    pub fn public_info(&self) -> Option<&str> {
        self.public_info.as_deref()
    }

    /// Returns the head counters the next batch is fenced against.
    #[must_use]
    pub const fn head(&self) -> HeadCounters {
        self.head
    }

    /// Whether a change is staged or with storage. Nothing else can be staged
    /// until storage has decided.
    #[must_use]
    pub const fn is_storing(&self) -> bool {
        self.admin_commit.is_some() || self.pending.is_some()
    }

    /// Runs `work`, which stores something that no client waits for, if
    /// storage is free. When storage refuses it, all work of this kind pauses.
    /// It would otherwise come again at once, and the clients, whose lines
    /// wait while a batch is pending, would never have their turn.
    pub(crate) fn tidy_up<T>(&mut self, work: impl FnOnce(&mut Self) -> T) -> Option<T> {
        if self.is_storing() || self.tidying_from.is_some() {
            return None;
        }
        let result = work(self);
        if let Some(batch) = &mut self.pending {
            batch.tidies_up = true;
        }
        Some(result)
    }

    /// Whether the pause is over that [`Self::tidy_up`] makes after a refusal.
    fn ends_tidying_pause(&mut self, now: MonotonicTick) -> bool {
        self.tidying_from.take_if(|from| *from <= now).is_some()
    }

    /// Whether anybody else waits for a turn of the state owner after this batch.
    #[must_use]
    pub(crate) const fn others_wait(&self) -> bool {
        self.others_wait
    }

    /// Returns whether a termination signal was received.
    #[must_use]
    pub const fn is_quiescing(&self) -> bool {
        self.quiescing
    }

    /// Borrows the durable index.
    #[must_use]
    pub const fn index(&self) -> &DurableIndex {
        &self.index
    }

    /// Delivers frames to one connection immediately (replies, notices).
    /// Nobody reads what is said to a client that has left.
    pub fn send_to(
        &mut self,
        generation: ConnectionGeneration,
        frames: Vec<WireMessage>,
    ) -> Result<FanoutCommitReport, FanoutRefused> {
        if self.sessions.has_left(generation) {
            return Ok(FanoutCommitReport::retained());
        }
        // A connection owing a floored response sees everything the server
        // told it afterwards in that order, not before it.
        let frames = match self.queue_behind_secret_floor(generation, frames) {
            Ok(report) => return Ok(report),
            Err(frames) => frames,
        };
        let request = self.fanout_request_to(generation, frames)?;
        self.fanout_now(request)
    }

    /// Hands an owner only the ability to reserve backing from the existing budget.
    pub(crate) fn backing_reservations(&self) -> crate::budget::BackingReservationPort {
        crate::budget::BackingReservationPort::new(Arc::clone(&self.budget))
    }

    /// Charges bounded output retained before it can enter a client queue.
    pub(crate) fn reserve_output_backing(
        &self,
        capacity: usize,
    ) -> Result<crate::budget::MemoryPermit, RuntimeError> {
        let charge =
            MemoryCharge::allocation(u64::try_from(capacity).map_err(|_| RuntimeError::Overflow)?)?;
        self.budget
            .try_acquire_batch(BoundedMemoryCharges::new(&[charge])?)?
            .split_exact(charge.bytes())
            .ok_or(RuntimeError::InvalidValue)
    }

    /// Reserves all live query ceilings and the maximum backing charge before
    /// the caller allocates its immutable projection.
    pub(crate) fn prepare_query_snapshot(
        &self,
        generation: ConnectionGeneration,
        max_rows: usize,
        max_backing_capacity: usize,
    ) -> Result<PreparedQuerySnapshot, RuntimeError> {
        let max_rows = u64::try_from(max_rows).map_err(|_| RuntimeError::Overflow)?;
        let max_backing_capacity =
            u64::try_from(max_backing_capacity).map_err(|_| RuntimeError::Overflow)?;
        let limits = self.runtime_resource_limits;
        let session = self
            .sessions
            .query_snapshot_for(generation)
            .ok_or(RuntimeError::InvalidValue)?;
        let global = self.sessions.live_queries();
        let charge = MemoryCharge::allocation(max_backing_capacity)?;
        if !limits.admits_query(session, global, max_rows, charge.bytes()) {
            return Err(RuntimeError::LimitExceeded);
        }
        let permits = self
            .budget
            .try_acquire_batch(BoundedMemoryCharges::new(&[charge])?)?;
        Ok(PreparedQuerySnapshot {
            max_rows,
            max_backing_capacity,
            permits,
            totals: self.sessions.query_totals(),
        })
    }

    /// The configured ceiling of one response batch, which one logical reply
    /// sent through the fanout may not exceed.
    pub(crate) const fn response_batch_bytes(&self) -> usize {
        self.runtime_resource_limits.response_batch_bytes()
    }

    /// Sends one page of a coordinator's reply. The coordinator filled it under
    /// its own name and without tags, so here it can be longer than one
    /// response batch and is then sent in several.
    pub(crate) fn send_page_to(
        &mut self,
        generation: ConnectionGeneration,
        frames: Vec<WireMessage>,
    ) -> Result<(), FanoutRefused> {
        let mut part = Vec::new();
        let mut part_bytes = 0_usize;
        for frame in frames {
            let bytes = frame.measure()?.bytes();
            if !part.is_empty() && part_bytes.saturating_add(bytes) > self.response_batch_bytes() {
                self.send_to(generation, core::mem::take(&mut part))?;
                part_bytes = 0;
            }
            part_bytes = part_bytes.saturating_add(bytes);
            part.push(frame);
        }
        if !part.is_empty() {
            self.send_to(generation, part)?;
        }
        Ok(())
    }

    /// Sends a query response through the existing fanout path while moving
    /// its snapshot lease into the final queued frame.
    pub(crate) fn send_query_to(
        &mut self,
        generation: ConnectionGeneration,
        frames: Vec<WireMessage>,
        snapshot: QuerySnapshotPermit,
    ) -> Result<FanoutCommitReport, FanoutRefused> {
        let request = self.fanout_request_to(generation, frames)?;
        let reservation = self.reserve_query_fanout(&request, snapshot)?;
        Ok(self.commit_fanout(reservation))
    }

    /// Builds one generation-fenced fanout without making its frames visible.
    pub(crate) fn fanout_request_to(
        &self,
        generation: ConnectionGeneration,
        frames: Vec<WireMessage>,
    ) -> Result<FanoutRequest, FanoutRefused> {
        let sink = self
            .sessions
            .sink_for_generation(generation)
            .ok_or(FanoutRefused::Invalid(RuntimeError::InvalidValue))?;
        let mut fanout_frames = Vec::new();
        fanout_frames
            .try_reserve_exact(frames.len())
            .map_err(|_| RuntimeError::MemoryExhausted)?;
        for frame in frames {
            fanout_frames.push(FanoutFrame::new(frame, vec![0])?);
        }
        Ok(FanoutRequest::new(
            vec![FanoutTarget { generation, sink }],
            fanout_frames,
        )?)
    }

    /// Reserves and commits a fanout with no plan behind it.
    pub fn fanout_now(
        &mut self,
        request: FanoutRequest,
    ) -> Result<FanoutCommitReport, FanoutRefused> {
        let reservation = self.reserve_fanout(&request)?;
        Ok(self.commit_fanout(reservation))
    }

    /// Gives a node that was built without edges what tells them about every change.
    #[cfg(test)]
    pub(crate) fn install_federation_projector(&mut self, projector: FederationProjector) {
        self.federation = Some(projector);
    }

    /// Borrows the federation projector when this node coordinates.
    #[must_use]
    pub fn federation(&self) -> Option<&FederationProjector> {
        self.federation.as_ref()
    }

    /// Mutably borrows the federation projector.
    pub fn federation_mut(&mut self) -> Option<&mut FederationProjector> {
        self.federation.as_mut()
    }

    /// Supplies the intent of the next staged plan that the
    /// plan alone cannot express (actor, reason, hide kind, client tags).
    /// The value is consumed by exactly the next plan.
    pub fn set_mutation_context(&mut self, mutation: MutationContext) {
        self.next_mutation = mutation;
    }

    /// Takes every event reserved by batches that committed since the last
    /// call, in commit and delivery order.
    pub fn take_outbound_events(&mut self) -> Vec<OutboundEvent> {
        std::mem::take(&mut self.outbound_events)
    }

    fn project_next(
        &mut self,
        plan: &MutationPlan,
        mutation: &MutationContext,
        row_revision: u64,
    ) -> Result<Option<(Vec<RecordWrite>, PendingProjection)>, DomainError> {
        let Some(projector) = self.federation.as_ref() else {
            return Ok(None);
        };
        let projected = projector.project(
            &self.domain,
            plan,
            mutation,
            self.entropy.as_mut(),
            row_revision,
            &self.index,
        );
        projected.map_err(|error| match error {
            RuntimeError::LimitExceeded => DomainError::ServerBusy,
            _ => DomainError::InvariantViolation,
        })
    }

    /// Stages a plan behind its complete fanout reservation. A plan with nothing to store is
    /// carried out at once.
    pub fn stage_durable(
        &mut self,
        plan: MutationPlan,
        request: FanoutRequest,
        origin: Option<StagedOrigin>,
    ) -> Result<StageAccepted, StageRefused> {
        self.stage_durable_with_records(plan, request, origin, Vec::new())
    }

    /// Stages already encoded rows behind the same durable barrier as the
    /// domain transition that they belong to.
    pub(crate) fn stage_durable_with_records(
        &mut self,
        plan: MutationPlan,
        request: FanoutRequest,
        origin: Option<StagedOrigin>,
        record_writes: Vec<RecordWrite>,
    ) -> Result<StageAccepted, StageRefused> {
        self.stage_durable_inner(
            plan,
            request,
            origin,
            record_writes,
            Update::default(),
            DurableAdmission::Ordinary,
        )
    }

    /// Stages a change of conversations together with a plan.
    pub(crate) fn stage_conversations(
        &mut self,
        plan: MutationPlan,
        request: FanoutRequest,
        update: Update,
    ) -> Result<StageAccepted, StageRefused> {
        self.stage_durable_inner(
            plan,
            request,
            None,
            Vec::new(),
            update,
            DurableAdmission::Ordinary,
        )
    }

    /// Stages the one internal session-close transition emitted after an
    /// admitted transport ends during shutdown. Client and admin mutations
    /// continue to use the ordinary quiescence gate.
    pub(crate) fn stage_shutdown_session_close(
        &mut self,
        plan: MutationPlan,
        request: FanoutRequest,
    ) -> Result<StageAccepted, StageRefused> {
        let hidden_sessions = plan
            .events()
            .iter()
            .filter(|event| matches!(event, DomainEvent::SessionHidden(_)))
            .count();
        if hidden_sessions != 1 {
            return Err(StageRefused::Domain(DomainError::InvariantViolation));
        }
        self.stage_durable_inner(
            plan,
            request,
            None,
            Vec::new(),
            Update::default(),
            DurableAdmission::ShutdownSessionClose,
        )
    }

    fn stage_durable_inner(
        &mut self,
        plan: MutationPlan,
        request: FanoutRequest,
        mut origin: Option<StagedOrigin>,
        mut record_writes: Vec<RecordWrite>,
        mut conversations: Update,
        admission: DurableAdmission,
    ) -> Result<StageAccepted, StageRefused> {
        let mutation = std::mem::take(&mut self.next_mutation);
        let now = self.utc_milliseconds().map_or(0, UtcMillisecond::get);
        if conversations
            .follow(&self.conversations, &self.domain, &plan, now)
            .is_err()
        {
            self.complete_staged_origin(&mut origin, ResultClass::Error);
            return Err(StageRefused::Domain(DomainError::InvariantViolation));
        }
        let history = match self
            .history
            .as_ref()
            .map(|history| {
                history.prepare(
                    &self.domain,
                    &plan,
                    &mutation,
                    self.head
                        .state_generation
                        .checked_add(1)
                        .ok_or(RuntimeError::Overflow)?,
                    self.ceilings.database_max_bytes,
                )
            })
            .transpose()
        {
            Ok(Some((writes, mutation))) => {
                record_writes.extend(writes);
                mutation
            }
            Ok(None) => None,
            Err(_) => {
                self.complete_staged_origin(&mut origin, ResultClass::Rejected);
                return Err(StageRefused::Domain(DomainError::ServerBusy));
            }
        };
        let revision = plan.resulting_revision().get();
        let projected = match self.project_next(&plan, &mutation, revision) {
            Ok(projected) => projected,
            Err(error) => {
                let is_busy = error == DomainError::ServerBusy;
                let result = if is_busy {
                    ResultClass::Busy
                } else {
                    ResultClass::Error
                };
                self.complete_staged_origin(&mut origin, result);
                return Err(StageRefused::Domain(error));
            }
        };
        let (record_writes, projection) = match projected {
            Some((rows, projection)) => {
                let mut writes = record_writes;
                writes.extend(rows);
                (writes, Some(projection))
            }
            None => (record_writes, None),
        };
        let request = match self.with_presence_lines(&plan, request) {
            Ok(request) => request,
            Err(error) => {
                self.complete_staged_origin(&mut origin, ResultClass::Busy);
                return Err(StageRefused::Fanout(error.into()));
            }
        };
        self.stage_prepared(Staging {
            plan,
            request,
            origin,
            record_writes,
            conversations,
            admission,
            projection,
            history,
        })
    }

    fn stage_prepared(&mut self, staging: Staging) -> Result<StageAccepted, StageRefused> {
        let Staging {
            plan,
            request,
            mut origin,
            mut record_writes,
            mut conversations,
            admission,
            projection,
            history,
        } = staging;
        if self.quiescing && admission == DurableAdmission::Ordinary {
            self.complete_staged_origin(&mut origin, ResultClass::Busy);
            return Err(StageRefused::Quiescing);
        }
        if self.is_storing() {
            self.complete_staged_origin(&mut origin, ResultClass::Busy);
            return Err(StageRefused::Busy);
        }
        let Ok((records, bulk_writes)) = conversations.take_rows(&self.conversations) else {
            self.complete_staged_origin(&mut origin, ResultClass::Error);
            return Err(StageRefused::Domain(DomainError::InvariantViolation));
        };
        record_writes.extend(records);
        let reservation = match self.reserve_fanout(&request) {
            Ok(reservation) => reservation,
            Err(error) => {
                self.complete_staged_origin(&mut origin, ResultClass::Busy);
                return Err(StageRefused::Fanout(error));
            }
        };
        if plan.durable_writes().is_empty() && record_writes.is_empty() && bulk_writes.is_empty() {
            let receipt = self.apply_plan(plan).map_err(|error| {
                self.complete_staged_origin(&mut origin, ResultClass::Error);
                StageRefused::Domain(error)
            })?;
            self.conversations.apply(conversations, &[]);
            self.commit_fanout(reservation);
            self.complete_staged_origin(&mut origin, ResultClass::Ok);
            return Ok(StageAccepted::AppliedInStep(Box::new(receipt)));
        }
        let staged = StagedPlan::with_record_writes(plan, reservation, origin, record_writes)
            .with_conversations(conversations, bulk_writes)
            .with_projection(projection)
            .with_history(history);
        self.pending = Some(PendingBatch::new(staged));
        Ok(StageAccepted::Staged)
    }

    fn complete_staged_origin(&self, origin: &mut Option<StagedOrigin>, result: ResultClass) {
        if let Some(observation) = origin.as_mut().and_then(StagedOrigin::take_observation) {
            self.complete_command_observation(observation, result);
        }
    }

    fn reserve_fanout(&self, request: &FanoutRequest) -> Result<FanoutReservation, FanoutRefused> {
        reserve_bounded(
            request,
            self.budget.as_ref(),
            self.runtime_resource_limits.response_batch_bytes(),
        )
    }

    pub(crate) fn reserve_query_fanout(
        &self,
        request: &FanoutRequest,
        snapshot: QuerySnapshotPermit,
    ) -> Result<FanoutReservation, FanoutRefused> {
        reserve_query(
            request,
            self.budget.as_ref(),
            self.runtime_resource_limits.response_batch_bytes(),
            snapshot,
        )
    }

    pub(crate) fn commit_fanout(&mut self, reservation: FanoutReservation) -> FanoutCommitReport {
        let report = reservation.commit();
        for generation in report.slow_consumer_generations() {
            self.sessions.mark_sink_gone(generation);
        }
        report
    }

    fn apply_plan(&mut self, plan: MutationPlan) -> Result<ApplyReceipt, DomainError> {
        let historical = self.whowas.prepare(
            &self.domain,
            &plan,
            self.now(),
            self.utc_now().ok(),
            self.budget.as_ref(),
        );
        let receipt = self.domain.apply(plan)?;
        self.local_joins.committed(receipt.revision());
        self.whowas.committed(historical);
        Ok(receipt)
    }

    /// Closes a connection that this node fails to serve.
    pub(crate) fn abandon_connection(
        &mut self,
        generation: ConnectionGeneration,
        error: RuntimeError,
    ) {
        self.close_connection(generation, CloseReason::of_failure(error));
    }

    /// Closes a connection once its last lines are written. What still arrives on it is dropped.
    pub(crate) fn close_connection(
        &mut self,
        generation: ConnectionGeneration,
        reason: CloseReason,
    ) {
        if let Some(sink) = self.sessions.sink_for_generation(generation) {
            let _flushed = sink.close_after_flush(reason);
        }
        self.sessions.mark_sink_gone(generation);
    }

    /// Closes a connection after its last line.
    pub(crate) fn part_with(
        &mut self,
        generation: ConnectionGeneration,
        farewell: Result<Option<WireMessage>, RuntimeError>,
        reason: CloseReason,
    ) {
        if let Ok(Some(farewell)) = farewell {
            let _sent = self.send_to(generation, vec![farewell]);
        }
        self.close_connection(generation, reason);
    }

    /// Closes the connection of a user because an operator wants it. `false` if the user has none
    /// at this node.
    fn end_user(&mut self, user: UserId) -> bool {
        let generation = self.sessions.generation_for_user(user);
        let is_there = |generation: &ConnectionGeneration| {
            self.sessions.sink_for_generation(*generation).is_some()
        };
        let Some(generation) = generation.filter(is_there) else {
            return false;
        };
        let farewell = session_end_notice(self, user, SessionHideKind::OperatorRemoved);
        self.part_with(generation, farewell, CloseReason::EndedByOperator);
        true
    }

    /// Closes the connections of the sessions that a plan has ended.
    fn close_ended_sessions(&mut self, receipt: &ApplyReceipt) {
        for event in receipt.events() {
            if let DomainEvent::SessionHidden(user) = event
                && let Some(generation) = self.sessions.generation_for_user(*user)
            {
                self.close_connection(generation, CloseReason::SessionEnded);
            }
        }
    }

    /// The next monotonic tick the loop must wake at.
    #[must_use]
    pub fn next_wake(&mut self) -> Option<MonotonicTick> {
        let timer = self.timers.next_deadline();
        let prefix = self.prefixes.next_erasure_deadline();
        let whowas = self.whowas.next_deadline();
        let deadlines = [timer, prefix, whowas, self.tidying_from];
        deadlines.into_iter().flatten().min()
    }

    /// Whether a batch is staged that storage does not have yet.
    fn has_staged_batch(&self) -> bool {
        let batch = self.pending.as_ref();
        batch.is_some_and(|batch| !batch.is_submitted())
    }

    /// Whether storage has a batch and has not answered yet.
    fn has_submitted_batch(&self) -> bool {
        self.is_storing() && !self.has_staged_batch()
    }

    /// Projects the staged batch, if there is one, and hands it to storage.
    /// Returns it when storage does not take it.
    fn submit_batch(&mut self) -> Result<Option<Rejection>, StateCoreExit> {
        let Some(mut batch) = self.pending.take_if(|batch| !batch.is_submitted()) else {
            return Ok(None);
        };
        let Ok(transaction_id) = next_transaction_id(self.entropy.as_mut()) else {
            self.complete_batch_observation(batch, ResultClass::Error);
            return Err(StateCoreExit::Corrupt(CorruptionCause::ProjectionFailed));
        };
        let projected = project_batch(
            transaction_id,
            batch.projection(),
            &self.index,
            &self.keys,
            self.head,
            self.ceilings,
        );
        match projected {
            Ok(projected) => self.submit_projected(batch, projected),
            Err(RuntimeError::Storage(error @ StorageError::LimitExceeded)) => {
                Ok(Some(self.reject_batch(batch, error)))
            }
            Err(_) => {
                self.complete_batch_observation(batch, ResultClass::Error);
                Err(StateCoreExit::Corrupt(CorruptionCause::ProjectionFailed))
            }
        }
    }

    fn submit_projected(
        &mut self,
        batch: PendingBatch,
        projected: ProjectedBatch,
    ) -> Result<Option<Rejection>, StateCoreExit> {
        let ProjectedBatch {
            batch: storage_batch,
            updates,
        } = projected;
        match self.bridge.submit(storage_batch) {
            Ok(transaction_id) => {
                self.pending = Some(batch.submitted(transaction_id, updates));
                Ok(None)
            }
            Err(SubmitError::Storage(error)) => Ok(Some(self.reject_batch(batch, error))),
            Err(SubmitError::Bridge(failure)) => {
                self.complete_batch_observation(batch, ResultClass::Error);
                Err(StateCoreExit::Indeterminate(IndeterminateCause::Bridge(
                    failure,
                )))
            }
        }
    }

    /// The storage has refused a change.
    fn change_refused(&mut self, error: StorageError) {
        let now = self.now();
        if let Some(observer) = &self.observer {
            self.refusals.record(error, now, observer);
        }
    }

    /// The storage has stored something, and this is what it holds now.
    fn head_stored(&mut self, head: HeadCounters) {
        let before = std::mem::replace(&mut self.head, head).logical_database_bytes;
        if let Some(observer) = &self.observer {
            self.refusals.end(observer);
            observer.storage_batch(head.logical_database_bytes.saturating_sub(before));
        }
    }

    fn reject_batch(&mut self, batch: PendingBatch, error: StorageError) -> Rejection {
        self.change_refused(error);
        if batch.tidies_up {
            self.tidying_from = self.now().checked_add(TIDYING_PAUSE_MILLIS).ok();
        }
        let (staged, _updates) = batch.finish();
        let (_plan, _fanout, origin) = staged.into_parts();
        Rejection { origin, error }
    }

    /// Applies the batch that storage has taken. Returns the one that it has
    /// refused.
    fn consume_completion(
        &mut self,
        message: StorageCompletionMessage,
    ) -> Result<Option<Rejection>, StateCoreExit> {
        let Some(batch) = self.pending.take() else {
            return Err(StateCoreExit::Indeterminate(
                IndeterminateCause::UnexpectedCompletion,
            ));
        };
        if batch.transaction_id() != Some(message.transaction_id) {
            self.complete_batch_observation(batch, ResultClass::Error);
            return Err(StateCoreExit::Indeterminate(
                IndeterminateCause::TransactionMismatch,
            ));
        }
        match message.outcome {
            CommitOutcome::Committed(receipt) => self
                .apply_committed(batch, message.transaction_id, receipt)
                .map(|()| None),
            CommitOutcome::Rejected(error) => Ok(Some(self.reject_batch(batch, error))),
            CommitOutcome::Indeterminate => {
                self.complete_batch_observation(batch, ResultClass::Error);
                Err(StateCoreExit::Indeterminate(
                    IndeterminateCause::StorageIndeterminate,
                ))
            }
        }
    }

    fn apply_committed(
        &mut self,
        batch: PendingBatch,
        transaction_id: TransactionId,
        receipt: CommitReceipt,
    ) -> Result<(), StateCoreExit> {
        if receipt.transaction_id != transaction_id {
            self.complete_batch_observation(batch, ResultClass::Error);
            return Err(StateCoreExit::Indeterminate(
                IndeterminateCause::TransactionMismatch,
            ));
        }
        let (staged, updates) = batch.finish();
        self.apply_staged(staged, &receipt.range_deletions)?;
        self.head_stored(HeadCounters::from_receipt(&receipt));
        self.index.commit(receipt.records, updates);
        Ok(())
    }

    /// `deleted_rows`: how many rows each range had that the batch deleted.
    fn apply_staged(
        &mut self,
        mut staged: StagedPlan,
        deleted_rows: &[u16],
    ) -> Result<(), StateCoreExit> {
        let observation = staged.take_observation();
        let projection = staged.take_projection();
        let history = staged.take_history();
        let conversations = staged.take_conversations();
        let (plan, fanout, _origin) = staged.into_parts();
        let Ok(receipt) = self.apply_plan(plan) else {
            if let Some(observation) = observation {
                self.complete_command_observation(observation, ResultClass::Error);
            }
            return Err(StateCoreExit::Corrupt(CorruptionCause::ApplyFailed));
        };
        if let Some(mutation) = history {
            self.history
                .as_mut()
                .ok_or(StateCoreExit::Corrupt(CorruptionCause::ApplyFailed))?
                .committed(mutation)
                .map_err(|_| StateCoreExit::Corrupt(CorruptionCause::ApplyFailed))?;
        }
        self.conversations.apply(conversations, deleted_rows);
        self.commit_fanout(fanout);
        self.close_ended_sessions(&receipt);
        self.commit_projection(projection);
        if let Some(observation) = observation {
            self.complete_command_observation(observation, ResultClass::Ok);
        }
        Ok(())
    }

    fn commit_projection(&mut self, projection: Option<PendingProjection>) {
        if let (Some(projection), Some(projector)) = (projection, self.federation.as_mut()) {
            self.outbound_events.extend(projector.committed(projection));
        }
    }

    fn complete_batch_observation(&self, batch: PendingBatch, result: ResultClass) {
        let (mut staged, _updates) = batch.finish();
        if let Some(observation) = staged.take_observation() {
            self.complete_command_observation(observation, result);
        }
    }

    /// Records one admitted connection.
    fn admit_connection(
        &mut self,
        generation: ConnectionGeneration,
        purpose: crate::purpose::ListenerPurpose,
        source_prefix: SourceAddressKey,
        sink: Arc<dyn crate::connection::sink::ClientSink>,
    ) -> Result<(), RuntimeError> {
        let now = self.now();
        self.close_notice
            .arm(sink.as_ref(), &self.server_prefix, self.budget.as_ref());
        self.sessions
            .open(generation, purpose, source_prefix, sink, now)?;
        let evicted = match self.prefixes.connection_opened(source_prefix, now) {
            Ok(evicted) => evicted,
            Err(error) => {
                let _closed = self.sessions.close(generation);
                return Err(error);
            }
        };
        if let Some(prefix) = evicted {
            self.erase_prefix_buckets(prefix);
        }
        let _class = self.refresh_overload();
        Ok(())
    }

    /// Reclassifies the memory-overload class from the live budget and
    /// reports any transition.
    ///
    /// Every owner of an overload class consults this rather than a cached
    /// value, so a class is always measured against the charge the budget
    /// holds at the moment the decision is taken. The eviction hysteresis of
    /// the class itself keeps a node in the 95-percent class until its usage
    /// falls below the 85-percent recovery mark.
    pub(crate) fn refresh_overload(&self) -> OverloadClass {
        self.budget.overload(|class| {
            if let Some(observer) = &self.observer {
                observer.overload_transition(class);
            }
        })
    }

    /// Applies the 95-percent overload class and returns how many
    /// connections it closed.
    ///
    /// The connections that hold the most memory go first, until the pool is
    /// below the 85-percent recovery mark. Closing a connection destroys its
    /// entire queue: no individual frame is ever evicted. How much memory that
    /// frees is known only afterwards, because a frame shared with another
    /// queue keeps its permit until that last queue releases it. So the pool
    /// is looked at again after each one, and nobody is closed in vain. A
    /// connection already marked closing is never offered again.
    pub(crate) fn shed_overloaded_connections(&mut self) -> usize {
        if !self.refresh_overload().evicts_connections() {
            return 0;
        }
        let mut candidates = self.sessions.eviction_candidates();
        sort_for_eviction(&mut candidates);
        let mut closed = 0;
        for candidate in candidates {
            if has_evicted_enough(self.budget.charged(), self.budget.capacity(), closed) {
                break;
            }
            if let Some(sink) = self.sessions.sink_for_generation(candidate.generation) {
                sink.close_at_once(CloseReason::Overload);
            }
            let _marked = self.sessions.mark_sink_gone(candidate.generation);
            closed += 1;
        }
        closed
    }

    /// Removes one connection and every bucket keyed by it.
    fn release_connection(
        &mut self,
        generation: ConnectionGeneration,
        closed_at: Option<MonotonicTick>,
        prefix_recorded: bool,
    ) -> bool {
        let observed_now = self.now();
        let closed_at = closed_at.map_or(observed_now, |tick| tick.min(observed_now));
        let Some(entry) = self.sessions.close(generation) else {
            return false;
        };
        if !prefix_recorded {
            let _prefix_result = self
                .prefixes
                .connection_closed(entry.source_prefix(), closed_at);
        }
        self.buckets.erase_key(BucketKey::Connection(generation));
        if let Some(session) = entry.session() {
            self.buckets.erase_key(BucketKey::Session(session.user_id));
        }
        true
    }

    fn record_physical_close(
        &mut self,
        generation: ConnectionGeneration,
        closed_at: Option<MonotonicTick>,
    ) -> bool {
        let Some(source_prefix) = self
            .sessions
            .connection(generation)
            .map(|entry| entry.source_prefix())
        else {
            return false;
        };
        let observed_now = self.now();
        let closed_at = closed_at.map_or(observed_now, |tick| tick.min(observed_now));
        self.prefixes
            .connection_closed(source_prefix, closed_at)
            .is_ok()
    }

    fn erase_idle_prefixes(&mut self) {
        let now = self.now();
        self.erase_idle_prefixes_at(now);
    }

    fn erase_idle_prefixes_at(&mut self, now: MonotonicTick) {
        if !self
            .prefixes
            .next_erasure_deadline()
            .is_some_and(|deadline| deadline <= now)
        {
            return;
        }
        for prefix in self.prefixes.erase_idle(now) {
            self.erase_prefix_buckets(prefix);
        }
    }

    fn erase_prefix_buckets(&mut self, prefix: SourceAddressKey) {
        self.buckets.erase_key(BucketKey::Prefix(prefix));
        if prefix == SourceAddressKey::onion_listener() {
            self.buckets.erase_key(BucketKey::OnionListener);
        }
    }

    fn check_drift(&mut self) {
        let now = self.now();
        let wall = self.wall.utc_now().ok();
        let transition = self.drift.observe(now, wall);
        if let Some(observer) = &self.observer {
            match transition {
                DriftTransition::Distrusted => observer.clock_trust_changed(false),
                DriftTransition::Trusted => observer.clock_trust_changed(true),
                DriftTransition::Unchanged => {}
            }
        }
    }
}

fn next_transaction_id(entropy: &mut dyn EntropySource) -> Result<TransactionId, RuntimeError> {
    let mut bytes = [0_u8; 16];
    entropy
        .fill_exact(&mut bytes)
        .map_err(|_| RuntimeError::Storage(StorageError::Unavailable))?;
    Ok(TransactionId::from_bytes(bytes))
}

const fn storage_rejection_result(error: StorageError) -> ResultClass {
    match error {
        StorageError::LimitExceeded
        | StorageError::StaleState
        | StorageError::AllowanceRefused(_) => ResultClass::Rejected,
        StorageError::AllocationFailed | StorageError::QueueFull => ResultClass::Busy,
        StorageError::InvalidEncoding
        | StorageError::UnsupportedVersion
        | StorageError::Overflow
        | StorageError::AuthenticationFailed
        | StorageError::Unavailable
        | StorageError::FilesystemRejected(_)
        | StorageError::WriterLocked
        | StorageError::DatabaseRejected
        | StorageError::DatabaseNotClosed
        | StorageError::ResumeMismatch
        | StorageError::UnboundedRegion(_) => ResultClass::Error,
    }
}

/// Whether two audit events tell how the same `REHASH` ends: well, and badly.
fn are_outcomes_of_one_rehash(success: &AdminAuditEvent, failure: &AdminAuditEvent) -> bool {
    let (success, failure) = (success.tbs(), failure.tbs());
    let command = AdminCommand::parse_exact(&success.command.tbs.command);
    matches!(command, Ok(AdminCommand::Rehash(_)))
        && success.phase == AdminAuditPhase::OutcomeSuccess
        && *failure
            == AdminAuditEventTbs {
                phase: AdminAuditPhase::OutcomeFailure,
                ..success.clone()
            }
}

const fn map_storage_reload_rejection(error: StorageError) -> ReloadRejection {
    match error {
        StorageError::LimitExceeded => ReloadRejection::CurrentUse,
        StorageError::QueueFull => ReloadRejection::Busy,
        _ => ReloadRejection::StorageUnavailable,
    }
}

/// The actor: the context plus the router that interprets commands.
pub struct StateCore {
    context: StateCoreContext,
    router: Box<dyn CommandRouter>,
    admin_receiver: mpsc::Receiver<AdminCoreRequest>,
    admin_open: bool,
    history_purge_reply: Option<(
        agenc_relay_types::ChannelInstanceId,
        tokio::sync::oneshot::Sender<AdminCoreResult>,
    )>,
    federation_receiver: mpsc::Receiver<FederationInbound>,
    federation_open: bool,
    maintenance_receiver: mpsc::Receiver<MaintenanceEvent>,
    maintenance_open: bool,
    client_inputs: Option<client_input::ClientInputs>,
    requests: Option<mpsc::Receiver<ServiceRequest>>,
    /// The clients that have left while lines of theirs are still being carried out.
    departing: Vec<PhysicalCloseNotice>,
    reload_receiver: mpsc::Receiver<ReloadCoreRequest>,
    reload_open: bool,
    reload_handle: Option<RuntimeConfigHandle>,
    reload_admission: Option<Arc<crate::admission::TransportAdmission>>,
    reload_pending: Option<PendingReload>,
    reload_provisional: Option<ProvisionalReload>,
    /// The installation of an integrity checkpoint that storage was asked for. No batch is
    /// submitted before its answer.
    checkpoint_pending: Option<StorageCheckpointId>,
    storage_limit_writer: StorageLimitWriter,
    liveness: Arc<Liveness>,
}

struct PendingAdminCommit {
    transaction_id: TransactionId,
    updates: Vec<IndexUpdate>,
    mutation: Option<AdminMutation>,
    history: Option<history::HistoryMutation>,
    reload_activation: Option<ReloadActivation>,
    reply: PendingAdminReply,
}

enum PendingAdminReply {
    Admin(tokio::sync::oneshot::Sender<AdminCoreResult>),
    DeferredHistoryPurge,
    Reload {
        activation: ReloadActivation,
        result: AuditedReloadResult,
        reply: tokio::sync::oneshot::Sender<Result<AuditedReloadResult, ReloadRejection>>,
    },
}

impl PendingAdminReply {
    fn complete(self) {
        match self {
            Self::Admin(reply) => {
                let _sent = reply.send(Ok(()));
            }
            Self::DeferredHistoryPurge => {}
            Self::Reload { result, reply, .. } => {
                let _sent = reply.send(Ok(result));
            }
        }
    }

    const fn reload_result(&self) -> Option<AuditedReloadResult> {
        match self {
            Self::Admin(_) | Self::DeferredHistoryPurge => None,
            Self::Reload { result, .. } => Some(*result),
        }
    }
}

struct PendingReload {
    prepared: PreparedReload,
    kind: PendingReloadKind,
}

enum PendingReloadKind {
    Signal(tokio::sync::oneshot::Sender<ReloadOutcome>),
    Audited {
        success: Box<AdminAuditEvent>,
        failure: Box<AdminAuditEvent>,
        reply: tokio::sync::oneshot::Sender<AuditedReloadStart>,
    },
}

struct ProvisionalReload {
    activation: ReloadActivation,
    previous: Arc<RuntimeConfigSnapshot>,
    candidate: Arc<RuntimeConfigSnapshot>,
    changes_live_state: bool,
    reservation_transaction_id: TransactionId,
    state: AuditedReloadState,
    _lease: Option<crate::runtime_config::ReloadLease>,
}

enum AuditedReloadState {
    ReadySuccess {
        success: Box<ProjectedBatch>,
        failure: Box<ProjectedBatch>,
    },
    CommittingSuccess {
        failure: Box<ProjectedBatch>,
    },
    DurableSuccess,
    ReadyFailure {
        failure: Box<ProjectedBatch>,
        rejection: ReloadRejection,
    },
    CommittingFailure {
        rejection: ReloadRejection,
    },
    DurableFailure,
}

#[derive(Default)]
struct PendingLifecycleReplies {
    drain: Option<tokio::sync::oneshot::Sender<LifecycleResult>>,
    flush: Option<tokio::sync::oneshot::Sender<LifecycleResult>>,
}

impl PendingLifecycleReplies {
    fn install(
        &mut self,
        phase: LifecyclePhase,
        reply: tokio::sync::oneshot::Sender<LifecycleResult>,
    ) {
        let slot = match phase {
            LifecyclePhase::Drain => &mut self.drain,
            LifecyclePhase::Flush => &mut self.flush,
            LifecyclePhase::Quiesce | LifecyclePhase::Stop => {
                let _sent = reply.send(Ok(()));
                return;
            }
        };
        if slot.is_some() {
            let _sent = reply.send(Err(LifecycleFailure::Busy));
        } else {
            *slot = Some(reply);
        }
    }

    fn acknowledge(&mut self, phase: LifecyclePhase) {
        let reply = match phase {
            LifecyclePhase::Drain => self.drain.take(),
            LifecyclePhase::Flush => self.flush.take(),
            LifecyclePhase::Quiesce | LifecyclePhase::Stop => None,
        };
        if let Some(reply) = reply {
            let _sent = reply.send(Ok(()));
        }
    }

    fn supersede(&mut self) {
        for reply in [self.drain.take(), self.flush.take()].into_iter().flatten() {
            let _sent = reply.send(Err(LifecycleFailure::Superseded));
        }
    }
}

impl StateCore {
    /// Builds the state owner from reconstructed state.
    #[must_use]
    pub fn new(inputs: StateCoreInputs) -> Self {
        let now = inputs.clocks.monotonic.now();
        let wall = inputs
            .clocks
            .wall
            .utc_now()
            .unwrap_or(UtcSecond::from_unix_seconds(0));
        let (unused_admin, admin_receiver) = mpsc::channel(1);
        drop(unused_admin);
        let (unused_reload, reload_receiver) = mpsc::channel(1);
        drop(unused_reload);
        let (unused_federation, federation_receiver) = mpsc::channel(1);
        drop(unused_federation);
        let (unused_maintenance, maintenance_receiver) = mpsc::channel(1);
        drop(unused_maintenance);
        let bucket_budget = Arc::clone(&inputs.budget);
        let prefix_budget = Arc::clone(&inputs.budget);
        let mut state = Self {
            context: StateCoreContext {
                domain: inputs.reconstruction.domain,
                conversations: inputs
                    .reconstruction
                    .conversations
                    .finish(inputs.config.conversation_limits),
                history: inputs.history,
                whowas: whowas::WhowasHistory::new(),
                local_joins: local_join::LocalJoins::default(),
                sessions: SessionTable::new(),
                buckets: BucketTable::new(inputs.config.rate_limits, bucket_budget),
                prefixes: PrefixRegistry::new(prefix_budget),
                timers: TimerHeap::new(),
                drift: DriftMonitor::new(now, wall),
                pending: None,
                tidying_from: None,
                refusals: StorageRefusals::default(),
                admin_commit: None,
                index: inputs.reconstruction.index,
                keys: inputs.keys,
                head: inputs.reconstruction.head,
                ceilings: inputs.config.ceilings,
                budget: inputs.budget,
                runtime_resource_limits: RuntimeResourceLimits::HARD_MAX,
                bridge: inputs.bridge,
                crypto: inputs.crypto,
                entropy: inputs.entropy,
                monotonic: inputs.clocks.monotonic,
                wall: inputs.clocks.wall,
                server_prefix: inputs.config.server_prefix,
                motd: inputs.config.motd,
                public_info: inputs.config.public_info,
                quiescing: false,
                observer: inputs.observer,
                federation: inputs.projector,
                next_mutation: MutationContext::default(),
                secret_floor: secret_floor::SecretFloor::new(
                    inputs.config.secret_lookup_floor_millis,
                ),
                close_notice: close_notice::CloseNotice::default(),
                outbound_events: Vec::new(),
                others_wait: false,
            },
            router: inputs.router,
            admin_receiver,
            admin_open: false,
            history_purge_reply: None,
            federation_receiver,
            federation_open: false,
            maintenance_receiver,
            maintenance_open: false,
            client_inputs: None,
            requests: None,
            departing: Vec::new(),
            reload_receiver,
            reload_open: false,
            reload_handle: None,
            reload_admission: None,
            reload_pending: None,
            reload_provisional: None,
            checkpoint_pending: None,
            storage_limit_writer: inputs.storage_limit_writer,
            liveness: inputs.liveness,
        };
        state.router.startup(&mut state.context);
        state
    }

    /// Installs the sole private administrative receiver before the actor
    /// starts. A second installation is rejected.
    pub(crate) fn install_admin_inbox(
        &mut self,
        inbox: AdminCoreInbox,
    ) -> Result<(), RuntimeError> {
        if self.admin_open || self.context.admin_commit.is_some() {
            return Err(RuntimeError::InvalidValue);
        }
        self.admin_receiver = inbox;
        self.admin_open = true;
        Ok(())
    }

    /// Installs the bounded federation link inbox before the actor starts.
    pub fn install_federation_inbox(
        &mut self,
        receiver: mpsc::Receiver<FederationInbound>,
    ) -> Result<(), RuntimeError> {
        if self.federation_open {
            return Err(RuntimeError::InvalidValue);
        }
        self.federation_receiver = receiver;
        self.federation_open = true;
        Ok(())
    }

    /// Prepares connection input capacity before listener admission starts.
    pub(crate) fn install_client_inputs(&mut self) -> Result<(), RuntimeError> {
        if self.client_inputs.is_some() {
            return Err(RuntimeError::InvalidValue);
        }
        let budget = self.context.backing_reservations();
        let (sender, requests) = mpsc::channel(inbox::SERVICE_REQUEST_CAPACITY);
        let port = RequestPort::new(sender, budget.clone(), self.context.server_prefix());
        let inputs =
            client_input::ClientInputs::new(crate::listener::MAX_CLIENT_CONNECTIONS, budget)?;
        self.client_inputs = Some(inputs.with_requests(port));
        self.requests = Some(requests);
        Ok(())
    }

    /// Installs maintenance capacity independent of the client inbox.
    pub(crate) fn install_maintenance_inbox(
        &mut self,
        receiver: mpsc::Receiver<MaintenanceEvent>,
    ) -> Result<(), RuntimeError> {
        if self.maintenance_open {
            return Err(RuntimeError::InvalidValue);
        }
        self.maintenance_receiver = receiver;
        self.maintenance_open = true;
        Ok(())
    }

    /// Installs the sole private reload receiver before the actor starts.
    pub(crate) fn install_reload_inbox(
        &mut self,
        inbox: ReloadCoreInbox,
    ) -> Result<(), RuntimeError> {
        if self.reload_open
            || self.reload_pending.is_some()
            || self.reload_provisional.is_some()
            || self.reload_handle.is_some()
        {
            return Err(RuntimeError::InvalidValue);
        }
        let (receiver, handle, admission) = inbox.into_parts();
        let limits = handle
            .load()
            .runtime_resource_limits()
            .ok_or(RuntimeError::InvalidValue)?;
        self.context.runtime_resource_limits = limits;
        self.context
            .whowas
            .configure(handle.load().config(), self.context.now());
        self.reload_receiver = receiver;
        self.reload_handle = Some(handle);
        self.reload_admission = Some(admission);
        self.reload_open = true;
        Ok(())
    }

    /// Borrows the context.
    #[must_use]
    pub const fn context(&self) -> &StateCoreContext {
        &self.context
    }

    /// Mutably borrows the context.
    #[cfg(test)]
    pub(crate) const fn context_mut(&mut self) -> &mut StateCoreContext {
        &mut self.context
    }

    /// Returns both blocking bridges for the supervisor to join.
    #[must_use]
    pub fn into_bridges(self) -> (StorageBridge, CryptoBridge) {
        (self.context.bridge, self.context.crypto)
    }

    fn begin_connection_shutdown(&mut self) -> Vec<FlushAcknowledgement> {
        let sinks = self.context.sessions.live_sinks();
        let mut acknowledgements = Vec::with_capacity(sinks.len());
        for sink in sinks {
            let generation = sink.generation();
            let frame = WireMessage::new(
                self.context.server_prefix(),
                "ERROR",
                &[],
                Some("Server shutting down"),
            );
            if frame
                .ok()
                .and_then(|frame| self.context.send_to(generation, vec![frame]).ok())
                .is_none()
            {
                sink.close_at_once(CloseReason::Shutdown);
            }
            acknowledgements.push(sink.shutdown_after_flush());
        }
        acknowledgements
    }

    /// Whether storage is at work, or will be with a batch that is staged.
    const fn storage_is_busy(&self) -> bool {
        self.context.is_storing() || self.checkpoint_pending.is_some()
    }

    /// Asks storage to install an integrity checkpoint if it has read all rows for one. The
    /// installation advances the head, so no batch may be with storage.
    fn install_ready_checkpoint(&mut self) -> Option<StateCoreExit> {
        let storage_works = self.context.has_submitted_batch() || self.checkpoint_pending.is_some();
        if storage_works || self.context.quiescing || self.reload_provisional.is_some() {
            return None;
        }
        let submitted = match self.storage_limit_writer.checkpoint_ready() {
            Ok(false) => return None,
            Ok(true) => self.context.bridge.submit_checkpoint(),
            Err(error) => Err(error),
        };
        match submitted {
            Ok(checkpoint_id) => {
                self.checkpoint_pending = Some(checkpoint_id);
                None
            }
            Err(StorageError::QueueFull) => None,
            Err(_) => Some(StateCoreExit::Indeterminate(
                IndeterminateCause::StorageIndeterminate,
            )),
        }
    }

    fn step_checkpoint_completion(
        &mut self,
        message: StorageCheckpointCompletionMessage,
    ) -> Option<StateCoreExit> {
        let cause = match (self.checkpoint_pending.take(), message.outcome) {
            (None, _) => IndeterminateCause::UnexpectedCompletion,
            (Some(pending), _) if pending != message.checkpoint_id => {
                IndeterminateCause::TransactionMismatch
            }
            (_, CheckpointOutcome::NotNeeded) => return None,
            (_, CheckpointOutcome::Installed(receipt)) => {
                if self.apply_checkpoint_receipt(receipt) {
                    return None;
                }
                IndeterminateCause::TransactionMismatch
            }
            (_, CheckpointOutcome::Rejected(error)) => {
                if let Some(observer) = &self.context.observer {
                    observer.integrity_checkpoint_refused(error);
                }
                return None;
            }
            (_, CheckpointOutcome::Indeterminate) => IndeterminateCause::StorageIndeterminate,
        };
        Some(StateCoreExit::Indeterminate(cause))
    }

    fn apply_checkpoint_receipt(&mut self, receipt: CheckpointReceipt) -> bool {
        let head = self.context.head;
        let Some(expected_commit) = head.storage_commit_sequence.checked_add(1) else {
            return false;
        };
        if receipt.storage_commit_sequence != expected_commit
            || receipt.state_generation != head.state_generation
            || receipt.cut_manifest_sequence > receipt.installation_manifest_sequence
        {
            return false;
        }
        self.context.head_stored(HeadCounters {
            state_generation: receipt.state_generation,
            storage_commit_sequence: receipt.storage_commit_sequence,
            logical_database_bytes: receipt.logical_database_bytes,
            bulk_database_bytes: head.bulk_database_bytes,
            backup_stream_bytes: receipt.backup_stream_bytes,
        });
        true
    }

    fn step_reload_request(&mut self, request: ReloadCoreRequest) -> Option<StateCoreExit> {
        match request {
            ReloadCoreRequest::ActivateSignal { prepared, reply } => {
                if self.context.quiescing {
                    let _sent = reply.send(ReloadOutcome::Rejected(ReloadRejection::Quiescing));
                } else if self.reload_pending.is_some() || self.reload_provisional.is_some() {
                    let _sent = reply.send(ReloadOutcome::Rejected(ReloadRejection::Busy));
                } else {
                    self.reload_pending = Some(PendingReload {
                        prepared: *prepared,
                        kind: PendingReloadKind::Signal(reply),
                    });
                }
                None
            }
            ReloadCoreRequest::ActivateAudited {
                prepared,
                success_event,
                failure_event,
                reply,
            } => {
                if self.context.quiescing {
                    let _sent = reply.send(AuditedReloadStart::Refused(ReloadRejection::Quiescing));
                } else if self.reload_pending.is_some() || self.reload_provisional.is_some() {
                    let _sent = reply.send(AuditedReloadStart::Refused(ReloadRejection::Busy));
                } else {
                    self.reload_pending = Some(PendingReload {
                        prepared: *prepared,
                        kind: PendingReloadKind::Audited {
                            success: success_event,
                            failure: failure_event,
                            reply,
                        },
                    });
                }
                None
            }
            ReloadCoreRequest::CommitOutcome { activation, reply } => {
                self.commit_reserved_reload_outcome(activation, reply)
            }
            ReloadCoreRequest::Finalize { activation, reply } => {
                let result = self.finalize_reload(activation);
                let _sent = reply.send(result);
                self.admin_commit_settled();
                None
            }
        }
    }

    fn activate_pending_reload(&mut self) -> Option<StateCoreExit> {
        let mut pending = self.reload_pending.take()?;
        let Some(handle) = self.reload_handle.clone() else {
            match pending.kind {
                PendingReloadKind::Signal(reply) => {
                    let _sent =
                        reply.send(ReloadOutcome::Rejected(ReloadRejection::StorageUnavailable));
                }
                PendingReloadKind::Audited { reply, .. } => {
                    let _sent = reply.send(AuditedReloadStart::Indeterminate);
                }
            }
            return Some(StateCoreExit::Corrupt(CorruptionCause::ApplyFailed));
        };
        let current = handle.load();
        let candidate = pending.prepared.candidate();
        let changes_live_state = !pending.prepared.is_noop();
        match pending.kind {
            PendingReloadKind::Signal(reply) => {
                if current.revision() != pending.prepared.expected_revision() {
                    let _sent = reply.send(ReloadOutcome::Rejected(ReloadRejection::StaleRevision));
                    return None;
                }
                if !changes_live_state {
                    let _sent = reply.send(ReloadOutcome::NoChange(current.revision()));
                    return None;
                }
                if !self.reload_floors_accept(&candidate) {
                    let _sent = reply.send(ReloadOutcome::Rejected(ReloadRejection::CurrentUse));
                    return None;
                }
                let publication = Arc::clone(&candidate);
                let published = handle.publish_after(current.revision(), publication, || {
                    self.storage_limit_writer
                        .activate(candidate.storage_limits())
                        .map_err(map_storage_reload_rejection)?;
                    self.apply_runtime_snapshot(&candidate);
                    Ok(())
                });
                let outcome = match published {
                    Ok(_) => ReloadOutcome::Applied(candidate.revision()),
                    Err(rejection) => ReloadOutcome::Rejected(rejection),
                };
                let _sent = reply.send(outcome);
                None
            }
            PendingReloadKind::Audited {
                success,
                failure,
                reply,
            } => {
                if !are_outcomes_of_one_rehash(&success, &failure) {
                    let _sent = reply.send(AuditedReloadStart::Indeterminate);
                    return Some(StateCoreExit::Corrupt(CorruptionCause::ProjectionFailed));
                }
                let Ok(failure) = self.project_reload_audit(&failure, &current) else {
                    let _sent = reply.send(AuditedReloadStart::Indeterminate);
                    return Some(StateCoreExit::Corrupt(CorruptionCause::ProjectionFailed));
                };
                let rejection = if current.revision() != pending.prepared.expected_revision() {
                    Some(ReloadRejection::StaleRevision)
                } else if changes_live_state && !self.reload_floors_accept(&candidate) {
                    Some(ReloadRejection::CurrentUse)
                } else {
                    None
                };
                if let Some(rejection) = rejection {
                    return self.install_failed_reload(
                        pending.prepared.take_lease(),
                        current,
                        failure,
                        rejection,
                        reply,
                    );
                }
                let success = match self.project_reload_audit(&success, &candidate) {
                    Ok(projected) => projected,
                    Err(RuntimeError::Storage(StorageError::LimitExceeded)) => {
                        return self.install_failed_reload(
                            pending.prepared.take_lease(),
                            current,
                            failure,
                            ReloadRejection::CurrentUse,
                            reply,
                        );
                    }
                    Err(_) => {
                        return self.install_failed_reload(
                            pending.prepared.take_lease(),
                            current,
                            failure,
                            ReloadRejection::StorageUnavailable,
                            reply,
                        );
                    }
                };
                if let Err(error) = self
                    .storage_limit_writer
                    .reserve(success.batch.transaction_id(), candidate.storage_limits())
                {
                    return self.install_failed_reload(
                        pending.prepared.take_lease(),
                        current,
                        failure,
                        map_storage_reload_rejection(error),
                        reply,
                    );
                }
                let activation = ReloadActivation {
                    revision: candidate.revision(),
                    transaction_id: success.batch.transaction_id(),
                    changes_live_state,
                };
                self.reload_provisional = Some(ProvisionalReload {
                    activation,
                    previous: current,
                    candidate,
                    changes_live_state,
                    reservation_transaction_id: success.batch.transaction_id(),
                    state: AuditedReloadState::ReadySuccess {
                        success: Box::new(success),
                        failure: Box::new(failure),
                    },
                    _lease: pending.prepared.take_lease(),
                });
                let _sent = reply.send(AuditedReloadStart::Provisional(activation));
                None
            }
        }
    }

    fn project_reload_audit(
        &mut self,
        event: &AdminAuditEvent,
        snapshot: &RuntimeConfigSnapshot,
    ) -> Result<ProjectedBatch, RuntimeError> {
        let transaction_id = next_transaction_id(self.context.entropy.as_mut())?;
        project_admin_event(
            transaction_id,
            event,
            None,
            &self.context.index,
            &self.context.keys,
            self.context.head,
            snapshot.storage_ceilings(),
        )
    }

    fn install_failed_reload(
        &mut self,
        lease: Option<crate::runtime_config::ReloadLease>,
        current: Arc<RuntimeConfigSnapshot>,
        failure: ProjectedBatch,
        rejection: ReloadRejection,
        reply: tokio::sync::oneshot::Sender<AuditedReloadStart>,
    ) -> Option<StateCoreExit> {
        if self
            .storage_limit_writer
            .reserve(failure.batch.transaction_id(), current.storage_limits())
            .is_err()
        {
            let _sent = reply.send(AuditedReloadStart::Indeterminate);
            return Some(StateCoreExit::Corrupt(CorruptionCause::ProjectionFailed));
        }
        let activation = ReloadActivation {
            revision: current.revision(),
            transaction_id: failure.batch.transaction_id(),
            changes_live_state: false,
        };
        self.reload_provisional = Some(ProvisionalReload {
            activation,
            previous: Arc::clone(&current),
            candidate: current,
            changes_live_state: false,
            reservation_transaction_id: failure.batch.transaction_id(),
            state: AuditedReloadState::ReadyFailure {
                failure: Box::new(failure),
                rejection,
            },
            _lease: lease,
        });
        let _sent = reply.send(AuditedReloadStart::Provisional(activation));
        None
    }

    fn reload_floors_accept(&self, candidate: &RuntimeConfigSnapshot) -> bool {
        let Some(resource_limits) = candidate.runtime_resource_limits() else {
            return false;
        };
        if candidate.crypto_job_ceilings().is_none() {
            return false;
        }
        let query = self.context.sessions.queue_snapshot();
        if !resource_limits.accepts_query_usage(query) {
            return false;
        }
        let Ok(usage) = self.context.domain.operational_usage() else {
            return false;
        };
        invite_reload_floor_accepts(candidate.operational_limits(), usage)
    }

    fn apply_runtime_snapshot(&mut self, snapshot: &RuntimeConfigSnapshot) {
        self.context
            .whowas
            .configure(snapshot.config(), self.context.now());
        if let Some(limits) = snapshot.runtime_resource_limits() {
            self.context.runtime_resource_limits = limits;
        }
        self.context
            .domain
            .set_operational_limits(snapshot.operational_limits());
        self.context.buckets.reload(snapshot.rates());
        self.context
            .conversations
            .set_limits(KeepLimits::from(snapshot.config()));
        self.context.ceilings = snapshot.storage_ceilings();
        self.context.motd = snapshot.motd_arc();
        self.context.public_info = snapshot.public_info_arc();
        if let Some((channel_job_limit, opaque_job_limit)) = snapshot.crypto_job_ceilings() {
            self.context
                .crypto
                .reload_job_limits(channel_job_limit, opaque_job_limit);
        }
        if let Some(admission) = &self.reload_admission {
            admission.reload(snapshot.rates(), snapshot.direct_connections_per_address());
        }
        self.router.config_reloaded(&mut self.context, snapshot);
        if let Some(observer) = &self.context.observer {
            let _updated =
                observer.set_log_retention(snapshot.config().privacy.log_retention_hours);
        }
    }

    fn commit_reserved_reload_outcome(
        &mut self,
        activation: ReloadActivation,
        reply: tokio::sync::oneshot::Sender<Result<AuditedReloadResult, ReloadRejection>>,
    ) -> Option<StateCoreExit> {
        let (outcome, result) = match self.begin_reserved_reload_outcome(activation) {
            Ok(outcome) => outcome,
            Err(rejection) => {
                let _sent = reply.send(Err(rejection));
                return None;
            }
        };
        self.submit_reload_outcome(activation, outcome, result, reply)
    }

    fn submit_reload_outcome(
        &mut self,
        activation: ReloadActivation,
        outcome: ProjectedBatch,
        result: AuditedReloadResult,
        reply: tokio::sync::oneshot::Sender<Result<AuditedReloadResult, ReloadRejection>>,
    ) -> Option<StateCoreExit> {
        let ProjectedBatch { batch, updates } = outcome;
        let transaction_id = batch.transaction_id();
        match self.context.bridge.submit(batch) {
            Ok(submitted) if submitted == transaction_id => {
                self.context.admin_commit = Some(PendingAdminCommit {
                    transaction_id,
                    updates,
                    mutation: None,
                    reload_activation: Some(activation),
                    history: None,
                    reply: PendingAdminReply::Reload {
                        activation,
                        result,
                        reply,
                    },
                });
                None
            }
            Ok(_) => Some(StateCoreExit::Indeterminate(
                IndeterminateCause::TransactionMismatch,
            )),
            Err(SubmitError::Storage(error)) => {
                self.context.change_refused(error);
                if result != AuditedReloadResult::Success {
                    return Some(StateCoreExit::Indeterminate(
                        IndeterminateCause::StorageIndeterminate,
                    ));
                }
                self.submit_reload_failure_after_rejection(
                    activation,
                    ReloadRejection::StorageUnavailable,
                    reply,
                )
            }
            Err(SubmitError::Bridge(failure)) => Some(StateCoreExit::Indeterminate(
                IndeterminateCause::Bridge(failure),
            )),
        }
    }

    fn begin_reserved_reload_outcome(
        &mut self,
        activation: ReloadActivation,
    ) -> Result<(ProjectedBatch, AuditedReloadResult), ReloadRejection> {
        if self.storage_is_busy() {
            return Err(ReloadRejection::Busy);
        }
        let Some(mut provisional) = self.reload_provisional.take() else {
            return Err(ReloadRejection::StaleRevision);
        };
        if provisional.activation != activation {
            self.reload_provisional = Some(provisional);
            return Err(ReloadRejection::StaleRevision);
        }
        let (outcome, result, next_state) = match provisional.state {
            AuditedReloadState::ReadySuccess { success, failure } => (
                *success,
                AuditedReloadResult::Success,
                AuditedReloadState::CommittingSuccess { failure },
            ),
            AuditedReloadState::ReadyFailure { failure, rejection } => (
                *failure,
                AuditedReloadResult::Failure(rejection),
                AuditedReloadState::CommittingFailure { rejection },
            ),
            state => {
                provisional.state = state;
                self.reload_provisional = Some(provisional);
                return Err(ReloadRejection::Busy);
            }
        };
        provisional.state = next_state;
        self.reload_provisional = Some(provisional);
        Ok((outcome, result))
    }

    fn submit_reload_failure_after_rejection(
        &mut self,
        activation: ReloadActivation,
        rejection: ReloadRejection,
        reply: tokio::sync::oneshot::Sender<Result<AuditedReloadResult, ReloadRejection>>,
    ) -> Option<StateCoreExit> {
        let Some(mut provisional) = self.reload_provisional.take() else {
            return Some(StateCoreExit::Corrupt(CorruptionCause::ApplyFailed));
        };
        if provisional.activation != activation {
            self.reload_provisional = Some(provisional);
            return Some(StateCoreExit::Corrupt(CorruptionCause::ApplyFailed));
        }
        let failure = match provisional.state {
            AuditedReloadState::CommittingSuccess { failure } => *failure,
            state => {
                provisional.state = state;
                self.reload_provisional = Some(provisional);
                return Some(StateCoreExit::Corrupt(CorruptionCause::ApplyFailed));
            }
        };
        // One wake notice, not two: the outcome commit below needs a free request slot.
        if self
            .storage_limit_writer
            .replace_reservation(
                provisional.reservation_transaction_id,
                failure.batch.transaction_id(),
                provisional.previous.storage_limits(),
            )
            .is_err()
        {
            provisional.state = AuditedReloadState::CommittingFailure { rejection };
            self.reload_provisional = Some(provisional);
            return Some(StateCoreExit::Indeterminate(
                IndeterminateCause::StorageIndeterminate,
            ));
        }
        provisional.reservation_transaction_id = failure.batch.transaction_id();
        provisional.state = AuditedReloadState::CommittingFailure { rejection };
        self.reload_provisional = Some(provisional);
        self.submit_reload_outcome(
            activation,
            failure,
            AuditedReloadResult::Failure(rejection),
            reply,
        )
    }

    fn finalize_reload(
        &mut self,
        activation: ReloadActivation,
    ) -> Result<crate::runtime_config::ConfigRevision, ReloadRejection> {
        let provisional = self
            .reload_provisional
            .take()
            .ok_or(ReloadRejection::StaleRevision)?;
        if provisional.activation != activation {
            self.reload_provisional = Some(provisional);
            return Err(ReloadRejection::StaleRevision);
        }
        if !matches!(
            provisional.state,
            AuditedReloadState::DurableSuccess | AuditedReloadState::DurableFailure
        ) {
            self.reload_provisional = Some(provisional);
            return Err(ReloadRejection::Busy);
        }
        let Some(handle) = self.reload_handle.clone() else {
            self.reload_provisional = Some(provisional);
            return Err(ReloadRejection::StorageUnavailable);
        };
        let durable_success = matches!(provisional.state, AuditedReloadState::DurableSuccess);
        if !durable_success || !provisional.changes_live_state {
            let result = handle.activate_after(provisional.previous.revision(), || {
                self.storage_limit_writer
                    .finalize(provisional.reservation_transaction_id)
                    .map_err(map_storage_reload_rejection)
            });
            return match result {
                Ok(()) => Ok(provisional.previous.revision()),
                Err(rejection) => {
                    self.reload_provisional = Some(provisional);
                    Err(rejection)
                }
            };
        }
        let publication = Arc::clone(&provisional.candidate);
        let result = handle.publish_after(provisional.previous.revision(), publication, || {
            self.storage_limit_writer
                .finalize(provisional.reservation_transaction_id)
                .map_err(map_storage_reload_rejection)?;
            self.apply_runtime_snapshot(&provisional.candidate);
            Ok(())
        });
        match result {
            Ok(_) => Ok(provisional.candidate.revision()),
            Err(rejection) => {
                self.reload_provisional = Some(provisional);
                Err(rejection)
            }
        }
    }

    /// Does what the administration asks. `waiting` is how much input waits meanwhile.
    fn step_admin_request(
        &mut self,
        request: AdminCoreRequest,
        waiting: usize,
    ) -> Option<StateCoreExit> {
        let (event, mutation, after_image, reply) = match request {
            AdminCoreRequest::CommitAudit { event, reply } => (event, None, None, reply),
            AdminCoreRequest::CommitMutation { event, reply } => match self
                .prepare_admin_mutation(&event)
            {
                Ok((mutation, after_image)) => (event, Some(mutation), Some(after_image), reply),
                Err(failure) => {
                    let _sent = reply.send(Err(failure));
                    return None;
                }
            },
            AdminCoreRequest::Snapshot { reply } => {
                let _sent = reply.send(Ok(self.admin_snapshot(waiting)));
                return None;
            }
            AdminCoreRequest::Show { target, reply } => {
                let _sent = reply.send(self.admin_show(&target));
                return None;
            }
            AdminCoreRequest::Kill { user_id, reply } => {
                let _sent = reply.send(self.admin_kill(user_id));
                return None;
            }
            AdminCoreRequest::PeerQuarantine { reply, .. } if self.context.quiescing => {
                let _sent = reply.send(Err(AdminCoreFailure::Quiescing));
                return None;
            }
            AdminCoreRequest::PeerQuarantine {
                server,
                is_locked_out,
                reply,
            } => {
                let context = &mut self.context;
                self.router
                    .set_quarantine(context, server, is_locked_out, reply);
                return None;
            }
            AdminCoreRequest::Links { reply } => {
                let _sent = reply.send(Ok(self.router.peer_links()));
                return None;
            }
            AdminCoreRequest::CommitRetention { checkpoint, reply } => {
                return self.step_admin_retention(*checkpoint, reply);
            }
        };
        if self.context.quiescing {
            let _sent = reply.send(Err(AdminCoreFailure::Quiescing));
            return None;
        }
        if self.storage_is_busy() {
            let _sent = reply.send(Err(AdminCoreFailure::Busy));
            return None;
        }
        let Ok(transaction_id) = next_transaction_id(self.context.entropy.as_mut()) else {
            return Some(StateCoreExit::Corrupt(CorruptionCause::ProjectionFailed));
        };
        let (history_writes, history) = match self.prepare_admin_history(mutation, &event) {
            Ok(prepared) => prepared,
            Err(failure) => {
                let _sent = reply.send(Err(failure));
                return None;
            }
        };
        let projected = project_admin_event(
            transaction_id,
            &event,
            after_image
                .as_ref()
                .map(|after_image| (after_image, history_writes.as_slice())),
            &self.context.index,
            &self.context.keys,
            self.context.head,
            self.context.ceilings,
        );
        let projected = match projected {
            Ok(projected) => projected,
            Err(RuntimeError::Storage(error @ StorageError::LimitExceeded)) => {
                self.context.change_refused(error);
                let _sent = reply.send(Err(AdminCoreFailure::StorageUnavailable));
                return None;
            }
            Err(_) => return Some(StateCoreExit::Corrupt(CorruptionCause::ProjectionFailed)),
        };
        let ProjectedBatch { batch, updates } = projected;
        match self.context.bridge.submit(batch) {
            Ok(submitted) if submitted == transaction_id => {
                self.context.admin_commit = Some(PendingAdminCommit {
                    transaction_id,
                    updates,
                    mutation,
                    history,
                    reload_activation: None,
                    reply: PendingAdminReply::Admin(reply),
                });
                None
            }
            Ok(_) => Some(StateCoreExit::Indeterminate(
                IndeterminateCause::TransactionMismatch,
            )),
            Err(SubmitError::Storage(error)) => {
                self.context.change_refused(error);
                let _sent = reply.send(Err(AdminCoreFailure::StorageUnavailable));
                None
            }
            Err(SubmitError::Bridge(failure)) => Some(StateCoreExit::Indeterminate(
                IndeterminateCause::Bridge(failure),
            )),
        }
    }

    fn step_admin_retention(
        &mut self,
        checkpoint: AdminAuditCheckpoint,
        reply: tokio::sync::oneshot::Sender<AdminCoreResult>,
    ) -> Option<StateCoreExit> {
        // A clock that has just jumped does not say which events are old.
        let clock_is_trusted = self
            .context
            .utc_now()
            .is_ok_and(|now| self.context.drift().accepts_wall(self.context.now(), now));
        if !clock_is_trusted {
            let _sent = reply.send(Err(AdminCoreFailure::Unavailable));
            return None;
        }
        if self.storage_is_busy() {
            let _sent = reply.send(Err(AdminCoreFailure::Busy));
            return None;
        }
        let Ok(transaction_id) = next_transaction_id(self.context.entropy.as_mut()) else {
            return Some(StateCoreExit::Corrupt(CorruptionCause::ProjectionFailed));
        };
        let projected = project_admin_audit_retention(
            transaction_id,
            &checkpoint,
            &self.context.index,
            &self.context.keys,
            self.context.head,
            self.context.ceilings,
        );
        let projected = match projected {
            Ok(projected) => projected,
            Err(
                RuntimeError::Storage(StorageError::LimitExceeded | StorageError::StaleState)
                | RuntimeError::LimitExceeded,
            ) => {
                let _sent = reply.send(Err(AdminCoreFailure::StorageUnavailable));
                return None;
            }
            Err(_) => return Some(StateCoreExit::Corrupt(CorruptionCause::ProjectionFailed)),
        };
        let ProjectedBatch { batch, updates } = projected;
        match self.context.bridge.submit(batch) {
            Ok(submitted) if submitted == transaction_id => {
                self.context.admin_commit = Some(PendingAdminCommit {
                    transaction_id,
                    updates,
                    mutation: None,
                    reload_activation: None,
                    history: None,
                    reply: PendingAdminReply::Admin(reply),
                });
                None
            }
            Ok(_) => Some(StateCoreExit::Indeterminate(
                IndeterminateCause::TransactionMismatch,
            )),
            Err(SubmitError::Storage(error)) => {
                self.context.change_refused(error);
                let _sent = reply.send(Err(AdminCoreFailure::StorageUnavailable));
                None
            }
            Err(SubmitError::Bridge(failure)) => Some(StateCoreExit::Indeterminate(
                IndeterminateCause::Bridge(failure),
            )),
        }
    }

    /// An edge has neither accounts nor channels that an operator could change.
    fn require_accounts(&self) -> AdminCoreResult {
        match self.router.edge_replica() {
            Some(_) => Err(AdminCoreFailure::Unavailable),
            None => Ok(()),
        }
    }

    /// The change that an event stands for, with the row that it leaves behind.
    fn prepare_admin_mutation(
        &self,
        event: &AdminAuditEvent,
    ) -> AdminCoreResult<(AdminMutation, AdminMutationAfterImage)> {
        if self.context.quiescing {
            return Err(AdminCoreFailure::Quiescing);
        }
        self.require_accounts()?;
        let mutation = AdminMutation::of(event, &self.context.conversations);
        let mutation = mutation.ok_or(AdminCoreFailure::InvalidTarget)?;
        self.validate_admin_mutation(mutation)?;
        Ok((mutation, self.prepare_admin_after_image(mutation)?))
    }

    fn validate_admin_mutation(&self, mutation: AdminMutation) -> AdminCoreResult {
        let domain = &self.context.domain;
        let is_possible = match mutation {
            AdminMutation::SuspendAccount {
                account_id,
                expires_at,
            } => {
                let now = self.context.utc_now();
                let now = now.map_err(|_| AdminCoreFailure::StorageUnavailable)?;
                domain.account(account_id).is_some() && now < expires_at
            }
            AdminMutation::RestoreAccount(account_id) => {
                domain.account_has_admin_suspension(account_id)
            }
            AdminMutation::QuarantineChannel(channel_id) => {
                let is_registered = domain.channel(channel_id).is_some_and(|channel| {
                    channel.persistence_policy() == PersistencePolicy::Registered
                });
                is_registered && !domain.channel_is_quarantined(channel_id)
            }
            AdminMutation::PurgeChannelHistory(channel_id) => {
                return self.validate_history_purge(channel_id);
            }
            AdminMutation::CloseChannel(_) => true,
        };
        if is_possible {
            Ok(())
        } else {
            Err(AdminCoreFailure::InvalidTarget)
        }
    }

    fn prepare_admin_after_image(
        &self,
        mutation: AdminMutation,
    ) -> Result<AdminMutationAfterImage, AdminCoreFailure> {
        let revision = self
            .context
            .domain
            .revision()
            .checked_add(1)
            .map_err(|_| AdminCoreFailure::StorageUnavailable)?;
        match mutation {
            AdminMutation::SuspendAccount {
                account_id,
                expires_at,
            } => {
                let mut account = self
                    .context
                    .domain
                    .durable_account(account_id)
                    .ok_or(AdminCoreFailure::InvalidTarget)?;
                account.admin_suspension_expires_at = Some(expires_at);
                account.revision = revision;
                Ok(AdminMutationAfterImage::Account(account))
            }
            AdminMutation::RestoreAccount(account_id) => {
                let mut account = self
                    .context
                    .domain
                    .durable_account(account_id)
                    .ok_or(AdminCoreFailure::InvalidTarget)?;
                account.admin_suspension_expires_at = None;
                account.revision = revision;
                Ok(AdminMutationAfterImage::Account(account))
            }
            AdminMutation::QuarantineChannel(channel_id) => {
                let mut channel = self
                    .context
                    .domain
                    .durable_channel(channel_id)
                    .ok_or(AdminCoreFailure::InvalidTarget)?;
                channel.admin_quarantined = true;
                Ok(AdminMutationAfterImage::Channel(channel))
            }
            AdminMutation::PurgeChannelHistory(_) => Ok(AdminMutationAfterImage::OnlyHistory),
            AdminMutation::CloseChannel(id) => Ok(AdminMutationAfterImage::NoConversation(id)),
        }
    }

    fn admin_kill(&mut self, user_id: UserId) -> AdminCoreResult {
        if self.context.quiescing {
            return Err(AdminCoreFailure::Quiescing);
        }
        if self.end_user(user_id) {
            Ok(())
        } else {
            Err(AdminCoreFailure::InvalidTarget)
        }
    }

    /// Ends the session of a user, wherever the user is connected. `false` if there is none.
    fn end_user(&mut self, user: UserId) -> bool {
        self.context.end_user(user) || self.router.end_user_of_edge(&mut self.context, user)
    }

    fn apply_admin_mutation(&mut self, mutation: AdminMutation) -> Result<(), DomainError> {
        match mutation {
            AdminMutation::SuspendAccount {
                account_id,
                expires_at,
            } => {
                let users = self.context.domain.users_for_account(account_id);
                self.context
                    .domain
                    .admin_suspend_account(account_id, expires_at)?;
                for user_id in users {
                    self.end_user(user_id);
                }
            }
            AdminMutation::RestoreAccount(account_id) => {
                self.context.domain.admin_restore_account(account_id)?;
            }
            AdminMutation::QuarantineChannel(channel_id) => {
                self.context.domain.admin_quarantine_channel(channel_id)?;
            }
            AdminMutation::PurgeChannelHistory(_) => {
                self.context.domain.admin_purge_history()?;
            }
            AdminMutation::CloseChannel(id) => {
                let closed = self.context.conversations.close(id);
                closed.map_err(|_| DomainError::InvariantViolation)?;
            }
        }
        Ok(())
    }

    fn admin_snapshot(&self, waiting: usize) -> AdminCoreSnapshot {
        let head = self.context.head;
        let client_queues = self.context.sessions.queue_snapshot();
        let [link_bytes, link_capacity] = self.router.link_queue_bytes();
        let snapshot = AdminCoreSnapshot::new(
            [
                self.context.now().get() / 1_000,
                usize_u64(self.context.sessions.len()),
                0,
                usize_u64(self.context.sessions.registered_len()),
                usize_u64(self.logged_in_sessions()),
                usize_u64(self.context.domain.channel_count()),
                self.context.budget.charged(),
                self.context.budget.capacity(),
            ],
            [
                head.logical_database_bytes,
                head.bulk_database_bytes,
                0,
                self.context.ceilings.database_max_bytes,
                head.backup_stream_bytes,
                self.context.ceilings.backup_max_bytes,
                head.state_generation,
                0,
                head.storage_commit_sequence,
                0,
                0,
                0,
                0,
                0,
            ],
            [
                usize_u64(waiting),
                client_queues.queued_bytes(),
                client_queues.capacity_bytes(),
                link_bytes,
                link_capacity,
                usize_u64(self.context.crypto.in_flight()),
                usize_u64(self.context.crypto.capacity()),
                usize_u64(self.context.bridge.jobs()),
                usize_u64(STORAGE_HANDOFF_CAPACITY),
                client_queues.query_snapshots(),
                client_queues.query_rows(),
            ],
        );
        self.with_role_stats(snapshot)
    }

    /// The clients of this relay that are logged in. An edge has their accounts from its
    /// coordinator.
    fn logged_in_sessions(&self) -> usize {
        let edge = self.router.edge_replica();
        let is_logged_in = |user: &UserId| match edge {
            Some(replica) => replica
                .session(*user)
                .is_some_and(|session| session.account.is_some()),
            None => self
                .context
                .domain
                .session(*user)
                .is_some_and(|session| session.account_id().is_some()),
        };
        self.context.sessions.users().filter(is_logged_in).count()
    }

    /// Adds the figures that the router knows.
    fn with_role_stats(&self, snapshot: AdminCoreSnapshot) -> AdminCoreSnapshot {
        let snapshot = snapshot.with_conversations(self.router.conversation_stats(&self.context));
        match self.router.federation_stats() {
            Some(values) => snapshot.with_federation(values),
            None => snapshot,
        }
    }

    fn step_admin_completion(
        &mut self,
        message: StorageCompletionMessage,
    ) -> Option<StateCoreExit> {
        let Some(pending) = self.context.admin_commit.take() else {
            return Some(StateCoreExit::Indeterminate(
                IndeterminateCause::UnexpectedCompletion,
            ));
        };
        if pending.transaction_id != message.transaction_id {
            return Some(StateCoreExit::Indeterminate(
                IndeterminateCause::TransactionMismatch,
            ));
        }
        match message.outcome {
            CommitOutcome::Committed(receipt) => {
                match self.apply_committed_admin(pending, receipt) {
                    Ok(reply) => reply.complete(),
                    Err(exit) => return Some(exit),
                }
                self.admin_commit_settled();
                self.maintain_history();
                None
            }
            CommitOutcome::Rejected(error) => {
                self.context.change_refused(error);
                match pending.reply {
                    PendingAdminReply::Admin(reply) => {
                        let _sent = reply.send(Err(AdminCoreFailure::StorageUnavailable));
                        self.admin_commit_settled();
                        None
                    }
                    PendingAdminReply::Reload {
                        activation,
                        result: AuditedReloadResult::Success,
                        reply,
                    } if pending.reload_activation == Some(activation) => self
                        .submit_reload_failure_after_rejection(
                            activation,
                            ReloadRejection::StorageUnavailable,
                            reply,
                        ),
                    PendingAdminReply::Reload { .. } | PendingAdminReply::DeferredHistoryPurge => {
                        Some(StateCoreExit::Indeterminate(
                            IndeterminateCause::StorageIndeterminate,
                        ))
                    }
                }
            }
            CommitOutcome::Indeterminate => Some(StateCoreExit::Indeterminate(
                IndeterminateCause::StorageIndeterminate,
            )),
        }
    }

    /// Lets the router go on after an administrative change. After the
    /// outcome of a reload it has to wait until the reload is final.
    fn admin_commit_settled(&mut self) {
        if self.reload_provisional.is_none() {
            self.router.batch_settled(&mut self.context);
        }
    }

    fn apply_committed_admin(
        &mut self,
        pending: PendingAdminCommit,
        receipt: CommitReceipt,
    ) -> Result<PendingAdminReply, StateCoreExit> {
        if receipt.transaction_id != pending.transaction_id {
            return Err(StateCoreExit::Indeterminate(
                IndeterminateCause::TransactionMismatch,
            ));
        }
        self.context
            .head_stored(HeadCounters::from_receipt(&receipt));
        self.context.index.commit(receipt.records, pending.updates);
        if let Some(mutation) = pending.mutation {
            self.apply_admin_mutation(mutation)
                .map_err(|_| StateCoreExit::Corrupt(CorruptionCause::ApplyFailed))?;
        }
        if let Some(history) = pending.history {
            self.context
                .history
                .as_mut()
                .ok_or(StateCoreExit::Corrupt(CorruptionCause::ApplyFailed))?
                .committed(history)
                .map_err(|_| StateCoreExit::Corrupt(CorruptionCause::ApplyFailed))?;
        }
        if let Some(activation) = pending.reload_activation {
            let result = pending
                .reply
                .reload_result()
                .ok_or(StateCoreExit::Corrupt(CorruptionCause::ApplyFailed))?;
            self.mark_reload_outcome_durable(activation, result)?;
        }
        self.defer_history_purge_reply(pending.mutation, pending.reply)
    }

    fn mark_reload_outcome_durable(
        &mut self,
        activation: ReloadActivation,
        result: AuditedReloadResult,
    ) -> Result<(), StateCoreExit> {
        let provisional = self
            .reload_provisional
            .as_mut()
            .filter(|provisional| provisional.activation == activation)
            .ok_or(StateCoreExit::Corrupt(CorruptionCause::ApplyFailed))?;
        provisional.state = match (&provisional.state, result) {
            (AuditedReloadState::CommittingSuccess { .. }, AuditedReloadResult::Success) => {
                AuditedReloadState::DurableSuccess
            }
            (
                AuditedReloadState::CommittingFailure {
                    rejection: expected,
                },
                AuditedReloadResult::Failure(actual),
            ) if *expected == actual => AuditedReloadState::DurableFailure,
            _ => return Err(StateCoreExit::Corrupt(CorruptionCause::ApplyFailed)),
        };
        Ok(())
    }

    fn step_physical_close(&mut self, notice: PhysicalCloseNotice) -> Option<StateCoreExit> {
        if !self
            .context
            .record_physical_close(notice.generation, notice.closed_at)
        {
            drop(notice.state_permit);
            return Some(StateCoreExit::Corrupt(
                CorruptionCause::ConnectionStateFailed,
            ));
        }
        match self.context.sessions.begin_physical_close(notice) {
            Ok(Some(ready)) => self.finish_physical_close(ready),
            Ok(None) => None,
            Err(rejected) => {
                drop(rejected.state_permit);
                Some(StateCoreExit::Corrupt(
                    CorruptionCause::ConnectionStateFailed,
                ))
            }
        }
    }

    /// Removes the connection of a client that has left, once all that it sent is carried out.
    fn finish_physical_close(&mut self, notice: PhysicalCloseNotice) -> Option<StateCoreExit> {
        if self.router.has_lines_of(&self.context, notice.generation) {
            self.departing.push(notice);
            return None;
        }
        if !self
            .context
            .release_connection(notice.generation, notice.closed_at, true)
        {
            drop(notice.state_permit);
            return Some(StateCoreExit::Corrupt(
                CorruptionCause::ConnectionStateFailed,
            ));
        }
        self.router
            .connection_closed(&mut self.context, notice.generation, notice.reason);
        drop(notice.state_permit);
        None
    }

    /// Removes the connections whose last line has been carried out meanwhile.
    fn finish_departures(&mut self) -> Option<StateCoreExit> {
        let mut departing = std::mem::take(&mut self.departing).into_iter();
        departing.find_map(|notice| self.finish_physical_close(notice))
    }

    /// Handles one inbox message; `Some` ends the loop.
    pub fn step_message(&mut self, message: StateCoreMessage) -> Option<StateCoreExit> {
        let exit = match message {
            StateCoreMessage::Opened {
                generation,
                purpose,
                source,
                sink,
                acknowledgement,
            } => self.open_connection(generation, purpose, source, sink, acknowledgement),
            StateCoreMessage::Line {
                generation,
                sequence,
                message,
                place,
            } => self.route_line(generation, sequence, *message, place),
        };
        if exit.is_none() {
            // Every accepted input can have grown an outbound queue, so the
            // 95-percent class is applied once the work that
            // could have crossed it is complete.
            let _evicted = self.context.shed_overloaded_connections();
        }
        exit
    }

    fn open_connection(
        &mut self,
        generation: ConnectionGeneration,
        purpose: crate::purpose::ListenerPurpose,
        source: SourceAddressKey,
        sink: Arc<dyn crate::connection::sink::ClientSink>,
        acknowledgement: tokio::sync::oneshot::Sender<ConnectionOpenOutcome>,
    ) -> Option<StateCoreExit> {
        let Ok(input) = self
            .client_inputs
            .as_ref()
            .map(|inputs| inputs.open(generation))
            .transpose()
        else {
            let _sent = acknowledgement.send(ConnectionOpenOutcome::Refused);
            return None;
        };
        let is_admitted = self
            .context
            .admit_connection(generation, purpose, source, sink)
            .is_ok();
        let outcome = if is_admitted {
            self.router.connection_opened(&mut self.context, generation);
            input.map_or(
                ConnectionOpenOutcome::Accepted,
                ConnectionOpenOutcome::AcceptedInput,
            )
        } else {
            ConnectionOpenOutcome::Refused
        };
        if acknowledgement.send(outcome).is_err() && is_admitted {
            // The connection has given up waiting, and nobody will tell of its end.
            self.context.release_connection(generation, None, false);
            self.router
                .connection_closed(&mut self.context, generation, CloseReason::Deadline);
        }
        None
    }

    fn route_line(
        &mut self,
        generation: ConnectionGeneration,
        sequence: u64,
        message: ParsedMessage,
        place: Option<ClientLinePermit>,
    ) -> Option<StateCoreExit> {
        let acceptance = match self.context.sessions.accept_line(generation, sequence) {
            Ok(Some(acceptance)) => acceptance,
            Ok(None) => return None,
            Err(_) => {
                return Some(StateCoreExit::Corrupt(
                    CorruptionCause::ConnectionStateFailed,
                ));
            }
        };
        if !acceptance.route || self.context.quiescing {
            return acceptance
                .completed_close
                .and_then(|notice| self.finish_physical_close(notice));
        }
        let observation = CommandObservation::of(&message, place);
        let outcome = self
            .router
            .route(&mut self.context, generation, message, observation);
        if let RouteOutcome::Close(reason) = outcome {
            self.context.close_connection(generation, reason);
        }
        acceptance
            .completed_close
            .and_then(|notice| self.finish_physical_close(notice))
    }

    fn step_maintenance(&mut self, event: MaintenanceEvent) {
        if event == MaintenanceEvent::Minute {
            self.context.check_drift();
        }
        self.router.maintenance(&mut self.context, event);
    }

    /// Hands over the link messages that have arrived together. One that
    /// opens a batch ends the run; the others wait for its receipt.
    fn step_federation(&mut self, first: FederationInbound) {
        self.router.federation_inbound(&mut self.context, first);
        for _ in 1..INBOUND_QUEUE_ITEMS {
            if self.context.is_storing() {
                break;
            }
            let Ok(message) = self.federation_receiver.try_recv() else {
                break;
            };
            self.router.federation_inbound(&mut self.context, message);
        }
        self.router.continue_federation(&mut self.context);
    }

    /// Whether lines of clients wait.
    fn lines_wait(&self, inbox: &mpsc::Receiver<StateCoreMessage>) -> bool {
        let inputs = self.client_inputs.as_ref();
        !inbox.is_empty() || inputs.is_some_and(|inputs| inputs.len() != 0)
    }

    /// How many lines and requests of clients, ends of connections and messages of links wait.
    fn waiting_input(
        &self,
        inbox: &mpsc::Receiver<StateCoreMessage>,
        physical_closes: &ConnectionCloseInbox,
    ) -> usize {
        let inputs = self.client_inputs.as_ref();
        [
            inbox.len(),
            inputs.map_or(0, client_input::ClientInputs::len),
            physical_closes.len(),
            self.waiting_requests(),
            self.federation_receiver.len(),
        ]
        .iter()
        .sum()
    }

    /// Whether the state owner has anything to do but for a link.
    fn others_wait(&self, inbox: &mpsc::Receiver<StateCoreMessage>, wake: Option<Instant>) -> bool {
        (self.maintenance_open && !self.maintenance_receiver.is_empty())
            || self.lines_wait(inbox)
            || inbox.is_closed()
            || self.waiting_requests() != 0
            || self.router.has_work(&self.context)
            || wake.is_some_and(|wake| wake <= Instant::now())
    }

    /// Whether a batch is staged that storage can have now. While a reload is
    /// not final its limits are not certain.
    fn has_batch_to_submit(&self) -> bool {
        self.context.has_staged_batch()
            && self.reload_provisional.is_none()
            && self.checkpoint_pending.is_none()
    }

    /// Hands the staged batch to storage; `Some` ends the loop.
    fn step_batch(&mut self) -> Option<StateCoreExit> {
        match self.context.submit_batch() {
            Ok(None) => None,
            Ok(Some(rejection)) => {
                self.report_rejection(rejection);
                self.router.batch_settled(&mut self.context);
                None
            }
            Err(exit) => Some(exit),
        }
    }

    fn report_rejection(&mut self, rejection: Rejection) {
        let Rejection { mut origin, error } = rejection;
        let result = storage_rejection_result(error);
        self.context.complete_staged_origin(&mut origin, result);
        self.router.batch_rejected(&mut self.context, origin, error);
    }

    /// Fires every due timer.
    pub fn step_wake(&mut self) {
        let now = self.context.now();
        self.context.whowas.expire(now);
        self.context.erase_idle_prefixes_at(now);
        while let Some(entry) = self.context.timers.pop_due(now) {
            self.router.timer_fired(&mut self.context, entry);
        }
        if self.context.ends_tidying_pause(now) && !self.context.is_storing() {
            self.router.batch_settled(&mut self.context);
        }
        // A due timer can page a query or retry a fanout, so the same
        // 95-percent class applies to time-driven output as to input.
        let _evicted = self.context.shed_overloaded_connections();
    }

    /// Consumes one storage receipt; `Some` ends the loop.
    fn step_completion(&mut self, message: StorageCompletionMessage) -> Option<StateCoreExit> {
        if self.context.admin_commit.is_some() {
            return self.step_admin_completion(message);
        }
        match self.context.consume_completion(message) {
            Ok(None) => self.router.batch_applied(&mut self.context),
            Ok(Some(rejection)) => self.report_rejection(rejection),
            Err(exit) => return Some(exit),
        }
        self.router.batch_settled(&mut self.context);
        self.maintain_history();
        None
    }

    /// Runs the actor until it exits.
    #[allow(clippy::too_many_arguments)]
    pub async fn run(
        &mut self,
        mut inbox: mpsc::Receiver<StateCoreMessage>,
        mut physical_closes: ConnectionCloseInbox,
        mut lifecycle: mpsc::Receiver<LifecycleRequest>,
        mut storage: mpsc::Receiver<StorageCompletionMessage>,
        mut storage_reads: mpsc::Receiver<StorageReadCompletionMessage>,
        mut checkpoints: mpsc::Receiver<StorageCheckpointCompletionMessage>,
        mut crypto: mpsc::Receiver<CryptoCompletionMessage<CryptoJobOutput>>,
        token: CancellationToken,
    ) -> StateCoreExit {
        let mut storage_reads_open = true;
        let mut crypto_open = true;
        let mut cancellation_open = true;
        let mut lifecycle_open = true;
        let mut physical_closes_open = true;
        let mut prefer_client_input = false;
        let mut turns = Turns::new();
        let mut federation_served_last = false;
        let mut cancellation_pending = false;
        let mut lifecycle_target = None;
        let mut lifecycle_completed = None;
        let mut lifecycle_replies = PendingLifecycleReplies::default();
        let mut shutdown_connections_started = false;
        let mut shutdown_router_started = false;
        let mut shutdown_acknowledgements = Vec::new();
        let mut flush_poll = tokio::time::interval(SHUTDOWN_FLUSH_POLL);
        flush_poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        flush_poll.tick().await;
        let mut progress = tokio::time::interval(PROGRESS_INTERVAL);
        progress.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        progress.tick().await;
        loop {
            if let Some(exit) = self.install_ready_checkpoint() {
                return exit;
            }
            // A staged batch holds the inbox until storage answers, so every
            // connection observes its own commands in order and no other plan
            // advances the revision underneath the staged one.
            // Reads and crypto jobs that the router waits for are held as
            // well, because it may stage a plan to go on, and come before new
            // input. Few reads are held: without input only a timer asks for
            // another.
            let hold_inbox = self.storage_is_busy();
            if !shutdown_router_started
                && lifecycle_target.is_some_and(|phase| phase >= LifecyclePhase::Drain)
                && !hold_inbox
                && self.reload_pending.is_none()
                && self.reload_provisional.is_none()
            {
                self.router.begin_shutdown(&mut self.context);
                shutdown_router_started = true;
                continue;
            }
            let safe_point = !hold_inbox && self.router.reload_ready();
            if safe_point {
                if self.reload_pending.is_some() {
                    match self.activate_pending_reload() {
                        Some(exit) => return exit,
                        // The pending reload kept this pass from beginning the
                        // router shutdown above. Restart the pass so that guard
                        // runs before any Drain acknowledgement; the activation
                        // always takes the pending reload, so this cannot repeat.
                        None => continue,
                    }
                }
                let activation_barrier =
                    self.reload_pending.is_some() || self.reload_provisional.is_some();
                if !activation_barrier
                    && lifecycle_target.is_some_and(|phase| phase >= LifecyclePhase::Drain)
                    && !lifecycle_completed.is_some_and(|phase| phase >= LifecyclePhase::Drain)
                {
                    if !shutdown_connections_started {
                        shutdown_acknowledgements = self.begin_connection_shutdown();
                        shutdown_connections_started = true;
                    }
                    lifecycle_replies.acknowledge(LifecyclePhase::Drain);
                    lifecycle_completed = Some(LifecyclePhase::Drain);
                }
                if !activation_barrier
                    && lifecycle_target.is_some_and(|phase| phase >= LifecyclePhase::Flush)
                    && !lifecycle_completed.is_some_and(|phase| phase >= LifecyclePhase::Flush)
                    && shutdown_acknowledgements
                        .iter()
                        .all(FlushAcknowledgement::is_acknowledged)
                    // Writer completion can precede physical close and durable session
                    // cleanup.
                    && self.context.sessions.is_empty()
                {
                    lifecycle_replies.acknowledge(LifecyclePhase::Flush);
                    lifecycle_completed = Some(LifecyclePhase::Flush);
                }
                if cancellation_pending && !activation_barrier {
                    return StateCoreExit::Cancelled;
                }
            }
            let activation_barrier =
                self.reload_pending.is_some() || self.reload_provisional.is_some();
            let provisional_barrier = self.reload_provisional.is_some();
            let waiting_for_shutdown_flush = safe_point
                && lifecycle_target.is_some_and(|phase| phase >= LifecyclePhase::Flush)
                && !lifecycle_completed.is_some_and(|phase| phase >= LifecyclePhase::Flush);
            let wake = self.wake_instant();
            let prefix_wake = self.prefix_wake_instant();
            let whowas_wake = self.whowas_wake_instant();
            // A sleep that was made in this pass is never ready at once. While
            // input keeps coming, only this check lets a timer fire.
            let is_wake_due = !hold_inbox
                && !provisional_barrier
                && wake.is_some_and(|wake| wake <= Instant::now());
            // Alternate the two input lanes when both are ready. Checking the
            // receiver here cannot lose a wake: a late control message waits
            // behind at most the one client line selected in this iteration.
            let prefer_control = !prefer_client_input && (!inbox.is_empty() || inbox.is_closed());
            let lines_wait = self.lines_wait(&inbox);
            let is_requests_turn =
                !hold_inbox && !activation_barrier && turns.is_requests_turn(lines_wait);
            let works = is_requests_turn && self.router.has_work(&self.context);
            // Links with much to say take turns with all other input.
            let prefer_others = federation_served_last && self.others_wait(&inbox, wake);
            let links_without_room = self.router.links_without_room();
            let exit = tokio::select! {
                biased;
                () = token.cancelled(), if cancellation_open => {
                    cancellation_open = false;
                    cancellation_pending = true;
                    self.context.quiescing = true;
                    (safe_point && !activation_barrier).then_some(StateCoreExit::Cancelled)
                },
                request = lifecycle.recv(), if lifecycle_open => match request {
                    Some(request) => {
                        let (requested, reply) = request.into_parts();
                        self.context.quiescing = true;
                        if requested == LifecyclePhase::Stop {
                            lifecycle_replies.supersede();
                            let _sent = reply.send(Ok(()));
                            Some(StateCoreExit::Stopped)
                        } else if lifecycle_completed.is_some_and(|current| current >= requested) {
                            let _sent = reply.send(Ok(()));
                            None
                        } else if lifecycle_target.is_some_and(|current| current >= requested) {
                            let _sent = reply.send(Err(LifecycleFailure::Busy));
                            None
                        } else {
                            lifecycle_target = Some(requested);
                            if requested == LifecyclePhase::Quiesce {
                                let _sent = reply.send(Ok(()));
                                lifecycle_completed = Some(LifecyclePhase::Quiesce);
                            } else {
                                lifecycle_replies.install(requested, reply);
                            }
                            None
                        }
                    }
                    None => {
                        lifecycle_open = false;
                        None
                    }
                },
                _ = progress.tick() => {
                    self.maintain_history();
                    self.liveness.record_state_core(self.context.now());
                    None
                },
                () = std::future::ready(()), if self.has_batch_to_submit() => self.step_batch(),
                notice = physical_closes.recv(), if physical_closes_open && !provisional_barrier => {
                    match notice {
                        Some(notice) => self.step_physical_close(notice),
                        None => {
                            physical_closes_open = false;
                            None
                        }
                    }
                },
                () = tokio::time::sleep_until(prefix_wake.unwrap_or_else(Instant::now)), if prefix_wake.is_some() && !provisional_barrier => {
                    self.context.erase_idle_prefixes();
                    None
                },
                () = tokio::time::sleep_until(whowas_wake.unwrap_or_else(Instant::now)), if whowas_wake.is_some() => {
                    // Privacy expiry remains runnable while storage or a reload waits.
                    self.context.whowas.expire(self.context.now());
                    None
                },
                completion = storage_reads.recv(), if storage_reads_open && !hold_inbox && !provisional_barrier => {
                    match completion {
                        Some(message) => {
                            self.context.storage_result_taken(&message);
                            self.router.storage_read_completed(&mut self.context, message);
                        }
                        None => storage_reads_open = false,
                    }
                    None
                },
                completion = crypto.recv(), if crypto_open && !hold_inbox && !provisional_barrier => {
                    match completion {
                        Some(message) => {
                            self.context.crypto.result_taken(message.job_id);
                            self.router.crypto_completed(&mut self.context, message);
                        }
                        None => crypto_open = false,
                    }
                    None
                },
                request = self.admin_receiver.recv(), if self.admin_open && !hold_inbox && !activation_barrier => match request {
                    Some(request) => {
                        let waiting = self.waiting_input(&inbox, &physical_closes);
                        self.step_admin_request(request, waiting)
                    }
                    None => {
                        self.admin_open = false;
                        None
                    }
                },
                () = std::future::ready(()), if is_wake_due => {
                    self.step_wake();
                    None
                },
                message = self.federation_receiver.recv(), if self.federation_open && self.router.takes_link_messages() && !prefer_others && !hold_inbox && !activation_barrier => {
                    federation_served_last = true;
                    match message {
                        Some(message) => self.step_federation(message),
                        None => self.federation_open = false,
                    }
                    None
                },
                () = std::future::ready(()), if self.router.has_federation_work() && !prefer_others && !hold_inbox && !activation_barrier => {
                    federation_served_last = true;
                    self.router.continue_federation(&mut self.context);
                    None
                },
                () = room_on_any(&links_without_room), if !links_without_room.is_empty() && !prefer_others && !hold_inbox && !activation_barrier => {
                    federation_served_last = true;
                    self.router.continue_federation(&mut self.context);
                    None
                },
                request = self.reload_receiver.recv(), if self.reload_open => match request {
                    Some(request) => self.step_reload_request(request),
                    None => {
                        self.reload_open = false;
                        None
                    }
                },
                completion = checkpoints.recv() => match completion {
                    Some(message) => self.step_checkpoint_completion(message),
                    None => Some(StateCoreExit::Indeterminate(
                        IndeterminateCause::CompletionChannelClosed,
                    )),
                },
                completion = storage.recv() => match completion {
                    Some(message) => {
                        self.context.others_wait = self.reload_pending.is_some()
                            || !self.admin_receiver.is_empty()
                            || !self.federation_receiver.is_empty()
                            || !storage_reads.is_empty()
                            || !crypto.is_empty()
                            || self.others_wait(&inbox, wake);
                        self.step_completion(message)
                    }
                    None => Some(StateCoreExit::Indeterminate(
                        IndeterminateCause::CompletionChannelClosed,
                    )),
                },
                event = self.maintenance_receiver.recv(), if self.maintenance_open && !hold_inbox && !activation_barrier => {
                    federation_served_last = false;
                    match event {
                        Some(event) => self.step_maintenance(event),
                        None => self.maintenance_open = false,
                    }
                    None
                },
                request = next_request(self.requests.as_mut()), if is_requests_turn => {
                    turns.requests_handled();
                    federation_served_last = false;
                    self.step_requests(request);
                    None
                },
                () = std::future::ready(()), if works => {
                    turns.requests_handled();
                    federation_served_last = false;
                    self.step_work();
                    None
                },
                message = async {
                    match &self.client_inputs {
                        Some(inputs) => inputs.recv().await,
                        None => std::future::pending().await,
                    }
                }, if self.client_inputs.is_some() && !prefer_control && !hold_inbox && !activation_barrier => {
                    prefer_client_input = false;
                    federation_served_last = false;
                    let exit = self.step_message(message);
                    turns.line_handled(self.storage_is_busy());
                    exit
                },
                message = inbox.recv(), if !hold_inbox && !activation_barrier => {
                    prefer_client_input = true;
                    federation_served_last = false;
                    let exit = match message {
                        Some(StateCoreMessage::Opened { .. }) if self.context.quiescing => None,
                        Some(message) => self.step_message(message),
                        None => Some(StateCoreExit::InboxClosed),
                    };
                    turns.line_handled(self.storage_is_busy());
                    exit
                },
                _ = flush_poll.tick(), if waiting_for_shutdown_flush => None,
                () = tokio::time::sleep_until(wake.unwrap_or_else(Instant::now)), if wake.is_some() && !provisional_barrier => {
                    self.step_wake();
                    None
                },
                () = std::future::ready(()), if self.router.has_idle_work() && !hold_inbox && !activation_barrier => {
                    self.router.continue_idle_work(&mut self.context);
                    None
                },
            };
            if let Some(exit) = exit.or_else(|| self.finish_departures()) {
                return exit;
            }
        }
    }

    fn wake_instant(&mut self) -> Option<Instant> {
        let deadline = self.context.next_wake()?;
        let now = self.context.now();
        let delay = deadline.get().saturating_sub(now.get());
        Some(Instant::now() + Duration::from_millis(delay))
    }

    fn prefix_wake_instant(&self) -> Option<Instant> {
        let deadline = self.context.prefixes.next_erasure_deadline()?;
        let now = self.context.now();
        let delay = deadline.get().saturating_sub(now.get());
        Some(Instant::now() + Duration::from_millis(delay))
    }

    fn whowas_wake_instant(&self) -> Option<Instant> {
        let deadline = self.context.whowas.next_deadline()?;
        let delay = deadline.get().saturating_sub(self.context.now().get());
        Some(Instant::now() + Duration::from_millis(delay))
    }
}

fn invite_reload_floor_accepts(limits: OperationalLimits, usage: OperationalUsage) -> bool {
    let limits = limits.values();
    usage.invites_per_channel <= limits.invites_per_channel
        && usage.invites_per_principal <= limits.invites_per_principal
        && usage.invites_global <= limits.invites_global
}

fn usize_u64(value: usize) -> u64 {
    u64::try_from(value).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod lifecycle_tests {
    use super::*;

    fn open_queued_connection(
        core: &mut StateCore,
    ) -> crate::test_support::TestResult<Arc<crate::connection::WriterQueue>> {
        use crate::connection::{ClientSink, QueueLimits, WriterQueue};
        let generation = ConnectionGeneration::new(1);
        let queue = WriterQueue::new(generation, QueueLimits::DEFAULT)?;
        let (acknowledgement, mut accepted) = tokio::sync::oneshot::channel();
        assert!(
            core.step_message(StateCoreMessage::Opened {
                generation,
                purpose: crate::purpose::ListenerPurpose::ClientOnion,
                source: crate::state_core::inbox::SourceAddressKey::onion_listener(),
                sink: Arc::clone(&queue) as Arc<dyn ClientSink>,
                acknowledgement,
            })
            .is_none()
        );
        assert!(matches!(
            accepted.try_recv()?,
            ConnectionOpenOutcome::Accepted
        ));
        Ok(queue)
    }

    fn queued_registration_lines(
        core: &mut StateCore,
        lines: &[&str],
    ) -> crate::test_support::TestResult {
        for (index, line) in lines.iter().enumerate() {
            let framed = agenc_relay_client_wire::FramedLine::new(line)?;
            let message = agenc_relay_client_wire::parse_message(framed)?.ok_or("message")?;
            assert!(
                core.route_line(
                    ConnectionGeneration::new(1),
                    u64::try_from(index)? + 1,
                    message,
                    None
                )
                .is_none()
            );
        }
        Ok(())
    }

    fn queued_error_then_close(
        queue: &crate::connection::WriterQueue,
        error: &str,
    ) -> crate::test_support::TestResult {
        let crate::connection::QueuePop::Frame(frame) = queue.pop() else {
            return Err("queued ERROR was discarded before writer delivery".into());
        };
        let text = std::str::from_utf8(frame.as_bytes())?;
        assert!(text.contains(error), "{text}");
        assert!(matches!(
            queue.pop(),
            crate::connection::QueuePop::Closed(_)
        ));
        Ok(())
    }

    #[test]
    fn a_client_quit_flushes_its_error_before_closing() -> crate::test_support::TestResult {
        let mut fixture =
            crate::test_support::StateCoreFixture::with_registration_router(vec![7; 1024])?;
        let core = fixture.state_mut()?;
        let queue = open_queued_connection(core)?;
        queued_registration_lines(core, &["QUIT :leaving"])?;
        queued_error_then_close(&queue, " ERROR :leaving")
    }

    #[test]
    fn a_preauth_rate_refusal_keeps_the_transport_open() -> crate::test_support::TestResult {
        use crate::admission::{BucketDemand, BucketKey, BucketKind, RateLimits};
        let mut fixture =
            crate::test_support::StateCoreFixture::with_registration_router(vec![7; 1024])?;
        let core = fixture.state_mut()?;
        let queue = open_queued_connection(core)?;
        let limits = RateLimits::defaults();
        core.context.buckets_mut().reload(limits);
        let demand = BucketDemand::new(
            BucketKind::PreAuthCommand,
            BucketKey::Connection(ConnectionGeneration::new(1)),
            limits.rate(BucketKind::PreAuthCommand).burst(),
        )?;
        let now = core.context.now();
        core.context
            .buckets_mut()
            .charge_all_or_nothing(now, &[demand])
            .map_err(|_| "consume preauth burst")?;
        queued_registration_lines(core, &["PING :retry-later"])?;
        let crate::connection::QueuePop::Frame(frame) = queue.pop() else {
            return Err("rate refusal was not delivered".into());
        };
        assert!(std::str::from_utf8(frame.as_bytes())?.contains(" 263 * PING :"));
        assert!(matches!(queue.pop(), crate::connection::QueuePop::Empty));
        assert_eq!(queue.closed_reason(), None);
        Ok(())
    }

    #[test]
    fn a_failed_registration_flushes_its_refusal_before_closing() -> crate::test_support::TestResult
    {
        let entropy = (0_u32..65_536)
            .map(|index| u8::try_from((index * 7 + 3) % 256).unwrap_or_default())
            .collect();
        let mut fixture = crate::test_support::StateCoreFixture::with_registration_router(entropy)?;
        let core = fixture.state_mut()?;
        let queue = open_queued_connection(core)?;
        queued_registration_lines(core, &["NICK pressure", "USER pressure 0 * :Pressure"])?;
        assert!(core.context.is_storing());
        core.router.batch_rejected(
            &mut core.context,
            Some(StagedOrigin::silent(ConnectionGeneration::new(1))),
            StorageError::Unavailable,
        );
        assert_eq!(core.context.domain().session_count(), 0);
        queued_error_then_close(&queue, " ERROR :Registration rejected")
    }

    fn invite_limits() -> Result<OperationalLimits, DomainError> {
        OperationalLimits::new(agenc_relay_domain::OperationalLimitValues {
            sessions_per_account: 8,
            channels_per_session: 64,
            members_per_channel: 4_096,
            channels: 100_000,
            invites_per_channel: 3,
            invites_per_principal: 2,
            invites_global: 4,
            contacts_per_account: 1_000,
        })
    }

    #[tokio::test]
    async fn a_standing_key_removed_before_its_cut_row_lands_needs_no_delete()
    -> crate::test_support::TestResult {
        let mut fixture = crate::test_support::StateCoreFixture::with_federation_coordinator(
            (0_u32..65_536)
                .map(|index| u8::try_from((index * 7 + 3) % 256).unwrap_or_default())
                .collect(),
            Vec::new(),
        )?;
        let context = fixture.context_mut()?;
        let edge = agenc_relay_types::ServerId::from_bytes(agenc_relay_testkit::bytes(240));
        let seed = crate::test_support::remote_session_seed(context, edge, "quill")?;
        let user_id = seed.user_id;
        let plan = context.domain().plan_session_opened(seed)?;
        fixture.store_plan(plan).await?;
        let core = fixture.state_mut()?;
        // A snapshot cut installs the edge's standing under a new generation
        // before any row of that generation is written; a refused cut batch
        // leaves it that way.
        let records = agenc_relay_domain::federation::CoordinatorProjection::standing_of(
            core.context.domain(),
            edge,
        );
        assert!(!records.is_empty(), "the session stands for its home edge");
        let projector = core.context.federation_mut().ok_or("no projector")?;
        projector.set_edge(
            edge,
            crate::state_core::projector::EdgeDelivery {
                projection_generation: 2,
                next_delivery_sequence: 0,
            },
        );
        projector.install_edge(edge, &records);
        let plan = core.context.domain().plan_session_disconnected(user_id)?;
        let request = crate::state_core::fanout::FanoutRequest::empty();
        core.context
            .stage_durable(plan, request, None)
            .map_err(|_| "staging was refused")?;
        // The removal must not delete the row the cut never wrote; the batch
        // projects and goes to storage instead of stopping the core.
        assert!(
            core.step_batch().is_none(),
            "the removal projects without the unwritten row"
        );
        assert!(
            core.context.is_storing(),
            "the batch is with storage after the removal projected"
        );
        Ok(())
    }

    #[test]
    fn invite_reload_floor_checks_each_live_counter() -> Result<(), DomainError> {
        let limits = invite_limits()?;
        let exact = OperationalUsage {
            invites_per_channel: 3,
            invites_per_principal: 2,
            invites_global: 4,
            ..OperationalUsage::default()
        };
        assert!(invite_reload_floor_accepts(limits, exact));
        for over in [
            OperationalUsage {
                invites_per_channel: 4,
                ..exact
            },
            OperationalUsage {
                invites_per_principal: 3,
                ..exact
            },
            OperationalUsage {
                invites_global: 5,
                ..exact
            },
        ] {
            assert!(!invite_reload_floor_accepts(limits, over));
        }
        Ok(())
    }

    #[tokio::test]
    async fn lifecycle_replies_are_bounded_idempotent_and_stop_supersedes_waiters() {
        let mut pending = PendingLifecycleReplies::default();
        let (drain_reply, drain) = tokio::sync::oneshot::channel();
        pending.install(LifecyclePhase::Drain, drain_reply);
        let (duplicate_reply, duplicate) = tokio::sync::oneshot::channel();
        pending.install(LifecyclePhase::Drain, duplicate_reply);
        assert_eq!(duplicate.await, Ok(Err(LifecycleFailure::Busy)));
        pending.acknowledge(LifecyclePhase::Drain);
        assert_eq!(drain.await, Ok(Ok(())));

        let (flush_reply, flush) = tokio::sync::oneshot::channel();
        pending.install(LifecyclePhase::Flush, flush_reply);
        pending.supersede();
        assert_eq!(flush.await, Ok(Err(LifecycleFailure::Superseded)));
    }
}

#[cfg(test)]
mod tests {
    mod admin_requests;
    mod admin_revision;
    mod admin_show;
    mod apply_and_query_fences;
    mod checkpoint_receipts;
    mod checkpoints;
    mod client_input;
    mod completion_exits;
    mod direct_steps;
    mod install_guards;
    mod invitations;
    mod link_turns;
    mod local_join;
    mod overload_ladder;
    mod presence;
    mod refusals;
    mod rehash_outcome_pairs;
    mod reload_barrier_fences;
    mod reload_floors;
    mod reload_requests;
    mod requests;
    mod requests_over_sockets;
    mod run_loop_barriers;
    mod settled_batches;
    mod shutdown_commits;
    mod staging_refusals;
    mod support;
    mod tidying;
    use agenc_relay_client_wire::{FramedLine, parse_message};
    use tokio::sync::{mpsc, oneshot};

    use super::{StateCoreExit, StateCoreMessage};
    use crate::cancel::CancellationToken;
    use crate::connection::{ClientSink, ConnectionGeneration};
    use crate::purpose::ListenerPurpose;
    use crate::state_core::inbox::{
        ConnectionOpenOutcome, LifecycleControl, LifecyclePhase, MaintenanceEvent,
        SourceAddressKey, connection_close_channel, lifecycle_channel,
    };
    use crate::sync::Arc;
    use crate::test_support::{FrameSink, StateCoreFixture, TestResult};

    /// Runs the actor with fresh control channels and returns its exit
    /// together with whatever the driver produced. The driver must keep the
    /// inbox sender alive until the actor exits, otherwise the closed inbox
    /// ends the run first.
    async fn run_core<Driver, Output>(
        registration: bool,
        driver: impl FnOnce(
            mpsc::Sender<StateCoreMessage>,
            LifecycleControl,
            CancellationToken,
        ) -> Driver,
    ) -> TestResult<(StateCoreExit, Output)>
    where
        Driver: Future<Output = TestResult<Output>>,
    {
        run_core_with(
            registration,
            |_| Ok(()),
            |inbox, lifecycle, token, ()| driver(inbox, lifecycle, token),
        )
        .await
    }

    /// Like `run_core`, with a setup step that may install private ports on
    /// the fixture before the actor starts and hand them to the driver.
    async fn run_core_with<Ports, Driver, Output>(
        registration: bool,
        setup: impl FnOnce(&mut StateCoreFixture) -> TestResult<Ports>,
        driver: impl FnOnce(
            mpsc::Sender<StateCoreMessage>,
            LifecycleControl,
            CancellationToken,
            Ports,
        ) -> Driver,
    ) -> TestResult<(StateCoreExit, Output)>
    where
        Driver: Future<Output = TestResult<Output>>,
    {
        let mut fixture = if registration {
            // Distinct bytes per draw so every session seed and transaction
            // identity differs; a constant script would collide on the second
            // registration.
            StateCoreFixture::with_registration_router(
                (0_u32..65_536)
                    .map(|index| u8::try_from((index * 7 + 3) % 256).unwrap_or_default())
                    .collect(),
            )?
        } else {
            StateCoreFixture::new(Vec::new())?
        };
        let ports = setup(&mut fixture)?;
        let mut parts = fixture.take_run_parts()?;
        let (inbox, inbox_receiver) = mpsc::channel(8);
        let (_close_port, close_inbox) = connection_close_channel();
        let (lifecycle, lifecycle_receiver) = lifecycle_channel();
        let token = CancellationToken::root();
        let driven = driver(inbox, lifecycle, token.child()?, ports);
        let run = parts.state.run(
            inbox_receiver,
            close_inbox,
            lifecycle_receiver,
            parts.storage,
            parts.storage_reads,
            parts.checkpoints,
            parts.crypto,
            token,
        );
        let (exit, output) = tokio::join!(run, driven);
        Ok((exit, output?))
    }

    async fn send(inbox: &mpsc::Sender<StateCoreMessage>, message: StateCoreMessage) -> TestResult {
        inbox
            .send(message)
            .await
            .map_err(|_| "the core closed its inbox")?;
        Ok(())
    }

    #[tokio::test]
    async fn ordered_lifecycle_requests_stop_an_idle_core() -> TestResult {
        let (exit, (_open, replies)) = run_core(false, |inbox, lifecycle, _token| async move {
            let mut replies = Vec::new();
            for phase in [
                LifecyclePhase::Quiesce,
                LifecyclePhase::Quiesce,
                LifecyclePhase::Drain,
                LifecyclePhase::Flush,
                LifecyclePhase::Stop,
            ] {
                replies.push(lifecycle.request(phase).await);
            }
            Ok((inbox, replies))
        })
        .await?;
        assert!(matches!(exit, StateCoreExit::Stopped), "{exit:?}");
        assert!(replies.iter().all(Result::is_ok), "{replies:?}");
        Ok(())
    }

    #[tokio::test]
    async fn flush_waits_for_the_physical_close_and_the_stored_end_of_the_session() -> TestResult {
        let entropy = (0_u32..65_536)
            .map(|index| u8::try_from((index * 7 + 3) % 256).unwrap_or_default())
            .collect();
        let mut fixture = StateCoreFixture::with_registration_router(entropy)?;
        let mut parts = fixture.take_run_parts()?;
        let (inbox, inbox_receiver) = mpsc::channel(8);
        let (closes, close_inbox) = connection_close_channel();
        let (lifecycle, lifecycle_receiver) = lifecycle_channel();
        let driver = drive_delayed_shutdown_close(inbox, closes, lifecycle);
        let run = parts.state.run(
            inbox_receiver,
            close_inbox,
            lifecycle_receiver,
            parts.storage,
            parts.storage_reads,
            parts.checkpoints,
            parts.crypto,
            CancellationToken::root(),
        );
        let (exit, result) = tokio::join!(run, driver);
        let (_inbox, _closes, waited_for_close) = result?;
        assert!(matches!(exit, StateCoreExit::Stopped), "{exit:?}");
        assert!(
            waited_for_close,
            "the flush of the writers alone must not end this phase"
        );
        assert!(parts.state.context.sessions.is_empty());
        assert_eq!(parts.state.context.head.state_generation, 2);
        assert!(
            matches!(
                parts.state.context.bridge.port().try_checkpoint()?.wait()?,
                agenc_relay_storage::CheckpointOutcome::Installed(_)
            ),
            "a stop makes no checkpoint"
        );
        Ok(())
    }

    async fn drive_delayed_shutdown_close(
        inbox: mpsc::Sender<StateCoreMessage>,
        closes: crate::state_core::inbox::ConnectionClosePort,
        lifecycle: LifecycleControl,
    ) -> TestResult<(
        mpsc::Sender<StateCoreMessage>,
        crate::state_core::inbox::ConnectionClosePort,
        bool,
    )> {
        let sinks = [FrameSink::new(ConnectionGeneration::new(1), true)];
        open_connections(&inbox, &sinks).await?;
        drive_script(
            &inbox,
            &sinks,
            &[
                (1, "NICK alice"),
                (1, "USER alice 0 * :Alice"),
                (1, "WAIT  001 "),
            ],
        )
        .await?;
        lifecycle
            .request(LifecyclePhase::Quiesce)
            .await
            .map_err(|_| "quiesce")?;
        lifecycle
            .request(LifecyclePhase::Drain)
            .await
            .map_err(|_| "drain")?;
        let mut flushing = Box::pin(lifecycle.request(LifecyclePhase::Flush));
        let early =
            tokio::time::timeout(std::time::Duration::from_millis(100), &mut flushing).await;
        let returned_permit = publish_shutdown_close(&closes)?;
        drop(returned_permit.await?);
        let waited = match early {
            Ok(result) => {
                result.map_err(|_| "early flush")?;
                false
            }
            Err(_) => {
                tokio::time::timeout(std::time::Duration::from_secs(2), &mut flushing)
                    .await?
                    .map_err(|_| "flush")?;
                true
            }
        };
        drop(flushing);
        lifecycle
            .request(LifecyclePhase::Stop)
            .await
            .map_err(|_| "stop")?;
        Ok((inbox, closes, waited))
    }

    fn publish_shutdown_close(
        closes: &crate::state_core::inbox::ConnectionClosePort,
    ) -> TestResult<oneshot::Receiver<crate::budget::MemoryPermit>> {
        use crate::budget::{BoundedMemoryCharges, MemoryBudget, MemoryBudgetPort, MemoryCharge};
        let budget = MemoryBudget::new(1);
        let mut permits =
            budget.try_acquire_batch(BoundedMemoryCharges::new(&[MemoryCharge::fixed(1)])?)?;
        let permit = permits.split_exact(1).ok_or("memory permit")?;
        let (return_permit, returned_permit) = oneshot::channel();
        closes
            .try_reserve()
            .map_err(|()| "physical-close slot")?
            .send(crate::state_core::inbox::PhysicalCloseNotice {
                generation: ConnectionGeneration::new(1),
                reason: crate::state_core::inbox::CloseReason::Shutdown,
                closed_at: None,
                final_line_sequence: 2,
                state_permit: crate::state_core::inbox::ConnectionStatePermit::new(
                    permit,
                    return_permit,
                ),
            });
        Ok(returned_permit)
    }

    #[tokio::test]
    async fn stop_may_skip_straight_past_earlier_phases() -> TestResult {
        let (exit, (_open, reply)) = run_core(false, |inbox, lifecycle, _token| async move {
            Ok((inbox, lifecycle.request(LifecyclePhase::Stop).await))
        })
        .await?;
        assert!(matches!(exit, StateCoreExit::Stopped), "{exit:?}");
        assert!(reply.is_ok());
        Ok(())
    }

    struct MaintenanceProbe(mpsc::Sender<MaintenanceEvent>);

    impl super::CommandRouter for MaintenanceProbe {
        fn route(
            &mut self,
            context: &mut super::StateCoreContext,
            generation: ConnectionGeneration,
            message: agenc_relay_client_wire::ParsedMessage,
            observation: super::CommandObservation,
        ) -> super::RouteOutcome {
            super::DefaultRouter.route(context, generation, message, observation)
        }

        fn maintenance(&mut self, _context: &mut super::StateCoreContext, event: MaintenanceEvent) {
            let _sent = self.0.try_send(event);
        }
    }

    #[tokio::test]
    async fn dedicated_maintenance_is_admitted_and_dispatched_with_a_full_client_queue()
    -> TestResult {
        let (exit, _open) = run_core_with(
            false,
            |fixture| {
                let (maintenance, receiver) = mpsc::channel(64);
                let (observed, observation) = mpsc::channel(1);
                let state = fixture.state_mut()?;
                state.install_maintenance_inbox(receiver)?;
                state.router = Box::new(MaintenanceProbe(observed));
                Ok((maintenance, observation))
            },
            |inbox, lifecycle, _token, (maintenance, mut observation)| async move {
                while inbox.capacity() != 0 {
                    inbox
                        .try_send(StateCoreMessage::Line {
                            generation: ConnectionGeneration::new(99),
                            sequence: 1,
                            message: Box::new(
                                agenc_relay_client_wire::parse_message(
                                    agenc_relay_client_wire::FramedLine::new("PING :busy")?,
                                )?
                                .ok_or("missing parsed message")?,
                            ),
                            place: None,
                        })
                        .map_err(|_| "client inbox prematurely closed")?;
                }
                maintenance
                    .try_send(MaintenanceEvent::Hour)
                    .map_err(|_| "maintenance blocked by client queue")?;
                assert!(matches!(
                    tokio::time::timeout(std::time::Duration::from_secs(2), observation.recv())
                        .await?,
                    Some(MaintenanceEvent::Hour)
                ));
                lifecycle
                    .request(LifecyclePhase::Stop)
                    .await
                    .map_err(|_| "stop")?;
                Ok(inbox)
            },
        )
        .await?;
        assert!(matches!(exit, StateCoreExit::Stopped));
        Ok(())
    }

    /// Opens one admitted onion connection per sink, acknowledging each.
    async fn open_connections(
        inbox: &mpsc::Sender<StateCoreMessage>,
        sinks: &[Arc<FrameSink>],
    ) -> TestResult<Vec<ConnectionOpenOutcome>> {
        let mut outcomes = Vec::new();
        for (index, sink) in sinks.iter().enumerate() {
            let (acknowledgement, accepted) = oneshot::channel();
            send(
                inbox,
                StateCoreMessage::Opened {
                    generation: ConnectionGeneration::new(u64::try_from(index)? + 1),
                    purpose: ListenerPurpose::ClientOnion,
                    source: SourceAddressKey::onion_listener(),
                    sink: Arc::clone(sink) as Arc<dyn ClientSink>,
                    acknowledgement,
                },
            )
            .await?;
            outcomes.push(accepted.await?);
        }
        Ok(outcomes)
    }

    /// Feeds `(connection, line)` entries in order. A line of the form
    /// `WAIT <text>` blocks until that connection has received a line
    /// containing `<text>`, which is how the script stays behind durable
    /// commits without racing the actor.
    async fn drive_script(
        inbox: &mpsc::Sender<StateCoreMessage>,
        sinks: &[Arc<FrameSink>],
        script: &[(u64, &str)],
    ) -> TestResult {
        let mut sequences = vec![0_u64; sinks.len()];
        for (connection, line) in script {
            let slot = usize::try_from(*connection)? - 1;
            let sink = sinks.get(slot).ok_or("unknown connection")?;
            let sequence = sequences.get_mut(slot).ok_or("unknown connection")?;
            if let Some(needle) = line.strip_prefix("WAIT ") {
                let mut delivered = false;
                for _ in 0..5_000 {
                    if sink.lines().iter().any(|line| line.contains(needle)) {
                        delivered = true;
                        break;
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(2)).await;
                }
                if !delivered {
                    let lines: Vec<_> = sinks.iter().map(|sink| sink.lines()).collect();
                    return Err(format!(
                        "connection {connection} never received {needle:?}: {lines:?}"
                    )
                    .into());
                }
                continue;
            }
            *sequence += 1;
            let message = parse_message(FramedLine::new(line)?)?.ok_or("empty line")?;
            send(
                inbox,
                StateCoreMessage::Line {
                    generation: ConnectionGeneration::new(*connection),
                    sequence: *sequence,
                    message: Box::new(message),
                    place: None,
                },
            )
            .await?;
            // The inbox is held while a batch is pending; pacing keeps the
            // WAIT markers simple rather than being required for correctness.
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
        Ok(())
    }

    #[tokio::test]
    async fn a_guest_session_registers_and_commands_flow_through_the_router() -> TestResult {
        const SCRIPT: &[(u64, &str)] = &[
            (1, "CAP LS 302"),
            (1, "NICK alice"),
            (1, "USER alice 0 * :Alice"),
            (1, "CAP REQ :multi-prefix userhost-in-names"),
            (1, "CAP END"),
            (1, "WAIT  001 "),
            (1, "PING :probe"),
            (1, "JOIN #room"),
            (1, "WAIT JOIN #room"),
            (1, "TOPIC #room :welcome"),
            (1, "NAMES #room"),
            (1, "WHO #room"),
            (1, "MODE #room +m"),
            (1, "PRIVMSG #room :hello"),
            (1, "AWAY :busy"),
            (1, "AWAY"),
            (1, "LIST"),
            (1, "MOTD"),
            (1, "PART #room :bye"),
            (1, "WAIT PART #room"),
            (1, "JOIN #room"),
            (1, "WAIT 366 "),
            (1, "QUIT :done"),
            (1, "WAIT ERROR :done"),
        ];
        let sinks = vec![FrameSink::new(ConnectionGeneration::new(1), true)];
        let (exit, (_open, sinks, outcomes, stopped)) =
            run_core(true, |inbox, lifecycle, _token| async move {
                let outcomes = open_connections(&inbox, &sinks).await?;
                drive_script(&inbox, &sinks, SCRIPT).await?;
                let stopped = lifecycle.request(LifecyclePhase::Stop).await;
                Ok((inbox, sinks, outcomes, stopped))
            })
            .await?;
        assert!(matches!(outcomes[..], [ConnectionOpenOutcome::Accepted]));
        assert!(stopped.is_ok());
        assert!(matches!(exit, StateCoreExit::Stopped), "{exit:?}");
        let lines = sinks.first().ok_or("no sink")?.lines();
        for expected in [
            " 001 alice ",
            " TOPIC #room :welcome",
            " MODE #room +m",
            " 306 alice ",
            " 305 alice ",
            " 322 alice #room 1 :welcome",
            " PART #room :bye",
            " 366 alice #room ",
            "ERROR :done",
        ] {
            assert!(
                lines.iter().any(|line| line.contains(expected)),
                "{expected}: {lines:?}"
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn postregistration_capability_changes_reach_recipient_renderers() -> TestResult {
        const SCRIPT: &[(u64, &str)] = &[
            (1, "NICK alice"),
            (1, "USER alice 0 * :Alice"),
            (1, "WAIT  001 "),
            (2, "NICK bob"),
            (2, "USER bob 0 * :Bob"),
            (2, "WAIT  001 "),
            (1, "PRIVMSG bob :before-capability"),
            (2, "WAIT PRIVMSG bob :before-capability"),
            (2, "CAP LS 302"),
            (2, "CAP REQ :message-tags server-time"),
            (2, "WAIT CAP bob ACK :message-tags server-time"),
            (1, "PRIVMSG bob :after-capability"),
            (2, "WAIT PRIVMSG bob :after-capability"),
            (2, "CAP REQ :-server-time -message-tags"),
            (2, "WAIT CAP bob ACK :-server-time -message-tags"),
            (1, "PRIVMSG bob :after-disable"),
            (2, "WAIT PRIVMSG bob :after-disable"),
            (1, "QUIT :done"),
            (2, "QUIT :done"),
        ];
        let sinks = vec![
            FrameSink::new(ConnectionGeneration::new(1), true),
            FrameSink::new(ConnectionGeneration::new(2), true),
        ];
        let (exit, (_open, sinks, stopped)) =
            run_core(true, |inbox, lifecycle, _token| async move {
                open_connections(&inbox, &sinks).await?;
                drive_script(&inbox, &sinks, SCRIPT).await?;
                let stopped = lifecycle.request(LifecyclePhase::Stop).await;
                Ok((inbox, sinks, stopped))
            })
            .await?;
        assert!(matches!(exit, StateCoreExit::Stopped), "{exit:?}");
        assert!(stopped.is_ok());
        let lines = sinks.get(1).ok_or("missing recipient")?.lines();
        for (body, tagged) in [
            ("before-capability", false),
            ("after-capability", true),
            ("after-disable", false),
        ] {
            let line = lines
                .iter()
                .find(|line| line.ends_with(body))
                .ok_or("missing message")?;
            assert_eq!(line.starts_with("@time="), tagged, "{line}");
        }
        Ok(())
    }

    #[tokio::test]
    async fn two_guests_share_a_channel_and_exercise_moderation_and_failures() -> TestResult {
        // (connection, line) in delivery order; connection 3 refuses output.
        const SCRIPT: &[(u64, &str)] = &[
            (1, "NICK alice"),
            (1, "USER alice 0 * :Alice"),
            (1, "WAIT  001 "),
            (2, "CAP LS"),
            (2, "NICK bob"),
            (2, "USER bob 0 * :Bob"),
            (
                2,
                "CAP REQ :away-notify invite-notify extended-join account-notify setname",
            ),
            (2, "CAP END"),
            (2, "WAIT  001 "),
            (3, "NICK carol"),
            (3, "USER carol 0 * :Carol"),
            (1, "JOIN #room"),
            (1, "WAIT JOIN #room"),
            (2, "JOIN #room"),
            (2, "WAIT JOIN #room"),
            (3, "JOIN #room"),
            (1, "PRIVMSG bob :hi bob"),
            (2, "NOTICE alice :hi alice"),
            (2, "@+draft/react=hi TAGMSG #room"),
            (1, "PRIVMSG nobody :nobody home"),
            (1, "JOIN !bad"),
            (1, "BOGUS command"),
            (1, "MODE #room +o bob"),
            (1, "WAIT +o bob"),
            (2, "MODE #room +b $n:troll"),
            (2, "MODE #room +b"),
            (2, "MODE #room -b $n:troll"),
            (1, "MODE #room -o bob"),
            (1, "WAIT -o bob"),
            (2, "MODE #room +m"),
            (1, "TOPIC #room :moderated"),
            (2, "WHOIS alice"),
            (2, "ISON alice carol dave"),
            (2, "USERHOST alice"),
            (2, "SETNAME :Robert"),
            (2, "NICK bobby"),
            (2, "WAIT NICK :bobby"),
            (1, "MONITOR + bobby"),
            (1, "MONITOR L"),
            (1, "MONITOR S"),
            (1, "MONITOR - bobby"),
            (1, "MONITOR C"),
            (1, "KICK #room bobby :out"),
            (1, "WAIT KICK #room bobby"),
            (1, "INVITE bobby #room"),
            (2, "WAIT INVITE"),
            (2, "JOIN #room"),
            (2, "WAIT 366 "),
            (1, "MODE #room +i"),
            (2, "PART #room"),
            (2, "WAIT PART #room"),
            (2, "JOIN #room"),
            (1, "MODE #room +l 1"),
            (1, "MODE #room -i-l"),
            (2, "JOIN #room"),
            (1, "PING"),
            (1, "PONG :probe"),
            (1, "CAP LS 302"),
            (1, "VERSION"),
            (1, "TIME"),
            (1, "LUSERS"),
            (1, "ADMIN"),
            (1, "INFO"),
            (1, "LINKS"),
            (1, "WHOWAS bob"),
            (1, "LIST #room"),
            (2, "QUIT"),
            (1, "PART #room"),
        ];
        let sinks: Vec<_> = (1..=3)
            .map(|index| FrameSink::new(ConnectionGeneration::new(index), index != 3))
            .collect();
        let (exit, (_open, sinks, outcomes, stopped)) =
            run_core(true, |inbox, lifecycle, _token| async move {
                let outcomes = open_connections(&inbox, &sinks).await?;
                drive_script(&inbox, &sinks, SCRIPT).await?;
                let stopped = lifecycle.request(LifecyclePhase::Stop).await;
                Ok((inbox, sinks, outcomes, stopped))
            })
            .await?;
        assert!(
            outcomes
                .iter()
                .all(|outcome| matches!(outcome, ConnectionOpenOutcome::Accepted))
        );
        assert!(stopped.is_ok());
        assert!(matches!(exit, StateCoreExit::Stopped), "{exit:?}");
        let commits: Vec<_> = sinks.iter().map(|sink| sink.commits()).collect();
        assert_eq!(commits.len(), 3, "{commits:?}");
        assert_eq!(commits.last(), Some(&0), "{commits:?}");
        assert!(
            commits.iter().take(2).all(|commits| *commits > 0),
            "{commits:?}"
        );
        Ok(())
    }

    #[tokio::test]
    async fn admin_requests_reach_a_running_core() -> TestResult {
        use agenc_relay_types::UserId;

        use crate::state_core::admin::AdminCoreFailure;

        let (exit, (_open, results)) = run_core_with(
            false,
            |fixture| fixture.install_admin_port(),
            |inbox, lifecycle, _token, port| async move {
                let snapshot = port.snapshot().await;
                let kill = port.kill(UserId::from_bytes([9; 16])).await;
                let stopped = lifecycle.request(LifecyclePhase::Stop).await;
                Ok((inbox, (snapshot.is_ok(), kill.err(), stopped.is_ok())))
            },
        )
        .await?;
        assert!(matches!(exit, StateCoreExit::Stopped), "{exit:?}");
        assert!(results.0, "snapshot");
        assert_eq!(results.1, Some(AdminCoreFailure::InvalidTarget));
        assert!(results.2, "stop");
        Ok(())
    }

    #[tokio::test]
    async fn live_reloads_apply_no_change_and_refuse_stale_revisions() -> TestResult {
        use crate::runtime_config::{PreparedReload, ReloadOutcome, RuntimeConfigHandle};
        use crate::test_support::{golden_config, golden_parts, golden_snapshot};

        let handle = RuntimeConfigHandle::new(golden_snapshot("AgenC", None)?);
        let driver_handle = handle.clone();
        let (exit, (_open, outcomes)) = run_core_with(
            false,
            move |fixture| fixture.install_reload_port(handle),
            |inbox, lifecycle, _token, (port, _admission)| async move {
                let mut outcomes = Vec::new();
                // The same live values again: nothing to activate.
                let mut prepared = PreparedReload::new(
                    &driver_handle.load(),
                    golden_config()?,
                    golden_parts("AgenC", None)?,
                )?;
                prepared.attach_lease(driver_handle.begin_reload()?);
                outcomes.push(port.activate_signal(prepared).await);
                // A changed display name and message of the day: applied live.
                let mut prepared = PreparedReload::new(
                    &driver_handle.load(),
                    golden_config()?,
                    golden_parts("Renamed", Some("Welcome"))?,
                )?;
                prepared.attach_lease(driver_handle.begin_reload()?);
                outcomes.push(port.activate_signal(prepared).await);
                // Prepared against the old revision: stale.
                let stale = golden_snapshot("AgenC", None)?;
                let mut prepared =
                    PreparedReload::new(&stale, golden_config()?, golden_parts("Again", None)?)?;
                prepared.attach_lease(driver_handle.begin_reload()?);
                outcomes.push(port.activate_signal(prepared).await);
                let stopped = lifecycle.request(LifecyclePhase::Stop).await;
                assert!(stopped.is_ok());
                Ok((inbox, outcomes))
            },
        )
        .await?;
        assert!(matches!(exit, StateCoreExit::Stopped), "{exit:?}");
        assert!(
            matches!(
                outcomes[..],
                [
                    ReloadOutcome::NoChange(_),
                    ReloadOutcome::Applied(_),
                    ReloadOutcome::Rejected(_)
                ]
            ),
            "{outcomes:?}"
        );
        Ok(())
    }

    #[tokio::test]
    async fn concurrent_reloads_race_to_one_revision_and_quiescing_refuses_more() -> TestResult {
        use crate::runtime_config::{
            PreparedReload, ReloadOutcome, ReloadRejection, RuntimeConfigHandle,
        };
        use crate::test_support::{golden_config, golden_parts, golden_snapshot};

        let handle = RuntimeConfigHandle::new(golden_snapshot("AgenC", None)?);
        let driver_handle = handle.clone();
        let (exit, (_open, outcomes)) = run_core_with(
            false,
            move |fixture| fixture.install_reload_port(handle),
            |inbox, lifecycle, _token, (port, _admission)| async move {
                let mut outcomes = Vec::new();
                // Two activations prepared from the same revision: only one applies.
                let mut first = PreparedReload::new(
                    &driver_handle.load(),
                    golden_config()?,
                    golden_parts("AgenC", Some("One"))?,
                )?;
                first.attach_lease(driver_handle.begin_reload()?);
                let second = PreparedReload::new(
                    &driver_handle.load(),
                    golden_config()?,
                    golden_parts("AgenC", Some("Two"))?,
                )?;
                let (first, second) =
                    tokio::join!(port.activate_signal(first), port.activate_signal(second));
                outcomes.push(first);
                outcomes.push(second);
                // Once quiescing, no reload may start.
                lifecycle
                    .request(LifecyclePhase::Quiesce)
                    .await
                    .map_err(|failure| format!("{failure:?}"))?;
                let mut late = PreparedReload::new(
                    &driver_handle.load(),
                    golden_config()?,
                    golden_parts("Late", None)?,
                )?;
                late.attach_lease(driver_handle.begin_reload()?);
                outcomes.push(port.activate_signal(late).await);
                let stopped = lifecycle.request(LifecyclePhase::Stop).await;
                assert!(stopped.is_ok());
                Ok((inbox, outcomes))
            },
        )
        .await?;
        assert!(matches!(exit, StateCoreExit::Stopped), "{exit:?}");
        assert!(
            matches!(
                outcomes[..],
                [
                    ReloadOutcome::Applied(_),
                    ReloadOutcome::Rejected(ReloadRejection::StaleRevision),
                    ReloadOutcome::Rejected(ReloadRejection::Quiescing),
                ]
            ),
            "{outcomes:?}"
        );
        Ok(())
    }

    #[tokio::test]
    async fn a_command_that_stores_nothing_keeps_its_place_behind_one_that_does() -> TestResult {
        const REGISTER: &[(u64, &str)] = &[
            (1, "NICK alice"),
            (1, "USER alice 0 * :Alice"),
            (1, "WAIT  001 "),
        ];
        let sinks = vec![FrameSink::new(ConnectionGeneration::new(1), true)];
        let (exit, (_open, sinks, stopped)) = run_core_with(
            true,
            |fixture| {
                fixture.state_mut()?.install_client_inputs()?;
                Ok(())
            },
            |inbox, lifecycle, _token, ()| async move {
                let outcomes = open_connections(&inbox, &sinks).await?;
                let port = outcomes
                    .into_iter()
                    .find_map(|outcome| match outcome {
                        ConnectionOpenOutcome::AcceptedInput(port) => Some(port),
                        _ => None,
                    })
                    .ok_or("missing admitted input port")?;
                drive_script(&inbox, &sinks, REGISTER).await?;
                // AWAY is stored, and MONITOR is not. It arrives without any
                // pause behind it.
                for (sequence, line) in [
                    (3, "AWAY :busy"),
                    (4, "MONITOR + alice"),
                    (5, "MONITOR S"),
                    (6, "MONITOR L"),
                ] {
                    let message = parse_message(FramedLine::new(line)?)?.ok_or("empty line")?;
                    port.send(StateCoreMessage::Line {
                        generation: ConnectionGeneration::new(1),
                        sequence,
                        message: Box::new(message),
                        place: None,
                    })?;
                }
                drive_script(&inbox, &sinks, &[(1, "WAIT  733 ")]).await?;
                let stopped = lifecycle.request(LifecyclePhase::Stop).await;
                Ok((inbox, sinks, stopped))
            },
        )
        .await?;
        assert!(stopped.is_ok());
        assert!(matches!(exit, StateCoreExit::Stopped), "{exit:?}");
        let lines = sinks.first().ok_or("no sink")?.lines();
        let away = lines.iter().position(|line| line.contains(" 306 alice "));
        let monitor: Vec<_> = lines
            .iter()
            .enumerate()
            .filter_map(|(index, line)| {
                (line.contains(" 730 alice ") && line.ends_with(":alice")).then_some(index)
            })
            .collect();
        assert_eq!(monitor.len(), 2, "expected both MONITOR replies: {lines:?}");
        let added = monitor.first().copied().ok_or("no MONITOR addition")?;
        let status = monitor.last().copied().ok_or("no MONITOR status")?;
        let away = away.ok_or("no AWAY reply")?;
        assert!(away < added, "{lines:?}");
        assert!(added < status, "{lines:?}");
        assert!(
            !lines.iter().any(|line| line.contains("SERVERBUSY")),
            "{lines:?}"
        );
        Ok(())
    }

    #[tokio::test]
    async fn a_message_pipelined_behind_a_join_reaches_the_channel() -> TestResult {
        const SETUP: &[(u64, &str)] = &[
            (2, "NICK bob"),
            (2, "USER bob 0 * :Bob"),
            (2, "WAIT  001 "),
            (2, "JOIN #room"),
            (2, "WAIT JOIN #room"),
            (1, "NICK alice"),
            (1, "USER alice 0 * :Alice"),
            (1, "WAIT  001 "),
        ];
        let sinks = vec![
            FrameSink::new(ConnectionGeneration::new(1), true),
            FrameSink::new(ConnectionGeneration::new(2), true),
        ];
        let (exit, (_open, sinks, stopped)) =
            run_core(true, |inbox, lifecycle, _token| async move {
                let _outcomes = open_connections(&inbox, &sinks).await?;
                drive_script(&inbox, &sinks, SETUP).await?;
                // JOIN stages a durable batch; the PRIVMSG arrives behind it
                // in the same write and must see the committed membership.
                for (sequence, line) in [(3, "JOIN #room"), (4, "PRIVMSG #room :hi")] {
                    let message = parse_message(FramedLine::new(line)?)?.ok_or("empty line")?;
                    send(
                        &inbox,
                        StateCoreMessage::Line {
                            generation: ConnectionGeneration::new(1),
                            sequence,
                            message: Box::new(message),
                            place: None,
                        },
                    )
                    .await?;
                }
                drive_script(&inbox, &sinks, &[(2, "WAIT PRIVMSG #room :hi")]).await?;
                let stopped = lifecycle.request(LifecyclePhase::Stop).await;
                Ok((inbox, sinks, stopped))
            })
            .await?;
        assert!(stopped.is_ok());
        assert!(matches!(exit, StateCoreExit::Stopped), "{exit:?}");
        let alice = sinks.first().ok_or("no sink")?.lines();
        assert!(
            !alice.iter().any(|line| line.contains(" 403 ")),
            "{alice:?}"
        );
        Ok(())
    }

    #[tokio::test]
    async fn a_closed_inbox_exits_the_core() -> TestResult {
        let (exit, ()) = run_core(false, |inbox, _lifecycle, _token| async move {
            drop(inbox);
            Ok(())
        })
        .await?;
        assert!(matches!(exit, StateCoreExit::InboxClosed));
        Ok(())
    }
}

#[cfg(test)]
impl StateCoreContext {
    /// Observes reservation ownership in asynchronous read and writer fixtures.
    pub(crate) fn backing_budget_for_test(&self) -> Arc<MemoryBudget> {
        Arc::clone(&self.budget)
    }

    /// Discards the staged batch exactly as a storage rejection would.
    pub(crate) fn discard_pending_for_test(&mut self) {
        if let Some(batch) = self.pending.take() {
            let _rejections =
                self.reject_batch(batch, agenc_relay_storage::StorageError::Unavailable);
        }
    }

    /// Begins the end of the relay, as the supervisor does.
    pub(crate) const fn quiesce_for_test(&mut self) {
        self.quiescing = true;
    }

    /// Says whether others wait for a turn after the next batches.
    pub(crate) const fn set_others_wait_for_test(&mut self, others_wait: bool) {
        self.others_wait = others_wait;
    }

    /// Installs a trusted deterministic wall clock for retention boundary tests.
    pub(crate) fn set_wall_for_test(&mut self, seconds: u64) {
        self.wall = Box::new(agenc_relay_testkit::DeterministicWallClock::at(seconds));
        self.drift = DriftMonitor::new(self.now(), UtcSecond::from_unix_seconds(seconds));
    }

    /// Installs a trusted clock that shows a part of a second.
    pub(crate) fn set_wall_milliseconds_for_test(&mut self, milliseconds: u64) {
        self.set_wall_for_test(milliseconds / 1_000);
        self.wall = Box::new(agenc_relay_testkit::DeterministicWallClock::at_millisecond(
            milliseconds,
        ));
    }

    /// Installs clocks that the test keeps and sets later.
    pub(crate) fn use_clocks_for_test(
        &mut self,
        monotonic: Box<dyn MonotonicClock + Send>,
        wall: Box<dyn WallClock + Send>,
    ) {
        self.monotonic = monotonic;
        self.wall = wall;
        let now = self.wall.utc_now();
        let now = now.unwrap_or(UtcSecond::from_unix_seconds(0));
        self.drift = DriftMonitor::new(self.now(), now);
    }

    /// Installs a clock that the test keeps and puts forward later.
    pub(crate) fn use_clock_for_test(
        &mut self,
        clock: &crate::test_support::SteppedClock,
    ) -> crate::test_support::TestResult {
        self.monotonic = Box::new(clock.clone());
        self.wall = Box::new(clock.clone());
        self.drift = DriftMonitor::new(self.now(), self.wall.utc_now()?);
        Ok(())
    }

    /// Takes entropy from the system. A script is too short for very many connections.
    pub(crate) fn use_system_entropy_for_test(&mut self) {
        self.entropy = Box::new(agenc_relay_crypto::OsEntropy);
    }

    /// Suspends an account as an operator does, from now on for some seconds.
    pub(crate) fn suspend_account_for_test(
        &mut self,
        account: agenc_relay_types::AccountId,
        seconds: u64,
    ) -> crate::test_support::TestResult {
        let until = self.utc_now()?.checked_add(seconds)?;
        Ok(self.domain.admin_suspend_account(account, until)?)
    }

    /// Installs the published MOTD text a fixture's registration burst renders.
    pub(crate) fn set_motd_for_test(&mut self, motd: Option<&str>) {
        self.motd = motd.map(Arc::from);
    }

    /// Lowers the limits from the hard maximum of a fixture to those of a relay whose
    /// configuration names none.
    pub(crate) fn use_default_limits_for_test(&mut self) -> Result<(), RuntimeError> {
        self.runtime_resource_limits =
            RuntimeResourceLimits::defaults().ok_or(RuntimeError::InvalidValue)?;
        Ok(())
    }

    /// Advances a fixture's timer clock without changing its wall-clock trust anchor.
    pub(crate) fn set_monotonic_for_test(&mut self, ticks: u64) {
        self.monotonic = Box::new(agenc_relay_testkit::DeterministicMonotonicClock::at(ticks));
    }

    /// Replaces a fixture wall reading without resetting drift detection.
    pub(crate) fn set_untrusted_wall_for_test(&mut self, seconds: Option<u64>) {
        self.wall = Box::new(seconds.map_or_else(
            agenc_relay_testkit::DeterministicWallClock::unavailable,
            agenc_relay_testkit::DeterministicWallClock::at,
        ));
    }
}
