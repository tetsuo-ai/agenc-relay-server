//! The state owner: one task that owns everything that the relay knows about chat, and that takes
//! everything that happens one after the other.
//!
//! What a line of a client means is decided by the [`CommandRouter`] (`registration.rs`). A change
//! takes the same way whoever asks for it: `staging` prepares it, `storing` gives it to storage and
//! applies it once it is stored, and only then anybody reads of it. The loop is in `running`.

pub(crate) mod admin;
pub mod client_input;
pub(crate) mod close_notice;
mod connections;
pub mod durable;
pub(crate) mod edge_checkpoint;
mod exit;
pub mod fanout;
#[cfg(test)]
mod fixture;
pub(crate) mod history;
pub mod inbox;
pub(crate) mod local_join;
mod pending;
pub(crate) mod presence;
pub mod projector;
pub(crate) mod query_usage;
pub mod reconstruct;
mod refusals;
mod reload;
mod requests;
mod router;
mod running;
pub(crate) mod secret_floor;
mod sending;
pub mod session;
mod staging;
mod stopping;
mod storing;
pub mod timers;
pub(crate) mod whowas;

use agenc_relay_config::{RateKey, RateTable};
use agenc_relay_crypto::OpenedStoragePlaintext;
use agenc_relay_domain::DomainState;
use agenc_relay_domain::federation::MutationContext;
use agenc_relay_storage::{
    ReadPlan, SealedRecord, StorageControl, StorageError, StoredKey, TableId,
};
use agenc_relay_types::{
    ChannelInstanceId, ClockError, EntropySource, MonotonicClock, MonotonicTick, ServerId, UserId,
    UtcMillisecond, UtcSecond, WallClock,
};
use tokio::sync::{mpsc, oneshot};

pub(crate) use admin::show::{Shown, ShownAccount, ShownChannel, ShownEncryptedChannel, ShownUser};
pub(crate) use admin::{
    AdminCoreFailure, AdminCoreInbox, AdminCorePort, AdminCoreResult, PeerLink, PeerLinks,
    admin_core_channel,
};
pub use exit::{CorruptionCause, IndeterminateCause, StateCoreExit};
#[cfg(test)]
pub(crate) use fixture::DefaultRouter;
pub use pending::StagedOrigin;
pub use router::{CommandObservation, CommandRouter, RouteOutcome};
pub use staging::{StageAccepted, StageRefused};

use crate::RuntimeError;
use crate::admission::{BucketDemand, BucketKey, BucketTable};
use crate::bridge::crypto::CryptoBridge;
use crate::bridge::storage::StorageBridge;
use crate::bridge::{StorageCheckpointId, StorageReadCompletionMessage, StorageReadId};
use crate::budget::MemoryBudget;
use crate::connection::ServiceRequest;
use crate::connection::objects::RequestPort;
use crate::conversations::{Conversations, KeepLimits};
use crate::federation::FederationInbound;
use crate::observe::adapter::RuntimeObserver;
use crate::observe::health::Liveness;
use crate::runtime_config::{ReloadInbox, RuntimeResourceLimits};
use crate::state_core::durable::{AccountingCeilings, DurableIndex, HeadCounters, KeyDeriver};
use crate::state_core::inbox::{MaintenanceEvent, PhysicalCloseNotice};
use crate::state_core::pending::PendingBatch;
use crate::state_core::projector::{FederationProjector, OutboundEvent};
use crate::state_core::reconstruct::Reconstruction;
use crate::state_core::refusals::StorageRefusals;
use crate::state_core::session::SessionTable;
use crate::state_core::timers::{DriftMonitor, DriftTransition, TimerHeap};
use crate::sync::Arc;

/// What the configuration says to the state owner.
pub struct StateCoreConfig {
    /// The server prefix used on every rendered frame.
    pub server_prefix: String,
    /// The configured rate rows.
    pub rate_limits: RateTable,
    /// The configured storage ceilings.
    pub ceilings: AccountingCeilings,
    /// How long the answers to clients may be.
    pub(crate) resource_limits: RuntimeResourceLimits,
    /// How many earlier nicknames are kept for `WHOWAS`.
    pub(crate) whowas_records: usize,
    /// How much is kept of encrypted conversations.
    pub(crate) conversation_limits: KeepLimits,
    /// Content-loaded public message of the day.
    pub motd: Option<Arc<str>>,
    /// Content-loaded public ADMIN/INFO text.
    pub public_info: Option<Arc<str>>,
    /// How long a client waits at least before it reads that there is no such channel
    /// (`privacy.secret_lookup_floor_milliseconds`). Zero switches this off.
    pub secret_lookup_floor_millis: u64,
}

/// The clocks of the state owner.
pub struct StateCoreClocks {
    /// Monotonic ticks for every duration and deadline.
    pub monotonic: Box<dyn MonotonicClock + Send>,
    /// Wall time only for displayed and durable timestamps.
    pub wall: Box<dyn WallClock + Send>,
}

/// Everything a state owner is built from.
pub struct StateCoreInputs {
    /// What the configuration says.
    pub config: StateCoreConfig,
    /// What the database holds.
    pub reconstruction: Reconstruction,
    /// The keys of the rows.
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
    /// What the state owner does with the storage besides its requests.
    pub storage_control: StorageControl,
    /// The message history, if this node keeps one.
    pub(crate) history: Option<history::HistoryState>,
    /// What tells the edges of a coordinator about every change.
    pub(crate) projector: Option<FederationProjector>,
    /// Keeps the figures and the log of the relay. The router may have something to tell as soon
    /// as it starts.
    pub observer: Option<Arc<RuntimeObserver>>,
}

/// Everything that the loop and the router share.
pub struct StateCoreContext {
    domain: DomainState,
    conversations: Conversations,
    history: Option<history::HistoryState>,
    whowas: whowas::WhowasHistory,
    local_joins: local_join::LocalJoins,
    sessions: SessionTable,
    buckets: BucketTable,
    timers: TimerHeap,
    drift: DriftMonitor,
    pending: Option<PendingBatch>,
    /// Storage has refused something that the relay does of its own accord.
    /// Until this time it leaves storage to those who wait for it.
    tidying_from: Option<MonotonicTick>,
    refusals: StorageRefusals,
    /// An administrative change that is with storage. It moves the revision
    /// when it is applied, so no plan may be made before.
    admin_commit: Option<admin::changes::PendingAdminCommit>,
    index: DurableIndex,
    keys: KeyDeriver,
    head: HeadCounters,
    ceilings: AccountingCeilings,
    budget: Arc<MemoryBudget>,
    resource_limits: RuntimeResourceLimits,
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

    /// Shuts an edge out. No session of it can do anything from now on.
    pub(crate) fn fence_federation_peer(&mut self, peer: ServerId) {
        self.domain.fence_federation_peer(peer);
    }

    /// Lets the sessions of an edge act again.
    pub(crate) fn resume_federation_peer(&mut self, peer: ServerId) {
        self.domain.resume_federation_peer(peer);
    }

    /// The link to an edge is lost. Its sessions stay for a while, but have no rights.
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
    pub(crate) fn charge(&mut self, kind: RateKey, key: BucketKey) -> bool {
        let now = self.now();
        let demand = BucketDemand::new(kind, key, 1);
        self.buckets.charge_all_or_nothing(now, &[demand]).is_ok()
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

    /// Takes every event reserved by batches that committed since the last
    /// call, in commit and delivery order.
    pub fn take_outbound_events(&mut self) -> Vec<OutboundEvent> {
        std::mem::take(&mut self.outbound_events)
    }

    /// The next monotonic tick the loop must wake at.
    #[must_use]
    pub fn next_wake(&mut self) -> Option<MonotonicTick> {
        let timer = self.timers.next_deadline();
        let whowas = self.whowas.next_deadline();
        let deadlines = [timer, whowas, self.tidying_from];
        deadlines.into_iter().flatten().min()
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

/// The actor: the context plus the router that interprets commands.
pub struct StateCore {
    context: StateCoreContext,
    router: Box<dyn CommandRouter>,
    admin: Option<AdminCoreInbox>,
    /// The operator who waits until the history of this channel is gone.
    history_purge: Option<(ChannelInstanceId, oneshot::Sender<AdminCoreResult>)>,
    federation: Option<mpsc::Receiver<FederationInbound>>,
    maintenance: Option<mpsc::Receiver<MaintenanceEvent>>,
    reload: Option<ReloadInbox>,
    client_inputs: Option<client_input::ClientInputs>,
    requests: Option<mpsc::Receiver<ServiceRequest>>,
    /// The clients that have left while lines of theirs are still being carried out.
    departing: Vec<PhysicalCloseNotice>,
    /// The installation of an integrity checkpoint that storage was asked for. No batch is
    /// submitted before its answer.
    checkpoint_pending: Option<StorageCheckpointId>,
    storage_control: StorageControl,
    liveness: Arc<Liveness>,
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
        let bucket_budget = Arc::clone(&inputs.budget);
        let mut state = Self {
            context: StateCoreContext {
                domain: inputs.reconstruction.domain,
                conversations: inputs
                    .reconstruction
                    .conversations
                    .finish(inputs.config.conversation_limits),
                history: inputs.history,
                whowas: whowas::WhowasHistory::new(inputs.config.whowas_records),
                local_joins: local_join::LocalJoins::default(),
                sessions: SessionTable::new(),
                buckets: BucketTable::new(inputs.config.rate_limits, bucket_budget),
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
                resource_limits: inputs.config.resource_limits,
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
            admin: None,
            history_purge: None,
            federation: None,
            maintenance: None,
            reload: None,
            client_inputs: None,
            requests: None,
            departing: Vec::new(),
            checkpoint_pending: None,
            storage_control: inputs.storage_control,
            liveness: inputs.liveness,
        };
        state.router.startup(&mut state.context);
        state
    }

    /// Lets the administration send requests.
    pub(crate) fn install_admin_inbox(&mut self, inbox: AdminCoreInbox) {
        self.admin = Some(inbox);
    }

    /// Lets the links to other relays hand over what they receive.
    pub(crate) fn install_federation_inbox(&mut self, inbox: mpsc::Receiver<FederationInbound>) {
        self.federation = Some(inbox);
    }

    /// Lets the daemon tell when a minute or an hour is over.
    pub(crate) fn install_maintenance_inbox(&mut self, inbox: mpsc::Receiver<MaintenanceEvent>) {
        self.maintenance = Some(inbox);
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
}

#[cfg(test)]
mod tests;
