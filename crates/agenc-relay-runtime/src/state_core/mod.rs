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
    /// The name of the relay, with which its own lines begin.
    pub server_prefix: String,
    /// How often somebody may do something.
    pub rate_limits: RateTable,
    /// How large the database and a backup may become.
    pub ceilings: AccountingCeilings,
    /// How long the answers to clients may be.
    pub(crate) resource_limits: RuntimeResourceLimits,
    /// How many earlier nicknames are kept for `WHOWAS`.
    pub(crate) whowas_records: usize,
    /// How much is kept of encrypted conversations.
    pub(crate) conversation_limits: KeepLimits,
    /// What `MOTD` shows.
    pub motd: Option<Arc<str>>,
    /// What `ADMIN` and `INFO` show.
    pub public_info: Option<Arc<str>>,
    /// How long a client waits at least before it reads that there is no such channel
    /// (`privacy.secret_lookup_floor_milliseconds`). Zero switches this off.
    pub secret_lookup_floor_millis: u64,
}

/// The clocks of the state owner.
pub struct StateCoreClocks {
    /// Measures how long something takes.
    pub monotonic: Box<dyn MonotonicClock + Send>,
    /// Knows the date, for what is shown and stored.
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
    /// The way to storage. Its answers come to `run`.
    pub bridge: StorageBridge,
    /// The way to the crypto threads. Their answers come to `run`.
    pub crypto: CryptoBridge,
    /// The memory of the relay.
    pub budget: Arc<MemoryBudget>,
    /// Where the state owner says that it still moves.
    pub liveness: Arc<Liveness>,
    /// The clocks.
    pub clocks: StateCoreClocks,
    /// Where random bytes come from.
    pub entropy: Box<dyn EntropySource + Send>,
    /// Knows what the lines of clients mean.
    pub router: Box<dyn CommandRouter>,
    /// What the state owner does with the storage besides its requests.
    pub storage_control: StorageControl,
    /// The message history, if this relay keeps one.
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

    /// Users, channels and accounts, as they are stored.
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

    /// The clients of this relay.
    #[must_use]
    pub const fn sessions(&self) -> &SessionTable {
        &self.sessions
    }

    /// Lets the sessions of an edge act again.
    pub(crate) fn resume_federation_peer(&mut self, peer: ServerId) {
        self.domain.resume_federation_peer(peer);
    }

    /// The link to an edge is lost. Its sessions stay for a while, but have no rights.
    pub(crate) fn suspend_federation_peer(&mut self, peer: ServerId) {
        self.domain.suspend_federation_peer(peer);
    }

    /// The clients of this relay.
    pub const fn sessions_mut(&mut self) -> &mut SessionTable {
        &mut self.sessions
    }

    /// How often somebody may still do something.
    pub const fn buckets_mut(&mut self) -> &mut BucketTable {
        &mut self.buckets
    }

    /// What has to happen at a certain time.
    pub const fn timers_mut(&mut self) -> &mut TimerHeap {
        &mut self.timers
    }

    /// The way to the crypto threads.
    pub const fn crypto_mut(&mut self) -> &mut CryptoBridge {
        &mut self.crypto
    }

    /// Asks storage for rows. The router gets the answer later.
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

    /// Checks and opens a row that storage has read.
    pub(crate) fn open_storage_plaintext(
        &self,
        table: TableId,
        key: &StoredKey,
        sealed_record: &[u8],
    ) -> Result<OpenedStoragePlaintext, RuntimeError> {
        let sealed = SealedRecord::decode(sealed_record)?;
        self.keys.open(table, key, &sealed)
    }

    /// Whether the clock can be trusted.
    #[must_use]
    pub const fn drift(&self) -> &DriftMonitor {
        &self.drift
    }

    /// Where random bytes come from.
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

    /// The time since the start of the relay.
    #[must_use]
    pub fn now(&self) -> MonotonicTick {
        self.monotonic.now()
    }

    /// The date and the time.
    pub fn utc_now(&self) -> Result<UtcSecond, ClockError> {
        self.wall.utc_now()
    }

    /// Reads the wall clock for something whose time is told to the millisecond.
    pub fn utc_milliseconds(&self) -> Result<UtcMillisecond, ClockError> {
        self.wall.utc_milliseconds()
    }

    /// The name of the relay, with which its own lines begin.
    #[must_use]
    pub fn server_prefix(&self) -> &str {
        &self.server_prefix
    }

    /// What `MOTD` shows.
    #[must_use]
    pub fn motd(&self) -> Option<&str> {
        self.motd.as_deref()
    }

    /// What `ADMIN` and `INFO` show.
    #[must_use]
    pub fn public_info(&self) -> Option<&str> {
        self.public_info.as_deref()
    }

    /// What storage has counted so far.
    #[cfg(test)]
    pub(crate) const fn head(&self) -> HeadCounters {
        self.head
    }

    /// Whether anybody else waits for a turn of the state owner after this batch.
    #[must_use]
    pub(crate) const fn others_wait(&self) -> bool {
        self.others_wait
    }

    /// Whether the relay stops. It takes nothing new then.
    #[must_use]
    pub const fn is_quiescing(&self) -> bool {
        self.quiescing
    }

    /// The versions of the tracked rows.
    #[must_use]
    pub const fn index(&self) -> &DurableIndex {
        &self.index
    }

    /// Makes this relay the coordinator of a federation.
    #[cfg(test)]
    pub(crate) fn install_federation_projector(&mut self, projector: FederationProjector) {
        self.federation = Some(projector);
    }

    /// What a coordinator tells its edges.
    #[must_use]
    pub fn federation(&self) -> Option<&FederationProjector> {
        self.federation.as_ref()
    }

    /// What a coordinator tells its edges.
    pub fn federation_mut(&mut self) -> Option<&mut FederationProjector> {
        self.federation.as_mut()
    }

    /// Takes the events for edges that were stored since the last call, in their order.
    pub fn take_outbound_events(&mut self) -> Vec<OutboundEvent> {
        std::mem::take(&mut self.outbound_events)
    }

    /// When the state owner has something to do of its own accord.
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

/// The state owner.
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
    /// Builds the state owner. It does nothing before [`Self::run`].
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
                sessions: SessionTable::default(),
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

    /// Makes room for the lines and the requests of clients, before the first one can come.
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

    /// What the loop and the router share.
    #[must_use]
    pub const fn context(&self) -> &StateCoreContext {
        &self.context
    }

    /// What the loop and the router share.
    #[cfg(test)]
    pub(crate) const fn context_mut(&mut self) -> &mut StateCoreContext {
        &mut self.context
    }

    /// Leaves the ways to storage and to the crypto threads, whose threads still have to end.
    #[must_use]
    pub fn into_bridges(self) -> (StorageBridge, CryptoBridge) {
        (self.context.bridge, self.context.crypto)
    }
}

#[cfg(test)]
mod tests;
