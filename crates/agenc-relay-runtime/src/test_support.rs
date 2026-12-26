//! Shared live `StateCore` fixture for unit tests inside the runtime crate.
//!
//! The fixture initializes a private storage directory, opens the storage
//! owner, reconstructs an empty durable index, and composes one `StateCore`
//! with deterministic clocks and scripted entropy. Tests reach the live
//! `StateCoreContext` through `context_mut`.

mod account_client;
mod admin;
pub(crate) mod audit;
mod bulk_rows;
mod crowd;
mod devices;
mod observer;
mod stepped_clock;
mod stored;
mod working_time;

use std::fs;
use std::future::poll_fn;
use std::os::unix::fs::PermissionsExt as _;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::task::Poll;
use std::time::Duration;

use std::collections::BTreeMap;

use agenc_relay_auth::{
    CHANNEL_KEY_HASH_BYTES, CHANNEL_KEY_SALT_BYTES, OpaqueRecord, OpaqueServer,
};
use agenc_relay_client_wire::{
    CapRequestReply, CapabilityState, ParsedMessage, ServerStreamFramer, StreamFramer,
    parse_server_message, read_line,
};
use agenc_relay_config::{RATE_ROWS, RateSpec, RateTable, RegistrationPolicy};
use agenc_relay_conversations::login::ChannelBinding;
use agenc_relay_crypto::{
    CryptoWorkerConfig, InvitationKey, LoginIndexKey, OpaqueFakeCredentialKey,
    RollbackGuardRootKey, SealingKey, StorageMasterKey,
};
use agenc_relay_domain::{DirectMessagePolicy, GuestDirectMessagePolicy, PresencePolicy};
use agenc_relay_storage::{
    DatabaseHeaderTbs, InitialStorageRecord, LIVE_RECORD_KIND, LOGIN_INDEX_KEY_STATE_KEY,
    LoginIndexKeyState, LoginIndexStoredKey, LoginIndexValue, LoginIndexValueKind,
    PersistentRecordValue, ReadPlan, RecordReference, SCHEMA_GENERATION, StateDirectory,
    StorageEngineLimits, StorageFaultInjector, StorageInitializationConfig,
    StorageInitializationOutcome, StorageOpenConfig, StorageOwner, StoragePort, StoredKey, TableId,
    initialize_storage,
};
use agenc_relay_testkit::{
    DeterministicMonotonicClock, DeterministicWallClock, DomainTestIdentity, ScriptedEntropy,
};
use agenc_relay_types::{
    AccountId, DatabaseId, DisplayName, Generation, MonotonicTick, NetworkId, Nickname,
    OpaqueCredentialId, RecoveryEpoch, Revision, ServerId, ServerIncarnation, SessionId, UserId,
    UtcMillisecond, UtcSecond,
};

use crate::RuntimeError;
use crate::StateCoreSeed;
use crate::accounts::AccountServiceConfig;
use crate::bridge::MAX_STORAGE_READS;
use crate::bridge::crypto::{ChannelKeyVerifier, ChannelKeyVerifierRecord, CryptoBridge};
use crate::bridge::storage::StorageBridge;
use crate::budget::MemoryBudget;
use crate::channels::RegisteredCommandExecutor;
use crate::connection::{
    ClientQueueDemand, ClientQueueReservation, ClientQueueSnapshot, ClientSink,
    ConnectionGeneration, QueueAllocationError, QueueReservationLedger, ServiceObject,
    SharedClientFrame, SinkReserveError, TentativeClientQueueReservation,
};
use crate::conversations::KeepLimits;
use crate::federation::coordinator::{
    CoordinatorRestoreRefusal, FederationCoordinator, RestoreContext,
};
use crate::observe::health::Liveness;
use crate::registration::{RegistrationConfig, RegistrationRouter};
use crate::runtime_config::{AccountRuntimePolicy, RuntimeResourceLimits};
use crate::state_core::durable::{AccountingCeilings, KeyDeriver, RecordWrite};
use crate::state_core::fanout::FanoutRequest;
use crate::state_core::inbox::{
    CloseReason, ConnectionClosePort, LifecycleControl, LifecyclePhase, PhysicalCloseNotice,
    SourceAddressKey,
};
use crate::state_core::projector::FederationProjector;
use crate::state_core::reconstruct::{AccountServiceReconstruction, reconstruct};
use crate::state_core::session::BoundSession;
use crate::state_core::timers::SECRET_CHANNEL_FLOOR_MILLIS;
use crate::state_core::{
    CommandRouter, DefaultRouter, StateCore, StateCoreClocks, StateCoreConfig, StateCoreContext,
    StateCoreInputs,
};
use crate::sync::Arc;

pub(crate) use self::account_client::{AccountClient, Asked};
pub(crate) use self::bulk_rows::BULK_TABLES;
pub(crate) use self::crowd::{seed_channels, seed_member};
pub(crate) use self::devices::{AccountOwner, LoginDevice, TestDevice};
pub(crate) use self::observer::{Observed, observer};
pub(crate) use self::stepped_clock::SteppedClock;
pub(crate) use self::working_time::WorkingTime;

/// Boxed error alias for fixture construction and test bodies.
pub(crate) type TestResult<T = ()> = Result<T, Box<dyn core::error::Error>>;

/// Lets a future begin, which has to wait, and returns it to wait for its end.
pub(crate) async fn begun<T>(future: impl Future<Output = T>) -> Pin<Box<impl Future<Output = T>>> {
    let mut future = Box::pin(future);
    let is_waiting =
        poll_fn(|context| Poll::Ready(future.as_mut().poll(context).is_pending())).await;
    assert!(is_waiting);
    future
}

/// The phases of a stop, for a state owner.
pub(crate) const STOP: [LifecyclePhase; 4] = [
    LifecyclePhase::Quiesce,
    LifecyclePhase::Drain,
    LifecyclePhase::Flush,
    LifecyclePhase::Stop,
];

/// Asks the state owner for these phases, each when the one before is over.
pub(crate) async fn go_through(
    lifecycle: &LifecycleControl,
    phases: &[LifecyclePhase],
) -> TestResult {
    // Longer than a phase takes, however much the computer has to do.
    let patience = Duration::from_secs(120);
    for phase in phases {
        let ended = tokio::time::timeout(patience, lifecycle.request(*phase)).await;
        let ended = ended.map_err(|_| format!("{phase:?} does not end"))?;
        ended.map_err(|gone| format!("{phase:?}: {gone:?}"))?;
    }
    Ok(())
}

static FIXTURE_SEQUENCE: AtomicU64 = AtomicU64::new(0);
static NEXT_CHANNEL_SEED: AtomicU64 = AtomicU64::new(100);

/// Storage limits small enough for unit tests and large enough for every
/// mutation batch a test stages.
pub(crate) const TEST_STORAGE_LIMITS: StorageEngineLimits = StorageEngineLimits {
    redb_cache_bytes: 8 * 1_024 * 1_024,
    fixed_reserve_bytes: 64 * 1_024 * 1_024,
    reserve_percent: 1,
    database_max_bytes: 1_073_741_824,
    backup_max_bytes: 2_147_483_648,
    integrity_checkpoint_manifests: 100_000,
};

/// The conversations of every fixture may be large and stay for a day.
pub(crate) const TEST_CONVERSATION_LIMITS: KeepLimits = KeepLimits {
    retention: 24 * 60 * 60 * 1_000,
    conversation: 64 * 1_024 * 1_024,
    total: 256 * 1_024 * 1_024,
    memory: 128 * 1_024 * 1_024,
};

/// One private, mode 0700 directory removed when the fixture drops.
pub(crate) struct TestDirectory(pub(crate) PathBuf);

impl TestDirectory {
    pub(crate) fn create() -> TestResult<Self> {
        let sequence = FIXTURE_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "agenc-relay-runtime-test-{}-{sequence}",
            std::process::id()
        ));
        fs::create_dir(&path)?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700))?;
        Ok(Self(path))
    }
}

impl Drop for TestDirectory {
    fn drop(&mut self) {
        let _removed = fs::remove_dir_all(&self.0);
    }
}

/// Fixed identities shared by every fixture instance.
pub(crate) struct FixtureIdentity {
    pub(crate) network_id: NetworkId,
    pub(crate) server_id: ServerId,
    pub(crate) server_incarnation: ServerIncarnation,
    pub(crate) recovery_epoch: RecoveryEpoch,
}

/// A live `StateCore` over freshly initialized storage.
pub(crate) struct StateCoreFixture {
    pub(crate) identity: FixtureIdentity,
    /// What the storage holds for the account service, unless the fixture's own router has it.
    accounts: AccountServiceReconstruction,
    /// The server's half of every password.
    opaque: OpaqueServer,
    state: Option<StateCore>,
    owner: Option<StorageOwner>,
    storage_receivers: Option<StorageReceivers>,
    crypto_completions: Option<CryptoReceiver>,
    _directory: TestDirectory,
}

/// The owned parts a test needs to drive `StateCore::run` to completion.
pub(crate) struct RunParts {
    pub(crate) state: StateCore,
    pub(crate) storage: tokio::sync::mpsc::Receiver<crate::bridge::StorageCompletionMessage>,
    pub(crate) storage_reads:
        tokio::sync::mpsc::Receiver<crate::bridge::StorageReadCompletionMessage>,
    pub(crate) checkpoints:
        tokio::sync::mpsc::Receiver<crate::bridge::StorageCheckpointCompletionMessage>,
    pub(crate) crypto: CryptoReceiver,
}

/// How long a worker may take on a busy machine.
const WORKER_PATIENCE: std::time::Duration = std::time::Duration::from_secs(30);

/// Work that a state core gave away and that is done now.
pub(crate) enum FinishedWork {
    Crypto(crate::bridge::CryptoCompletionMessage<crate::bridge::crypto::CryptoJobOutput>),
    Read(crate::bridge::StorageReadCompletionMessage),
}

type StorageReceivers = (
    tokio::sync::mpsc::Receiver<crate::bridge::StorageCompletionMessage>,
    tokio::sync::mpsc::Receiver<crate::bridge::StorageReadCompletionMessage>,
    tokio::sync::mpsc::Receiver<crate::bridge::StorageCheckpointCompletionMessage>,
);

type CryptoReceiver = tokio::sync::mpsc::Receiver<
    crate::bridge::CryptoCompletionMessage<crate::bridge::crypto::CryptoJobOutput>,
>;

const STORAGE_MASTER: [u8; 32] = [35; 32];
const ROLLBACK_GUARD: [u8; 32] = [36; 32];
const LOGIN_INDEX: [u8; 32] = [37; 32];
const SEALING: [u8; 32] = [40; 32];
const FAKE_CREDENTIAL: [u8; 32] = [41; 32];
const INVITATION: [u8; 32] = [42; 32];

/// The network of every fixture.
pub(crate) const FIXTURE_NETWORK: NetworkId = NetworkId::from_bytes([31; 32]);
/// The server of every fixture that is no edge.
const FIXTURE_SERVER: ServerId = ServerId::from_bytes([32; 16]);

/// The key of the fixture's login index.
pub(crate) fn login_index_key() -> LoginIndexKey {
    LoginIndexKey::from_bytes(LOGIN_INDEX)
}

/// The key that makes the fixture's invitations.
pub(crate) fn invitation_key() -> InvitationKey {
    InvitationKey::from_bytes(INVITATION)
}

/// Initializes the storage under `directory` with the login index key state
/// that every core needs.
fn initialize_test_storage(
    identity: &FixtureIdentity,
    directory: &TestDirectory,
    records: Vec<InitialStorageRecord>,
) -> TestResult {
    let key_state = LoginIndexKeyState::stable(1, login_index_key().key_id(identity.network_id))?;
    let key_state_record = InitialStorageRecord::new(
        TableId::LoginIndexKeyState,
        StoredKey::new(LOGIN_INDEX_KEY_STATE_KEY.to_vec())?,
        1,
        key_state.encode()?,
    )?;
    let state_directory = StateDirectory::open(&directory.0)?;
    let initialized = initialize_storage(StorageInitializationConfig {
        state_directory,
        header_tbs: DatabaseHeaderTbs::new(
            identity.network_id,
            identity.server_id,
            identity.server_incarnation,
            DatabaseId::from_bytes([38; 16]),
            1,
            SCHEMA_GENERATION,
            identity.recovery_epoch,
        )?,
        storage_master_key: StorageMasterKey::from_bytes(STORAGE_MASTER),
        rollback_guard_root_key: RollbackGuardRootKey::from_bytes(ROLLBACK_GUARD),
        initial_records: std::iter::once(key_state_record).chain(records).collect(),
        state_generation: 0,
        limits: TEST_STORAGE_LIMITS,
    })?;
    if !matches!(initialized, StorageInitializationOutcome::Complete { .. }) {
        return Err("storage initialization was indeterminate".into());
    }
    Ok(())
}

/// Opens the storage owner over initialized storage.
fn open_test_storage(
    identity: &FixtureIdentity,
    directory: &TestDirectory,
) -> TestResult<StorageOwner> {
    open_storage_with_faults(identity, directory, StorageFaultInjector::disabled())
}

fn open_storage_with_faults(
    identity: &FixtureIdentity,
    directory: &TestDirectory,
    faults: StorageFaultInjector,
) -> TestResult<StorageOwner> {
    let state_directory = StateDirectory::open_with_faults(&directory.0, faults)?;
    Ok(StorageOwner::start(StorageOpenConfig {
        expected_network_id: identity.network_id,
        expected_server_id: identity.server_id,
        state_directory,
        storage_master_key: StorageMasterKey::from_bytes(STORAGE_MASTER),
        rollback_guard_root_key: RollbackGuardRootKey::from_bytes(ROLLBACK_GUARD),
        login_index_key: login_index_key(),
        previous_login_index_key: None,
        limits: TEST_STORAGE_LIMITS,
    })?)
}

/// A core over opened storage, with the ends that its completions arrive on.
struct Composed {
    state: StateCore,
    storage_receivers: StorageReceivers,
    crypto_completions: CryptoReceiver,
    /// What `router` left of the account service's state.
    accounts: AccountServiceReconstruction,
}

/// Reconstructs the durable index and composes the core of the node `name`
/// over the owner. `router` gets what the storage holds for the account service.
fn compose_test_state(
    owner: &mut StorageOwner,
    name: &str,
    entropy: Vec<u8>,
    real_clocks: bool,
    projector: Option<FederationProjector>,
    router: impl FnOnce(&mut AccountServiceReconstruction) -> TestResult<Box<dyn CommandRouter>>,
) -> TestResult<Composed> {
    let seed = StateCoreSeed::from_storage(owner)?;
    let storage = seed.storage();
    let keys = KeyDeriver::new(
        StorageMasterKey::from_bytes(STORAGE_MASTER),
        storage.database_binding(),
        storage.storage_key_generation(),
    )?;
    let budget = Arc::new(MemoryBudget::new(512 * 1_024 * 1_024));
    let mut reconstruction = reconstruct(
        &seed,
        &owner.port(),
        &keys,
        MonotonicTick::from_ticks(10),
        UtcSecond::from_unix_seconds(1_000),
    )?;
    let router = router(&mut reconstruction.account_service)?;
    let accounts = reconstruction.account_service.hand_over();
    let (storage_bridge, storage_completions, storage_reads, storage_checkpoints) =
        StorageBridge::start(owner.port())?;
    // Two edges may set the key of a channel at the same time.
    let (crypto_bridge, crypto_completions) =
        CryptoBridge::start(CryptoWorkerConfig::new(2, 1, 1)?)?;
    // Scripted sessions send many commands within one second, so the actor
    // fixture lifts every bucket far above the production defaults.
    let mut rates = RateTable::defaults();
    if real_clocks {
        for row in RATE_ROWS {
            rates = rates.with(row.key, row.hard);
        }
    }
    let state = StateCore::new(StateCoreInputs {
        config: StateCoreConfig {
            server_prefix: name.to_owned(),
            rate_limits: rates,
            ceilings: AccountingCeilings {
                database_max_bytes: TEST_STORAGE_LIMITS.database_max_bytes,
                backup_max_bytes: TEST_STORAGE_LIMITS.backup_max_bytes,
            },
            resource_limits: RuntimeResourceLimits::HARD_MAX,
            whowas_records: 10_000,
            conversation_limits: TEST_CONVERSATION_LIMITS,
            motd: None,
            public_info: None,
            secret_lookup_floor_millis: SECRET_CHANNEL_FLOOR_MILLIS,
        },
        reconstruction,
        keys,
        bridge: storage_bridge,
        crypto: crypto_bridge,
        budget,
        liveness: Arc::new(Liveness::new()),
        // The timers of the actor loop need a clock that moves; the synchronous
        // fixture keeps deterministic clocks for exact timer and expiry
        // assertions.
        clocks: if real_clocks {
            StateCoreClocks {
                monotonic: Box::new(crate::clock::SystemMonotonicClock::start()),
                wall: Box::new(crate::clock::SystemWallClock),
            }
        } else {
            StateCoreClocks {
                monotonic: Box::new(DeterministicMonotonicClock::at(10)),
                wall: Box::new(DeterministicWallClock::at_millisecond(1_000_250)),
            }
        },
        entropy: Box::new(ScriptedEntropy::new(entropy)?),
        router,
        storage_control: owner.control(),
        history: None,
        projector,
        observer: None,
    });
    Ok(Composed {
        state,
        storage_receivers: (storage_completions, storage_reads, storage_checkpoints),
        crypto_completions,
        accounts,
    })
}

/// The account service of a coordinator, over what its storage holds.
fn account_service_config(
    identity: &FixtureIdentity,
    opaque: &OpaqueServer,
    stored: &mut AccountServiceReconstruction,
) -> TestResult<AccountServiceConfig> {
    Ok(AccountServiceConfig {
        recovery_epoch: identity.recovery_epoch,
        sealing_key: SealingKey::from_bytes(SEALING),
        opaque: OpaqueServer::from_bytes(&opaque.expose())?,
        fake_credential_key: OpaqueFakeCredentialKey::from_bytes(FAKE_CREDENTIAL),
        invitation_key: Some(invitation_key()),
        login_index_key: login_index_key(),
        previous_login_index_key: None,
        stored: stored.hand_over(),
    })
}

/// Rates that no script of a test exhausts.
pub(crate) fn generous_rates() -> RateTable {
    let rate = RateSpec::new(1_000, 1, 1_000);
    let rows = RATE_ROWS.iter();
    rows.fold(RateTable::defaults(), |rates, row| {
        rates.with(row.key, rate)
    })
}

/// Bytes for the fixture's entropy in which no sixteen of them come twice, so that made-up
/// identifiers never collide.
pub(crate) fn varied_entropy() -> Vec<u8> {
    let mut state: u32 = 0x9e37_79b9;
    (0..1_048_576)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            state.to_le_bytes()[0]
        })
        .collect()
}

/// The policy of the fixture's routers: anybody may come in and create an account.
pub(crate) const fn open_policy() -> AccountRuntimePolicy {
    AccountRuntimePolicy {
        allow_guests: true,
        registration: RegistrationPolicy::Open,
        default_presence: PresencePolicy::Private,
        default_guest_direct_messages: GuestDirectMessagePolicy::Deny,
        default_direct_messages: DirectMessagePolicy::Allow,
    }
}

/// A channel-key verifier whose hash is the first salt byte repeated.
pub(crate) struct TestChannelKeyVerifier;

impl ChannelKeyVerifier for TestChannelKeyVerifier {
    fn derive(
        &self,
        secret: &[u8],
        salt: &[u8; CHANNEL_KEY_SALT_BYTES],
    ) -> Result<[u8; CHANNEL_KEY_HASH_BYTES], agenc_relay_crypto::CryptoError> {
        let mut hash = [salt[0]; CHANNEL_KEY_HASH_BYTES];
        for (index, byte) in secret.iter().enumerate() {
            hash[index % CHANNEL_KEY_HASH_BYTES] ^= byte;
        }
        Ok(hash)
    }
}

/// Which federation role the fixture's router plays.
pub(crate) enum FederationRole {
    Coordinator(Vec<crate::federation::PeerIdentity>, OutboxLimits),
    Edge(crate::federation::PeerIdentity),
}

/// What a coordinator keeps for each edge until the edge has it.
#[derive(Clone, Copy)]
pub(crate) struct OutboxLimits {
    objects: u64,
    bytes: u64,
}

impl OutboxLimits {
    /// Enough for a few clients, and little enough to be filled by a test.
    pub(crate) const SMALL: Self = Self {
        objects: 64,
        bytes: 1 << 20,
    };
    /// The limits of a relay that is not configured otherwise.
    pub(crate) const USUAL: Self = Self {
        objects: 65_536,
        bytes: 268_435_456,
    };
}

/// The coordinator role over the fixture identity.
pub(crate) fn federation_coordinator(
    identity: &FixtureIdentity,
    peers: Vec<crate::federation::PeerIdentity>,
) -> TestResult<crate::federation::coordinator::FederationCoordinator> {
    limited_coordinator(identity, peers, OutboxLimits::SMALL)
}

fn limited_coordinator(
    identity: &FixtureIdentity,
    peers: Vec<crate::federation::PeerIdentity>,
    outbox: OutboxLimits,
) -> TestResult<crate::federation::coordinator::FederationCoordinator> {
    let verifier: Arc<dyn ChannelKeyVerifier> = Arc::new(TestChannelKeyVerifier);
    let salt = [7; CHANNEL_KEY_SALT_BYTES];
    let hash = verifier.derive(b"dummy", &salt)?;
    Ok(crate::federation::coordinator::FederationCoordinator::new(
        crate::federation::coordinator::CoordinatorConfig {
            network_id: identity.network_id,
            server_id: identity.server_id,
            server_name: "server.example".to_owned(),
            recovery_epoch: identity.recovery_epoch,
            query_cursor_key: [21; 32],
            process_nonce: [22; 16],
            outbox_bytes_per_edge: outbox.bytes,
            outbox_objects_per_edge: outbox.objects,
        },
        &peers,
        verifier,
        ChannelKeyVerifierRecord::new(salt, hash),
    ))
}

/// The executor of registered commands with the test's channel keys.
pub(crate) fn command_executor() -> TestResult<RegisteredCommandExecutor> {
    let verifier: Arc<dyn ChannelKeyVerifier> = Arc::new(TestChannelKeyVerifier);
    let salt = [7; CHANNEL_KEY_SALT_BYTES];
    let hash = verifier.derive(b"dummy", &salt)?;
    Ok(RegisteredCommandExecutor::new(
        verifier,
        ChannelKeyVerifierRecord::new(salt, hash),
    ))
}

/// What the fixture's routers know about their node, which is called `prefix`.
pub(crate) fn registration_config(identity: &FixtureIdentity, prefix: &str) -> RegistrationConfig {
    RegistrationConfig {
        network_id: identity.network_id,
        server_id: identity.server_id,
        server_prefix: prefix.to_owned(),
        display_name: Arc::from("TestNetwork"),
        policy: open_policy(),
        access_token: None,
        has_history: false,
    }
}

/// The edge role over `router`.
pub(crate) fn edge_router(
    router: RegistrationRouter,
    identity: &FixtureIdentity,
    prefix: &str,
    coordinator: crate::federation::PeerIdentity,
) -> RegistrationRouter {
    router.with_edge(crate::federation::edge::EdgeFederation::new(
        crate::federation::edge::EdgeConfig {
            network_id: identity.network_id,
            server_id: identity.server_id,
            server_name: prefix.to_owned(),
            incarnation: identity.server_incarnation,
            coordinator,
        },
    ))
}

impl StateCoreFixture {
    /// Starts again from the same directory, with the registration router.
    pub(crate) fn restart_registration_storage(&mut self, entropy: Vec<u8>) -> TestResult {
        self.restart_storage(entropy, true)
    }

    /// Starts again from the same directory, with the registration router or without a router.
    pub(crate) fn restart_storage(&mut self, entropy: Vec<u8>, registration: bool) -> TestResult {
        self.restart_with_faults(entropy, registration, StorageFaultInjector::disabled())
    }

    /// The same with storage that fails, or makes a checkpoint, when the test wants it.
    pub(crate) fn restart_with_faults(
        &mut self,
        entropy: Vec<u8>,
        registration: bool,
        faults: StorageFaultInjector,
    ) -> TestResult {
        self.end_state();
        let owner = self.owner.take().ok_or("storage owner")?;
        owner.shutdown()?;
        let mut owner = open_storage_with_faults(&self.identity, &self._directory, faults)?;
        let (identity, opaque) = (&self.identity, &self.opaque);
        let name = "server.example";
        let router =
            |stored: &mut AccountServiceReconstruction| -> TestResult<Box<dyn CommandRouter>> {
                if !registration {
                    return Ok(Box::new(DefaultRouter));
                }
                let router = RegistrationRouter::new(
                    registration_config(identity, name),
                    Some(account_service_config(identity, opaque, stored)?),
                    command_executor()?,
                )?;
                Ok(Box::new(router))
            };
        let composed = compose_test_state(&mut owner, name, entropy, registration, None, router)?;
        self.owner = Some(owner);
        self.accounts = composed.accounts;
        self.state = Some(composed.state);
        self.storage_receivers = Some(composed.storage_receivers);
        self.crypto_completions = Some(composed.crypto_completions);
        Ok(())
    }

    /// Ends the state core. Its bridges wait for somebody who takes their results as long as the
    /// other ends of the channels are there, so these go first.
    fn end_state(&mut self) {
        drop(self.storage_receivers.take());
        drop(self.crypto_completions.take());
        drop(self.state.take());
    }

    /// The account service over this fixture's storage, for a test that owns the router itself.
    pub(crate) fn account_service_config(&mut self) -> TestResult<AccountServiceConfig> {
        account_service_config(&self.identity, &self.opaque, &mut self.accounts)
    }

    /// Exercises the daemon's authenticated edge reload against this fixture's storage.
    pub(crate) fn restore_edge_state(
        &self,
        edge: &mut crate::federation::edge::EdgeFederation,
    ) -> TestResult {
        self.restore_edge_refusal(edge)?.map_err(Into::into)
    }

    /// Reads what a coordinator stored, as the daemon does before it starts, and lets the
    /// coordinator go on from there.
    pub(crate) fn restore_coordinator(
        &mut self,
        coordinator: &mut FederationCoordinator,
    ) -> TestResult {
        self.restore_coordinator_rows(coordinator)?
            .map_err(|refusal| format!("{refusal:?}"))?;
        coordinator.startup(self.context_mut()?);
        Ok(())
    }

    /// The same without the rest of the start, so that a test can see what was refused.
    pub(crate) fn restore_coordinator_rows(
        &mut self,
        coordinator: &mut FederationCoordinator,
    ) -> TestResult<Result<(), CoordinatorRestoreRefusal>> {
        let port = self.owner.as_ref().ok_or("storage owner")?.port();
        let keys = self.storage_keys()?;
        let mut projector =
            FederationProjector::new(self.identity.network_id, self.identity.server_id);
        let context = self.context_mut()?;
        let restored = coordinator.restore(
            &port,
            &keys,
            RestoreContext {
                domain: context.domain(),
                projector: &mut projector,
                history: None,
            },
        );
        context.install_federation_projector(projector);
        Ok(restored)
    }

    /// The keys that open the rows of this fixture's storage.
    fn storage_keys(&self) -> TestResult<KeyDeriver> {
        let owner = self.owner.as_ref().ok_or("storage owner")?;
        let recovered = owner.recovered_state();
        Ok(KeyDeriver::new(
            StorageMasterKey::from_bytes(STORAGE_MASTER),
            recovered.database_binding(),
            recovered.storage_key_generation(),
        )?)
    }

    /// The edge reload's own refusal, so a test can pin the step it names.
    pub(crate) fn restore_edge_refusal(
        &self,
        edge: &mut crate::federation::edge::EdgeFederation,
    ) -> TestResult<Result<(), crate::federation::edge::EdgeRestoreRefusal>> {
        let owner = self.owner.as_ref().ok_or("storage owner")?;
        Ok(edge.restore(&owner.port(), &self.storage_keys()?))
    }

    /// Seals one plaintext under the fixture's live storage keys, so a test can
    /// hand the core a row that real storage would never have written.
    pub(crate) fn seal_row_for_test(
        &self,
        table: TableId,
        key: &StoredKey,
        plaintext: &[u8],
    ) -> TestResult<Vec<u8>> {
        let owner = self.owner.as_ref().ok_or("storage owner")?;
        let recovered = owner.recovered_state();
        let master = StorageMasterKey::from_bytes(STORAGE_MASTER);
        let context = agenc_relay_storage::StorageSealContext::new(
            &master,
            recovered.database_binding(),
            recovered.storage_key_generation(),
        )?;
        Ok(context
            .seal(
                table,
                crate::state_core::durable::DOMAIN_RECORD_SCHEMA,
                [77; 24],
                key,
                plaintext,
            )?
            .encode()?)
    }

    pub(crate) fn stored_row_exists(&self, table: TableId, key: StoredKey) -> TestResult<bool> {
        let owner = self.owner.as_ref().ok_or("storage owner")?;
        let plan = agenc_relay_storage::ReadPlan::exact(table, key);
        Ok(!owner.port().read(plan)?.records.is_empty())
    }

    pub(crate) fn storage_port(&self) -> TestResult<StoragePort> {
        Ok(self.owner.as_ref().ok_or("storage owner")?.port())
    }

    /// Reads one plan through the fixture's live storage port.
    pub(crate) fn read_rows(
        &self,
        plan: agenc_relay_storage::ReadPlan,
    ) -> TestResult<agenc_relay_storage::ReadResult> {
        let owner = self.owner.as_ref().ok_or("storage owner")?;
        Ok(owner.port().read(plan)?)
    }

    /// How many rows about entries and events the storage has for each projection generation.
    pub(crate) fn rows_of_generations(&self) -> TestResult<BTreeMap<u64, usize>> {
        let mut generations = BTreeMap::new();
        for table in [TableId::EdgeProjection, TableId::EdgeOutbox] {
            let first = StoredKey::new(vec![0; 26])?;
            let end = StoredKey::new(vec![u8::MAX; 26])?;
            let page = self.read_rows(ReadPlan::range(table, first, end, 4_096, 1 << 24)?)?;
            assert!(!page.truncated);
            for row in page.records {
                let generation = u64::from_be_bytes(row.key.as_bytes()[16..24].try_into()?);
                *generations.entry(generation).or_default() += 1;
            }
        }
        Ok(generations)
    }

    /// Builds the fixture with the pre-composition router that rejects every
    /// line; `entropy` scripts every entropy draw the test makes.
    pub(crate) fn new(entropy: Vec<u8>) -> TestResult<Self> {
        Self::build(entropy, false)
    }

    /// The fixture without a router, over storage that already holds `records`.
    pub(crate) fn with_records(
        entropy: Vec<u8>,
        records: Vec<InitialStorageRecord>,
    ) -> TestResult<Self> {
        Self::build_with(entropy, false, None, records)
    }

    /// Builds the fixture with the production registration router so lines
    /// register sessions and reach the registered command executor.
    pub(crate) fn with_registration_router(entropy: Vec<u8>) -> TestResult<Self> {
        Self::build(entropy, true)
    }

    /// Like `with_registration_router`, over storage that already holds
    /// `records`, as a restarted process finds them.
    pub(crate) fn with_registration_router_and_records(
        entropy: Vec<u8>,
        records: Vec<InitialStorageRecord>,
    ) -> TestResult<Self> {
        Self::build_with(entropy, true, None, records)
    }

    /// The next piece of work that is done, for a test that steps the core by hand.
    pub(crate) async fn next_finished_work(&mut self) -> TestResult<FinishedWork> {
        let crypto = self.crypto_completions.as_mut();
        let crypto = crypto.ok_or("crypto completions were taken")?;
        let storage = self.storage_receivers.as_mut();
        let (_, reads, _) = storage.ok_or("storage receivers were taken")?;
        let work = async {
            tokio::select! {
                message = crypto.recv() => message.map(FinishedWork::Crypto),
                message = reads.recv() => message.map(FinishedWork::Read),
            }
        };
        let work = tokio::time::timeout(WORKER_PATIENCE, work).await;
        let work = work.map_err(|_| "nobody works on anything")?;
        let work = work.ok_or("a worker is gone")?;
        let context = self.context_mut()?;
        match &work {
            FinishedWork::Crypto(message) => context.crypto_mut().result_taken(message.job_id),
            FinishedWork::Read(message) => context.storage_result_taken(message),
        }
        Ok(work)
    }

    /// The next crypto completion, for a test that steps the core by hand
    /// while the real worker pool runs the job.
    pub(crate) async fn next_crypto_completion(
        &mut self,
    ) -> TestResult<crate::bridge::CryptoCompletionMessage<crate::bridge::crypto::CryptoJobOutput>>
    {
        let completions = self.crypto_completions.as_mut();
        let completions = completions.ok_or("crypto completions were taken")?;
        let message = tokio::time::timeout(WORKER_PATIENCE, completions.recv()).await;
        let message = message.map_err(|_| "no crypto job has ended")?;
        let message = message.ok_or("crypto completion channel closed")?;
        let context = self.context_mut()?;
        context.crypto_mut().result_taken(message.job_id);
        Ok(message)
    }

    /// The next storage read completion, for a test that drives a router's
    /// reload by hand instead of running the actor loop.
    pub(crate) async fn next_storage_read(
        &mut self,
    ) -> TestResult<crate::bridge::StorageReadCompletionMessage> {
        let receivers = self
            .storage_receivers
            .as_mut()
            .ok_or("storage receivers were taken")?;
        let read = tokio::time::timeout(WORKER_PATIENCE, receivers.1.recv()).await;
        let read = read.map_err(|_| "storage reads nothing")?;
        let read = read.ok_or("storage read channel closed")?;
        self.context_mut()?.storage_result_taken(&read);
        Ok(read)
    }

    /// Has storage read as much as it can at a time, for nobody.
    pub(crate) fn occupy_storage(&mut self) -> TestResult {
        let context = self.context_mut()?;
        for _ in 0..MAX_STORAGE_READS {
            let nothing = ReadPlan::exact(TableId::OpaqueRecord, StoredKey::new(vec![1])?);
            context.submit_storage_read(nothing)?;
        }
        Ok(())
    }

    /// Builds the fixture with the registration router acting as the
    /// federation coordinator for `peers`, with the projector installed.
    pub(crate) fn with_federation_coordinator(
        entropy: Vec<u8>,
        peers: Vec<crate::federation::PeerIdentity>,
    ) -> TestResult<Self> {
        Self::with_federation_outbox(entropy, peers, OutboxLimits::SMALL)
    }

    /// The same with other limits for what is kept for each edge.
    pub(crate) fn with_federation_outbox(
        entropy: Vec<u8>,
        peers: Vec<crate::federation::PeerIdentity>,
        outbox: OutboxLimits,
    ) -> TestResult<Self> {
        let role = FederationRole::Coordinator(peers, outbox);
        Self::build_with(entropy, true, Some(role), Vec::new())
    }

    fn build(entropy: Vec<u8>, registration: bool) -> TestResult<Self> {
        Self::build_with(entropy, registration, None, Vec::new())
    }

    /// Builds the fixture with the registration router acting as an edge of
    /// `coordinator`.
    pub(crate) fn with_edge(
        entropy: Vec<u8>,
        coordinator: crate::federation::PeerIdentity,
    ) -> TestResult<Self> {
        Self::build_with(
            entropy,
            true,
            Some(FederationRole::Edge(coordinator)),
            Vec::new(),
        )
    }

    fn build_with(
        entropy: Vec<u8>,
        registration: bool,
        role: Option<FederationRole>,
        records: Vec<InitialStorageRecord>,
    ) -> TestResult<Self> {
        // An edge fixture carries its own server identity so it never shares
        // the coordinator fixture's Server ID inside one test.
        let edge_role = matches!(role, Some(FederationRole::Edge(_)));
        let identity = FixtureIdentity {
            network_id: FIXTURE_NETWORK,
            server_id: if edge_role {
                ServerId::from_bytes([36; 16])
            } else {
                FIXTURE_SERVER
            },
            server_incarnation: ServerIncarnation::from_bytes(if edge_role {
                [35; 16]
            } else {
                [33; 16]
            }),
            recovery_epoch: RecoveryEpoch::from_bytes([34; 16]),
        };
        let prefix = if edge_role {
            "edge.example"
        } else {
            "server.example"
        };
        let directory = TestDirectory::create()?;
        let opaque = OpaqueServer::generate()?;
        initialize_test_storage(&identity, &directory, records)?;
        let mut owner = open_test_storage(&identity, &directory)?;
        let projector = matches!(role, Some(FederationRole::Coordinator(..)))
            .then(|| FederationProjector::new(identity.network_id, identity.server_id));
        let router =
            |stored: &mut AccountServiceReconstruction| -> TestResult<Box<dyn CommandRouter>> {
                if !registration {
                    return Ok(Box::new(DefaultRouter));
                }
                // An edge asks its coordinator to log its clients in.
                let accounts = if edge_role {
                    None
                } else {
                    Some(account_service_config(&identity, &opaque, stored)?)
                };
                let config = RegistrationConfig {
                    has_history: true,
                    ..registration_config(&identity, prefix)
                };
                let router = RegistrationRouter::new(config, accounts, command_executor()?)?;
                Ok(match role {
                    Some(FederationRole::Coordinator(peers, outbox)) => {
                        let coordinator = limited_coordinator(&identity, peers, outbox)?;
                        Box::new(router.with_federation(coordinator))
                    }
                    Some(FederationRole::Edge(coordinator)) => {
                        Box::new(edge_router(router, &identity, prefix, coordinator))
                    }
                    None => Box::new(router),
                })
            };
        let composed =
            compose_test_state(&mut owner, prefix, entropy, registration, projector, router)?;
        Ok(Self {
            identity,
            accounts: composed.accounts,
            opaque,
            state: Some(composed.state),
            owner: Some(owner),
            storage_receivers: Some(composed.storage_receivers),
            crypto_completions: Some(composed.crypto_completions),
            _directory: directory,
        })
    }

    /// Lets the node keep the history of the channels that want one.
    pub(crate) fn keep_history(&mut self) -> TestResult {
        let is_coordinator = self.identity.server_id == FIXTURE_SERVER;
        self.context_mut()?.enable_history_for_test(is_coordinator);
        Ok(())
    }

    /// Moves the core and its completion receivers out so a test can run the
    /// actor loop; the storage owner stays with the fixture until drop.
    pub(crate) fn take_run_parts(&mut self) -> Result<RunParts, RuntimeError> {
        let state = self.state.take().ok_or(RuntimeError::InvalidValue)?;
        let (storage, storage_reads, checkpoints) = self
            .storage_receivers
            .take()
            .ok_or(RuntimeError::InvalidValue)?;
        let crypto = self
            .crypto_completions
            .take()
            .ok_or(RuntimeError::InvalidValue)?;
        Ok(RunParts {
            state,
            storage,
            storage_reads,
            checkpoints,
            crypto,
        })
    }

    /// The live core.
    pub(crate) fn state_mut(&mut self) -> Result<&mut StateCore, RuntimeError> {
        self.state.as_mut().ok_or(RuntimeError::InvalidValue)
    }

    /// The live context owned by the core.
    pub(crate) fn context_mut(&mut self) -> Result<&mut StateCoreContext, RuntimeError> {
        Ok(self.state_mut()?.context_mut())
    }
}

impl StateCoreFixture {
    /// Has the batch stored that is staged, or that storage has already.
    pub(crate) async fn commit_staged_batch(&mut self) -> TestResult {
        match self.try_staged_batch().await? {
            None => Ok(()),
            Some(error) => Err(format!("the batch is refused: {error:?}").into()),
        }
    }

    /// Has the batch stored, unless it is refused. The result is the error then.
    pub(crate) async fn try_staged_batch(
        &mut self,
    ) -> TestResult<Option<agenc_relay_storage::StorageError>> {
        let state = self.state.as_mut().ok_or("state")?;
        let (storage, _, _) = self.storage_receivers.as_mut().ok_or("storage receivers")?;
        state.commit_fixture_batch(storage).await
    }

    /// Installs the integrity checkpoint for which storage reads the rows.
    pub(crate) async fn install_checkpoint(&mut self) -> TestResult {
        let state = self.state.as_mut().ok_or("state")?;
        let (_, _, checkpoints) = self.storage_receivers.as_mut().ok_or("storage receivers")?;
        let installed = state.install_fixture_checkpoint(checkpoints);
        tokio::time::timeout(WORKER_PATIENCE, installed).await?
    }

    /// Stores and applies one plan.
    pub(crate) async fn store_plan(
        &mut self,
        plan: agenc_relay_domain::MutationPlan,
    ) -> TestResult {
        let request = FanoutRequest::empty();
        let staged = self.context_mut()?.stage_durable(plan, request, None);
        staged.map_err(|_| "the plan was refused")?;
        self.commit_staged_batch().await
    }
}

impl Drop for StateCoreFixture {
    fn drop(&mut self) {
        self.end_state();
        if let Some(owner) = self.owner.take() {
            let _shutdown = owner.shutdown();
        }
    }
}

/// Applies a plan as if it was stored already.
pub(crate) fn apply_live_plan(
    context: &mut StateCoreContext,
    plan: agenc_relay_domain::MutationPlan,
) -> TestResult {
    context.apply_unstored(plan)
}

/// An encoded group element: the base point of Ristretto.
const GROUP_ELEMENT: [u8; 32] = [
    0xe2, 0xf2, 0xae, 0x0a, 0x6a, 0xbc, 0x4e, 0x71, 0xa8, 0x84, 0xa9, 0x61, 0xc5, 0x00, 0x51, 0x5f,
    0x58, 0xe3, 0x0b, 0x6a, 0xa5, 0x82, 0xdd, 0x8d, 0xb6, 0xa6, 0x59, 0x45, 0xe0, 0x8d, 0x2d, 0x76,
];

/// A password record: a public key, and bytes that only the password explains.
pub(crate) fn opaque_record() -> Vec<u8> {
    let mut record = vec![9; OpaqueRecord::BYTES];
    record.splice(..GROUP_ELEMENT.len(), GROUP_ELEMENT);
    record
}

/// The key of a login in the login index.
pub(crate) fn login_key(
    generation: u32,
    seed: u8,
) -> Result<LoginIndexStoredKey, agenc_relay_storage::StorageError> {
    let mut key = generation.to_be_bytes().to_vec();
    key.extend([seed; 32]);
    LoginIndexStoredKey::decode(&key)
}

/// The rows that the account service stores with a new account: its login and its password.
/// `revision` is the one that the plan for the account results in.
pub(crate) fn login_rows(
    account: AccountId,
    revision: Revision,
    generation: Generation,
    seed: u8,
) -> TestResult<Vec<RecordWrite>> {
    let login = login_key(1, seed)?;
    let kind = LoginIndexValueKind::Live {
        account_id: account,
        opaque_credential_id: OpaqueCredentialId::from_bytes([seed; 32]),
    };
    let entry = LoginIndexValue::new(&login, kind)?.encode()?;
    let key = KeyDeriver::account_key(account)?;
    let password = PersistentRecordValue::new(
        TableId::OpaqueRecord,
        LIVE_RECORD_KIND,
        revision.get(),
        generation.get(),
        None,
        vec![RecordReference::new(TableId::Account, key.clone())?],
        opaque_record(),
    )?;
    Ok(vec![
        RecordWrite::put(TableId::LoginIndex, login.encode()?, entry)?,
        RecordWrite::put(TableId::OpaqueRecord, key, password.encode()?)?,
    ])
}

/// Deletes the login that [`login_rows`] made with this seed.
pub(crate) fn login_deletion(seed: u8) -> TestResult<RecordWrite> {
    let key = login_key(1, seed)?.encode()?;
    Ok(RecordWrite::delete(TableId::LoginIndex, key)?)
}

/// Creates one account in the live domain.
pub(crate) fn seed_account(
    context: &mut StateCoreContext,
    seed: u8,
    account_generation: u64,
) -> TestResult<(AccountId, Generation)> {
    let account = agenc_relay_testkit::account_id(seed);
    let account_generation = agenc_relay_types::Generation::new(account_generation);
    let plan = context
        .domain()
        .plan_account_created(agenc_relay_domain::AccountState::new(
            account,
            [seed; 32],
            account_generation,
            context.domain().revision(),
        ))?;
    apply_live_plan(context, plan)?;
    Ok((account, account_generation))
}

/// Applies one account command of `identity` to the live domain.
pub(crate) fn change_account(
    context: &mut StateCoreContext,
    identity: DomainTestIdentity,
    command: &dyn Fn()
        -> Result<agenc_relay_domain::AccountCommand, agenc_relay_domain::DomainError>,
) -> TestResult {
    let decision = plan_live(context, identity, &|| {
        Ok(agenc_relay_domain::CanonicalCommand::account(command()?))
    })?;
    let agenc_relay_domain::PlanDecision::Mutation(plan) = decision else {
        return Err("the account command was not a mutation".into());
    };
    apply_live_plan(context, plan)
}

/// Fills the account of `identity` with as many reserved nicknames and
/// contacts as an account can have.
pub(crate) fn fill_account(
    context: &mut StateCoreContext,
    identity: DomainTestIdentity,
) -> TestResult {
    use agenc_relay_domain::AccountCommand;
    for index in 0..agenc_relay_domain::MAX_RESERVED_NICKNAMES {
        change_account(context, identity, &|| {
            let held = Nickname::parse(&format!("held{index}"))?;
            Ok(AccountCommand::NickReserve(held))
        })?;
    }
    for index in 0..u32::try_from(agenc_relay_domain::MAX_CONTACTS_PER_ACCOUNT)? {
        let mut contact = [0; 16];
        contact[..4].copy_from_slice(&index.to_be_bytes());
        let contact = agenc_relay_types::AccountRandomId::from_bytes(contact);
        change_account(context, identity, &|| {
            Ok(AccountCommand::ContactAdd(AccountId::from_random(contact)))
        })?;
    }
    Ok(())
}

/// Opens one session in the live domain the way the testkit does, without
/// binding it to a connection.
pub(crate) fn seed_session(
    context: &mut StateCoreContext,
    seed: u8,
    nickname: &str,
    account: Option<(AccountId, Generation)>,
) -> TestResult<DomainTestIdentity> {
    let (account_id, account_session_generation) = match account {
        Some((account_id, account_generation)) => (Some(account_id), account_generation),
        None => (None, agenc_relay_types::Generation::new(0)),
    };
    let identity = DomainTestIdentity {
        session_id: SessionId::from_bytes(agenc_relay_testkit::bytes(seed)),
        user_id: UserId::from_bytes(agenc_relay_testkit::bytes(seed.wrapping_add(64))),
        account_id,
    };
    let plan = context
        .domain()
        .plan_session_opened(agenc_relay_domain::SessionSeed {
            session_id: identity.session_id,
            user_id: identity.user_id,
            home_server_id: ServerId::from_bytes(agenc_relay_testkit::bytes(240)),
            account_id,
            device: None,
            account_session_generation,
            nickname: Nickname::parse(nickname)?,
            display_name: DisplayName::prepare(nickname)?,
            public_cloak: agenc_relay_testkit::deterministic_cloak(seed)?,
            created_at_utc: UtcSecond::from_unix_seconds(1_700_000_000 + u64::from(seed)),
            revision: context.domain().revision(),
        })?;
    apply_live_plan(context, plan)?;
    Ok(identity)
}

/// An event that leaves the copy of an edge as it is: somebody whom `watcher` monitors has gone.
pub(crate) fn presence_event(
    watcher: UserId,
) -> TestResult<agenc_relay_domain::federation::ProjectedEvent> {
    let change = agenc_relay_domain::PresenceChange {
        watchers: vec![watcher],
        offline: vec![Nickname::parse("gone")?],
        online: Vec::new(),
    };
    Ok(agenc_relay_domain::federation::ProjectedEvent::PresenceChanged(change))
}

/// A session seed homed on a remote edge, for coordinator tests.
pub(crate) fn remote_session_seed(
    context: &mut StateCoreContext,
    home: ServerId,
    nickname: &str,
) -> TestResult<agenc_relay_domain::SessionSeed> {
    let seed = home.as_bytes()[0];
    Ok(agenc_relay_domain::SessionSeed {
        session_id: SessionId::from_bytes(agenc_relay_testkit::bytes(seed)),
        user_id: UserId::from_bytes(agenc_relay_testkit::bytes(seed.wrapping_add(64))),
        home_server_id: home,
        account_id: None,
        device: None,
        account_session_generation: agenc_relay_types::Generation::new(0),
        nickname: Nickname::parse(nickname)?,
        display_name: DisplayName::prepare(nickname)?,
        public_cloak: agenc_relay_testkit::deterministic_cloak(seed)?,
        created_at_utc: UtcSecond::from_unix_seconds(1_700_000_000 + u64::from(seed)),
        revision: context.domain().revision(),
    })
}

/// The bound-session view of a seeded identity.
pub(crate) const fn bound(identity: DomainTestIdentity) -> BoundSession {
    BoundSession {
        session_id: identity.session_id,
        user_id: identity.user_id,
    }
}

/// Negotiates `names` from the real capability profile of an onion
/// client listener with account creation open.
pub(crate) fn negotiated_capabilities(names: &[&str]) -> TestResult<CapabilityState> {
    let profile = crate::registration::core_capabilities(
        RegistrationPolicy::Open,
        crate::purpose::ListenerPurpose::ClientOnion,
        true,
    )?;
    let mut capabilities = CapabilityState::default();
    capabilities.ls(true, &profile);
    if !matches!(
        capabilities.request(&names.join(" "), &profile),
        CapRequestReply::Ack(_)
    ) {
        return Err("capability request was refused".into());
    }
    Ok(capabilities)
}

/// Fills one purpose-bound fixture request using the available channel IDs in this domain.
fn answer_entropy(
    purpose: &agenc_relay_domain::EntropyPurpose,
    inputs: &mut agenc_relay_domain::ExternalInputs,
    free_channels: &mut impl Iterator<Item = agenc_relay_types::ChannelInstanceId>,
) -> TestResult {
    use agenc_relay_domain::EntropyPurpose;
    use agenc_relay_testkit::bytes;
    match purpose {
        EntropyPurpose::ChannelInstance(_) => {
            inputs.channel_ids.push(
                free_channels
                    .next()
                    .ok_or("all 256 fixture channel IDs are in use")?,
            );
        }
        EntropyPurpose::Message(_) => inputs
            .message_ids
            .push(agenc_relay_types::MessageId::from_bytes(bytes(2))),
        EntropyPurpose::Invite => inputs
            .invite_ids
            .push(agenc_relay_types::InviteId::from_bytes(bytes(3))),
        EntropyPurpose::MaskEntry(_) => inputs
            .entry_ids
            .push(agenc_relay_types::EntryId::from_bytes(bytes(4))),
    }
    Ok(())
}

/// Answers one external request vector using the IDs available in this fixture's domain.
pub(crate) fn answer_external(
    context: &StateCoreContext,
    requests: &[agenc_relay_domain::ExternalInputRequest],
) -> TestResult<agenc_relay_domain::ExternalInputs> {
    use agenc_relay_domain::{ExternalInputRequest, ExternalInputs};
    let mut inputs = ExternalInputs::default();
    // Keep the usual rotating choice for separate plans and channel re-creations,
    // skipping any IDs other plans have already installed in this fixture.
    let start = NEXT_CHANNEL_SEED
        .fetch_add(8, Ordering::Relaxed)
        .to_le_bytes()[0];
    let mut free_channels = (0..=u8::MAX)
        .map(|offset| agenc_relay_testkit::channel_id(start.wrapping_add(offset)))
        .filter(|id| context.domain().channel(*id).is_none());
    for request in requests {
        match request {
            ExternalInputRequest::UtcNow { .. } => {
                inputs.utc_now = Some(UtcMillisecond::from_unix_milliseconds(1_720_000_100_250));
            }
            ExternalInputRequest::MonotonicNow { .. } => {
                inputs.monotonic_now = Some(MonotonicTick::from_ticks(11));
            }
            ExternalInputRequest::Entropy { purpose, .. } => {
                answer_entropy(purpose, &mut inputs, &mut free_channels)?;
            }
            ExternalInputRequest::ChannelKeyVerification { target_index, .. } => {
                inputs.key_verdicts.insert(*target_index, true);
            }
            // Key construction needs a crypto verifier; tests that set a key answer it
            // themselves.
            ExternalInputRequest::ChannelKeyConstruction { .. } => {}
        }
    }
    Ok(inputs)
}

/// Plans one registered command against the live domain, answering any
/// external request vector exactly once.
pub(crate) fn plan_live(
    context: &StateCoreContext,
    identity: DomainTestIdentity,
    command: &dyn Fn() -> Result<
        agenc_relay_domain::CanonicalCommand,
        agenc_relay_domain::DomainError,
    >,
) -> TestResult<agenc_relay_domain::PlanDecision> {
    use agenc_relay_domain::PlanDecision;
    let plan = |inputs| agenc_relay_testkit::plan(context.domain(), identity, command()?, inputs);
    match plan(None)? {
        PlanDecision::NeedsExternal(requests) => {
            let inputs = answer_external(context, &requests)?;
            Ok(plan(Some(inputs))?)
        }
        decision => Ok(decision),
    }
}

struct NoopLedger;

impl QueueReservationLedger for NoopLedger {
    fn rollback(&self, _demand: ClientQueueDemand) {}
}

/// A client sink that records every delivered line and never blocks.
pub(crate) struct FrameSink {
    generation: ConnectionGeneration,
    admit: bool,
    congested: std::sync::atomic::AtomicBool,
    commits: AtomicUsize,
    lines: std::sync::Mutex<Vec<String>>,
    channel_binding: std::sync::OnceLock<ChannelBinding>,
    closed: std::sync::OnceLock<CloseReason>,
    request_silence: std::sync::Mutex<Option<Duration>>,
    unread_lines: AtomicU64,
    objects: std::sync::Mutex<SentObjects>,
}

/// What a connection is told about requests for the encrypted chats.
#[derive(Clone, Default)]
pub(crate) struct SentObjects {
    /// How many bytes a request may have.
    pub(crate) limit: usize,
    /// The answers, each with the number of its request.
    pub(crate) answers: Vec<(u32, Arc<[u8]>)>,
    pub(crate) notices: Vec<Arc<[u8]>>,
}

impl FrameSink {
    pub(crate) fn new(generation: ConnectionGeneration, admit: bool) -> Arc<Self> {
        Arc::new(Self {
            generation,
            admit,
            congested: std::sync::atomic::AtomicBool::new(false),
            commits: AtomicUsize::new(0),
            lines: std::sync::Mutex::new(Vec::new()),
            channel_binding: std::sync::OnceLock::new(),
            closed: std::sync::OnceLock::new(),
            request_silence: std::sync::Mutex::new(None),
            unread_lines: AtomicU64::new(0),
            objects: std::sync::Mutex::default(),
        })
    }

    /// What the relay has said about requests so far.
    pub(crate) fn objects(&self) -> SentObjects {
        let objects = self.objects.lock();
        objects.map(|objects| objects.clone()).unwrap_or_default()
    }

    fn note(&self, change: impl FnOnce(&mut SentObjects)) {
        if let Ok(mut objects) = self.objects.lock() {
            change(&mut objects);
        }
    }

    /// Says how long ago the last line of a request for the encrypted chats came.
    pub(crate) fn set_request_silence(&self, silence: Duration) {
        if let Ok(mut request_silence) = self.request_silence.lock() {
            *request_silence = Some(silence);
        }
    }

    /// Says how many lines of the client the state owner has not taken yet.
    pub(crate) fn set_unread_lines(&self, unread_lines: u64) {
        self.unread_lines.store(unread_lines, Ordering::SeqCst);
    }

    /// Why the relay has asked for the end of the connection, if it has.
    pub(crate) fn closed(&self) -> Option<CloseReason> {
        self.closed.get().copied()
    }

    /// Gives the connection the value that its TLS session would have.
    pub(crate) fn bind_channel(&self, binding: ChannelBinding) {
        self.channel_binding.get_or_init(|| binding);
    }

    /// Says whether more than half of the queue is taken.
    pub(crate) fn set_congested(&self, congested: bool) {
        self.congested.store(congested, Ordering::SeqCst);
    }

    pub(crate) fn commits(&self) -> usize {
        self.commits.load(Ordering::SeqCst)
    }

    /// Whether a delivered line contains `needle`.
    pub(crate) fn has_line(&self, needle: &str) -> bool {
        let lines = self.lines.lock();
        lines.is_ok_and(|lines| lines.iter().any(|line| line.contains(needle)))
    }

    /// Whether one of the last lines ends with `text`.
    pub(crate) fn has_recent_line(&self, text: &str) -> bool {
        let lines = self.lines.lock();
        lines.is_ok_and(|lines| lines.iter().rev().take(64).any(|line| line.ends_with(text)))
    }

    /// Every line delivered so far, in order, without the trailing CRLF.
    pub(crate) fn lines(&self) -> Vec<String> {
        self.lines
            .lock()
            .map(|lines| lines.clone())
            .unwrap_or_default()
    }
}

impl ClientSink for FrameSink {
    fn generation(&self) -> ConnectionGeneration {
        self.generation
    }

    fn channel_binding(&self) -> Option<ChannelBinding> {
        self.channel_binding.get().copied()
    }

    fn try_reserve(
        &self,
        demand: ClientQueueDemand,
    ) -> Result<TentativeClientQueueReservation, SinkReserveError> {
        if !self.admit {
            return Err(SinkReserveError::Closed);
        }
        Ok(TentativeClientQueueReservation::new(
            demand,
            0,
            Arc::new(NoopLedger) as Arc<dyn QueueReservationLedger>,
        ))
    }

    fn prepare(
        &self,
        tentative: TentativeClientQueueReservation,
        backing: Option<crate::budget::MemoryPermit>,
    ) -> Result<ClientQueueReservation, QueueAllocationError> {
        Ok(ClientQueueReservation::new(tentative, backing))
    }

    fn commit(&self, _reservation: ClientQueueReservation, frames: Vec<SharedClientFrame>) {
        self.commits.fetch_add(1, Ordering::SeqCst);
        // The queue of a real connection takes nothing any more once its end was asked for.
        if self.closed.get().is_none()
            && let Ok(mut lines) = self.lines.lock()
        {
            for frame in frames {
                lines.push(read_by_client(frame.as_bytes()));
            }
        }
    }

    fn is_below_half(&self) -> bool {
        !self.congested.load(Ordering::SeqCst)
    }

    fn close_at_once(&self, reason: CloseReason) {
        self.closed.get_or_init(|| reason);
    }

    fn close_after_flush(&self, reason: CloseReason) {
        self.closed.get_or_init(|| reason);
    }

    fn queue_snapshot(&self) -> ClientQueueSnapshot {
        let queued = if self.is_below_half() { 0 } else { 524_288 };
        ClientQueueSnapshot::new(queued, 1_048_576)
    }

    fn accepted_lines(&self) -> u64 {
        self.unread_lines.load(Ordering::SeqCst)
    }

    fn request_silence(&self) -> Option<Duration> {
        self.request_silence
            .lock()
            .ok()
            .and_then(|silence| *silence)
    }

    fn allow_requests(&self, limit: usize) {
        self.note(|objects| objects.limit = limit);
    }

    fn answer(&self, number: u32, answer: ServiceObject) {
        let (bytes, _memory) = answer.into_parts();
        self.note(|objects| objects.answers.push((number, bytes)));
    }

    fn notice(&self, bytes: Arc<[u8]>) {
        self.note(|objects| objects.notices.push(bytes));
    }
}

/// The line that a client reads. The relay sends nothing that a client cannot read.
fn read_by_client(bytes: &[u8]) -> String {
    let mut text = String::new();
    let read = ServerStreamFramer::new().and_then(|mut framer| {
        framer.feed(bytes, |line| {
            let read = parse_server_message(line);
            assert!(read.is_ok(), "{read:?}: {}", line.as_str());
            line.as_str().clone_into(&mut text);
        })
    });
    assert!(read.is_ok() && !text.is_empty(), "{read:?}: {bytes:?}");
    text
}

/// What StateCore gets for a line of a client.
pub(crate) fn received(line: &[u8]) -> TestResult<ParsedMessage> {
    let mut message = None;
    let line = [line, b"\r\n"].concat();
    match StreamFramer::new()?.feed(&line, |line| message = read_line(line)) {
        Ok(_) => message.ok_or_else(|| "an empty line".into()),
        Err(error) => Ok(ParsedMessage::broken_stream(error)),
    }
}

/// A line as a client reads it.
pub(crate) fn text_of(line: &agenc_relay_client_wire::WireMessage) -> String {
    let mut words = vec![format!(":{}", line.prefix()), line.command().to_owned()];
    words.extend(line.middle().iter().cloned());
    words.extend(line.trailing().map(|text| format!(":{text}")));
    words.join(" ")
}

/// The answer to the line labelled `label`: its one line, or its batch with
/// the opening and the closing line. `None` while it is not complete.
pub(crate) fn labelled_answer(lines: &[String], label: &str) -> Option<Vec<String>> {
    let first = lines
        .iter()
        .position(|line| has_tag(line, "label", label))?;
    let (opening, rest) = lines.get(first..)?.split_first()?;
    let mut answer = vec![opening.clone()];
    let Some((_, batch)) = opening.split_once(" BATCH +") else {
        return Some(answer);
    };
    let name = batch.split(' ').next()?;
    let closing = format!(" BATCH -{name}");
    let last = rest.iter().position(|line| line.ends_with(&closing))?;
    let (inside, closing) = (rest.get(..last)?, rest.get(last)?);
    answer.extend(
        inside
            .iter()
            .filter(|line| has_tag(line, "batch", name))
            .cloned(),
    );
    answer.push(closing.clone());
    Some(answer)
}

/// Whether `line` carries the tag `key=value`.
pub(crate) fn has_tag(line: &str, key: &str, value: &str) -> bool {
    line.strip_prefix('@')
        .and_then(|line| line.split(' ').next())
        .is_some_and(|tags| tags.split(';').any(|tag| tag == format!("{key}={value}")))
}

/// Opens one onion client connection whose sink admits or refuses every
/// reservation, and binds a seeded session to it.
pub(crate) fn bind_live_session(
    context: &mut StateCoreContext,
    generation: u64,
    identity: DomainTestIdentity,
    capabilities: CapabilityState,
    admit: bool,
) -> TestResult<Arc<FrameSink>> {
    let generation = ConnectionGeneration::new(generation);
    let sink = FrameSink::new(generation, admit);
    context.sessions_mut().open(
        generation,
        crate::purpose::ListenerPurpose::ClientOnion,
        SourceAddressKey::onion_listener(),
        Arc::clone(&sink) as Arc<dyn ClientSink>,
    )?;
    context
        .sessions_mut()
        .bind_session(generation, bound(identity), capabilities)?;
    Ok(sink)
}

/// The end of a connection whose client has sent `lines` lines.
pub(crate) fn close_notice(
    generation: ConnectionGeneration,
    reason: CloseReason,
    lines: u64,
) -> TestResult<PhysicalCloseNotice> {
    Ok(PhysicalCloseNotice {
        generation,
        reason,
        final_line_sequence: lines,
        state_permit: MemoryBudget::new(1).try_acquire(1)?,
    })
}

/// Reports a connection as closed, as its task does once its socket is gone.
pub(crate) fn report_closed(
    closes: &ConnectionClosePort,
    generation: ConnectionGeneration,
    reason: CloseReason,
    lines: u64,
) -> TestResult {
    let notice = close_notice(generation, reason, lines)?;
    let slot = closes.try_reserve().map_err(|()| "no close slot")?;
    slot.send(notice);
    Ok(())
}

/// The golden public configuration parsed at document depth.
pub(crate) fn golden_config() -> TestResult<agenc_relay_config::Config> {
    const PUBLIC: &str = include_str!("../../agenc-relay-config/tests/golden/public.toml");
    Ok(agenc_relay_config::Config::parse_text(
        PUBLIC,
        &agenc_relay_config::PathResolver::none(),
        agenc_relay_config::ValidationDepth::Document,
    )?)
}

/// One observe-only operator so the registry is non-empty.
fn golden_operators() -> TestResult<agenc_relay_admin::OperatorRegistry> {
    use agenc_relay_types::{AdminPermission, AdminPermissionSet, OperatorId};
    let mut permissions = AdminPermissionSet::EMPTY;
    permissions.insert(AdminPermission::Observe);
    Ok(agenc_relay_admin::OperatorRegistry::from_records(vec![
        agenc_relay_admin::OperatorRecord {
            operator_id: OperatorId::from_bytes([4; 16]),
            signing_key_fingerprint: [5; 32],
            tls_spki_sha256: None,
            local_uids: vec![1_000],
            local_gids: Vec::new(),
            permissions,
            enabled: true,
        },
    ])?)
}

/// Runtime parts for the golden configuration; `display_name` and `motd`
/// are the live values a reload test varies.
pub(crate) fn golden_parts(
    display_name: &str,
    motd: Option<&str>,
) -> TestResult<crate::runtime_config::RuntimeConfigParts> {
    use agenc_relay_domain::{OperationalLimitValues, OperationalLimits};
    Ok(crate::runtime_config::RuntimeConfigParts {
        tls_endpoints: BTreeMap::new(),
        certificates: BTreeMap::new(),
        restart_digest: [0; 32],
        motd: motd.map(Arc::from),
        public_info: None,
        display_name: Arc::from(display_name),
        operators: golden_operators()?,
        account_policy: AccountRuntimePolicy {
            default_direct_messages: DirectMessagePolicy::Contacts,
            ..open_policy()
        },
        operational_limits: OperationalLimits::new(OperationalLimitValues {
            sessions_per_account: 8,
            channels_per_session: 64,
            members_per_channel: 4_096,
            channels: 100_000,
            invites_per_channel: 256,
            invites_per_principal: 32,
            invites_global: 100_000,
            contacts_per_account: 1_000,
        })?,
        connection_limits: crate::connection::ConnectionLimits::DEFAULT,
        storage_limits: agenc_relay_storage::StorageRuntimeLimits::new(1 << 30, 1 << 31, 10_000)?,
    })
}

/// The initial runtime configuration snapshot over the golden configuration.
pub(crate) fn golden_snapshot(
    display_name: &str,
    motd: Option<&str>,
) -> TestResult<Arc<crate::runtime_config::RuntimeConfigSnapshot>> {
    Ok(Arc::new(
        crate::runtime_config::RuntimeConfigSnapshot::from_parts(
            golden_config()?,
            golden_parts(display_name, motd)?,
        ),
    ))
}

impl StateCoreFixture {
    /// Installs the private admin channel and returns its port.
    pub(crate) fn install_admin_port(
        &mut self,
    ) -> TestResult<crate::state_core::admin::AdminCorePort> {
        let (port, inbox) = crate::state_core::admin::admin_core_channel();
        self.state_mut()?.install_admin_inbox(inbox);
        Ok(port)
    }

    /// Installs the private reload channel over `handle` and returns its port
    /// together with the transport admission the reload updates.
    pub(crate) fn install_reload_port(
        &mut self,
        handle: crate::runtime_config::RuntimeConfigHandle,
    ) -> TestResult<(
        crate::runtime_config::ReloadPort,
        Arc<crate::admission::TransportAdmission>,
    )> {
        let admission = Arc::new(crate::admission::TransportAdmission::new(
            handle.load().rates(),
            1,
            Arc::new(MemoryBudget::new(64 * 1_024 * 1_024)),
            Box::new(crate::clock::SystemMonotonicClock::start()),
        ));
        let (port, inbox) = crate::runtime_config::reload_channel(handle, Arc::clone(&admission));
        self.state_mut()?.install_reload_inbox(inbox);
        Ok((port, admission))
    }
}
