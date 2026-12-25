//! A relay on real files, as `arcd init` makes it, and people who use it while it runs.
#![forbid(unsafe_code)]

use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

use agenc_relay_admin::{AdminAuditPhase, RelayIdentity};
use agenc_relay_auth::{AccountAnswer, LoginAction};
use agenc_relay_client_wire::{
    FramedLine, MAX_LOGIN_MESSAGE_BYTES, PayloadJoiner, parse_message, split_payload,
};
use agenc_relay_config::{
    Config, DnsName, NodeRole, PeerConfig, SecretSet, ValidationDepth, load_config,
};
use agenc_relay_domain::MutationPlan;
use agenc_relay_storage::{
    BulkWrite, CommitOutcome, PersistentRecordValue, SealedRecord, StateDirectory,
    StorageFaultInjector, StorageMutationBatch, StoredKey, TableId,
};
use agenc_relay_types::{AccountId, LoginMechanism, ServerId, ServerName, WallClock as _};
use tokio::sync::{mpsc, oneshot};

use crate::admin::AuditAuthority;
use crate::cancel::CancellationToken;
use crate::clock::{SystemMonotonicClock, SystemWallClock};
use crate::connection::{ClientSink, ConnectionGeneration};
use crate::daemon::DaemonError;
use crate::daemon::links::FederationSetup;
use crate::daemon::live::{AdminStorage, Completions, LiveState, StateFailure, StateInputs};
use crate::daemon::prepare::runtime_parts;
use crate::daemon::recovery::{LiveStorage, accounting_ceilings, startup_transaction_id};
use crate::daemon::shutdown::join_bridges;
use crate::observe::adapter::RuntimeObserver;
use crate::observe::health::{Liveness, ReadinessGate};
use crate::offline::test_places::Places;
use crate::offline::{InitRole, PublicEndpoint, initialize_node, render_onboarding};
use crate::purpose::ListenerPurpose;
use crate::runtime_config::{ConfigRevision, RuntimeConfigSnapshot};
use crate::state_core::StateCoreExit;
use crate::state_core::admin::{AdminCorePort, admin_core_channel};
use crate::state_core::durable::{PlanProjection, RecordWrite, project_batch};
use crate::state_core::inbox::{
    LifecyclePhase, SourceAddressKey, StateCoreMessage, connection_close_channel, lifecycle_channel,
};
use crate::state_core::reconstruct::scan_table;
use crate::sync::Arc;
use crate::test_support::audit::{operator_key, signed_command};
use crate::test_support::{AccountClient, Asked, FrameSink, Observed, observer};

pub(in crate::daemon) use crate::offline::test_places::TestResult;

/// The password of everybody.
const PASSWORD: &str = "correct horse battery staple";
/// The root key of every account. Nobody uses it.
const ROOT: [u8; 32] = [5; 32];
/// Longer than any answer takes, however much the computer has to do.
const PATIENCE: Duration = Duration::from_secs(120);

/// A relay that does not run. Its files are removed when this is dropped.
pub(in crate::daemon) struct Relay {
    places: Places,
}

impl Relay {
    /// Makes a coordinator that clients reach through Tor and that lets everybody create an
    /// account.
    pub(in crate::daemon) fn new() -> TestResult<Self> {
        Self::coordinator(None)
    }

    /// Makes a coordinator that clients reach directly too.
    pub(in crate::daemon) fn public() -> TestResult<Self> {
        Self::coordinator(Some(PublicEndpoint {
            dns_name: DnsName::parse("relay.example")?,
            listen: "192.0.2.7:6697".parse()?,
        }))
    }

    fn coordinator(public: Option<PublicEndpoint>) -> TestResult<Self> {
        let places = Places::create()?;
        let mut request = places.request()?;
        request.public = public;
        initialize_node(&request)?;
        let relay = Self { places };
        relay.edit(r#"registration = "invite""#, r#"registration = "open""#)?;
        Ok(relay)
    }

    /// Makes an edge for this public coordinator. It has no record of the coordinator yet.
    pub(in crate::daemon) fn new_edge(&self) -> TestResult<Self> {
        let places = Places::create()?;
        let descriptor = places.root.join("descriptor");
        write_secret(
            &descriptor,
            render_onboarding(self.config_file())?.as_bytes(),
        )?;
        let mut request = places.request()?;
        request.server_name = ServerName::parse("edge.example")?;
        request.role = InitRole::Edge {
            coordinator_descriptor: descriptor,
            coordinator_server_id: self.config()?.server.server_id,
        };
        initialize_node(&request)?;
        Ok(Self { places })
    }

    pub(in crate::daemon) fn config_file(&self) -> &Path {
        &self.places.config_file
    }

    pub(in crate::daemon) fn config(&self) -> TestResult<Config> {
        Ok(load_config(self.config_file(), ValidationDepth::Document)?)
    }

    /// Replaces the one occurrence of `old` in the configuration.
    pub(in crate::daemon) fn edit(&self, old: &str, new: &str) -> TestResult {
        let document = fs::read_to_string(self.config_file())?;
        if document.matches(old).count() != 1 {
            return Err(format!("{old:?} is not there exactly once").into());
        }
        Ok(fs::write(
            self.config_file(),
            document.replacen(old, new, 1),
        )?)
    }

    /// Writes a new file that only its owner may read, and returns its path.
    pub(in crate::daemon) fn secret_file(&self, name: &str, bytes: &[u8]) -> TestResult<PathBuf> {
        let path = self.places.data_dir.join("keys").join(name);
        write_secret(&path, bytes)?;
        Ok(path)
    }
}

fn write_secret(path: &Path, bytes: &[u8]) -> TestResult {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    Ok(file.write_all(bytes)?)
}

/// An enabled edge. Everything about it follows from the number.
pub(in crate::daemon) fn peer(number: u8) -> TestResult<PeerConfig> {
    Ok(PeerConfig {
        server_id: ServerId::from_bytes([number; 16]),
        server_name: ServerName::parse(&format!("edge-{number}.example"))?,
        role: NodeRole::Edge,
        endpoints: Vec::new(),
        tls_spki_sha256: [number; 32],
        signing_key_fingerprint: [number; 32],
        enabled: true,
    })
}

/// A start of the relay with this configuration.
pub(in crate::daemon) struct Start<'a> {
    config: &'a Config,
    secrets: SecretSet,
    clock: SystemMonotonicClock,
    observer: Arc<RuntimeObserver>,
    observed: Observed,
}

impl<'a> Start<'a> {
    pub(in crate::daemon) fn new(config: &'a Config) -> Result<Self, DaemonError> {
        let (observer, observed) = observer();
        Ok(Self {
            config,
            secrets: SecretSet::load(config)?,
            clock: SystemMonotonicClock::start(),
            observer,
            observed,
        })
    }

    /// The lines of the log. This waits until the state owner is gone.
    pub(in crate::daemon) async fn log(self) -> Vec<String> {
        drop(self.observer);
        self.observed.log().await
    }

    pub(in crate::daemon) fn open_storage(&self) -> Result<LiveStorage, DaemonError> {
        LiveStorage::open(self.config, &self.secrets, self.clock)
    }

    /// Opens the storage on a disk that may fail.
    pub(in crate::daemon) fn open_storage_with(
        &self,
        faults: &StorageFaultInjector,
    ) -> Result<LiveStorage, DaemonError> {
        let directory = &self.config.storage.state_dir;
        let directory = StateDirectory::open_with_faults(directory, faults.clone())?;
        LiveStorage::open_in(directory, self.config, &self.secrets, self.clock)
    }

    pub(in crate::daemon) fn snapshot(&self) -> TestResult<RuntimeConfigSnapshot> {
        let (parts, _listeners) = runtime_parts(self.config, &self.secrets)?;
        Ok(RuntimeConfigSnapshot::from_parts(
            ConfigRevision::INITIAL,
            self.config.clone(),
            parts,
        ))
    }

    pub(in crate::daemon) fn build(
        &self,
        storage: LiveStorage,
    ) -> TestResult<Result<(LiveState, AdminStorage), StateFailure>> {
        self.build_as(self.config, storage)
    }

    /// Builds the state owner with other values than the storage was opened with.
    pub(in crate::daemon) fn build_as(
        &self,
        config: &Config,
        storage: LiveStorage,
    ) -> TestResult<Result<(LiveState, AdminStorage), StateFailure>> {
        let secrets = &self.secrets;
        let readiness = Arc::new(ReadinessGate::new());
        let federation = FederationSetup::prepare(config, secrets, &storage.seed, readiness)?;
        Ok(LiveState::build(StateInputs {
            config,
            secrets,
            runtime_config: &self.snapshot()?,
            federation: federation.as_ref(),
            storage,
            clock: self.clock,
            liveness: Arc::new(Liveness::new()),
            observer: Arc::clone(&self.observer),
        }))
    }
}

/// The rows of a table in the order of their keys.
pub(in crate::daemon) fn rows(
    storage: &LiveStorage,
    table: TableId,
) -> TestResult<Vec<(StoredKey, Vec<u8>)>> {
    let mut rows = Vec::new();
    scan_table(&storage.owner.port(), table, |key, sealed| {
        let row = storage
            .keys
            .open(table, &key, &SealedRecord::decode(&sealed)?)?;
        rows.push((key, row.expose_for_storage_codec().to_vec()));
        Ok(())
    })?;
    Ok(rows)
}

/// Writes a change into the storage, with rows that are part of it, as the running relay does.
pub(in crate::daemon) fn store(
    storage: &LiveStorage,
    config: &Config,
    plan: &MutationPlan,
    rows: &[RecordWrite],
) -> TestResult {
    let change = PlanProjection {
        plan,
        record_writes: rows,
        bulk_writes: Vec::new(),
    };
    store_all(storage, config, change)
}

/// Writes one of the larger rows into the storage of a relay that does not run.
pub(in crate::daemon) fn store_bulk_row(config: &Config, row: BulkWrite) -> TestResult {
    let storage = Start::new(config)?.open_storage()?;
    let domain = &storage.reconstruction.domain;
    let change = PlanProjection {
        plan: &domain.plan_account_service_checkpoint()?,
        record_writes: &[],
        bulk_writes: vec![row],
    };
    store_all(&storage, config, change)?;
    Ok(storage.owner.shutdown()?)
}

fn store_all(storage: &LiveStorage, config: &Config, change: PlanProjection<'_>) -> TestResult {
    let projected = project_batch(
        startup_transaction_id()?,
        change,
        &storage.reconstruction.index,
        &storage.keys,
        storage.reconstruction.head,
        accounting_ceilings(config),
    )?;
    commit(storage, projected.batch)
}

/// Writes any batch into the storage.
pub(in crate::daemon) fn commit(storage: &LiveStorage, batch: StorageMutationBatch) -> TestResult {
    match storage.owner.port().try_commit(batch)?.wait()? {
        CommitOutcome::Committed(_) => Ok(()),
        CommitOutcome::Rejected(error) => Err(error.into()),
        CommitOutcome::Indeterminate => Err("perhaps not written".into()),
    }
}

/// A row that the relay would never write itself.
pub(in crate::daemon) struct Row {
    pub(in crate::daemon) table: TableId,
    pub(in crate::daemon) key: StoredKey,
    pub(in crate::daemon) kind: u16,
    pub(in crate::daemon) body: Vec<u8>,
}

impl Row {
    /// Writes the row into the storage of a relay that does not run.
    pub(in crate::daemon) fn store(self, config: &Config) -> TestResult {
        let storage = Start::new(config)?.open_storage()?;
        let domain = &storage.reconstruction.domain;
        let plan = domain.plan_account_service_checkpoint()?;
        let value = PersistentRecordValue::new(
            self.table,
            self.kind,
            plan.resulting_revision().get(),
            0,
            None,
            Vec::new(),
            self.body,
        )?;
        let row = RecordWrite::put(self.table, self.key, value.encode()?)?;
        store(&storage, config, &plan, &[row])?;
        Ok(storage.owner.shutdown()?)
    }
}

/// Starts the relay, lets people use it and ends it. Whoever is still connected then leaves a
/// session behind, as after a crash.
pub(in crate::daemon) async fn run<T>(
    config: &Config,
    visit: impl AsyncFnOnce(&mut Visit) -> TestResult<T>,
) -> TestResult<T> {
    let start = Start::new(config)?;
    let built = start.build(start.open_storage()?)?;
    let built = built.map_err(|failure| failure.1)?;
    Box::pin(run_built(config, built, visit)).await
}

/// Does the same with a relay that is built already.
pub(in crate::daemon) async fn run_built<T>(
    config: &Config,
    (mut live, admin_storage): (LiveState, AdminStorage),
    visit: impl AsyncFnOnce(&mut Visit) -> TestResult<T>,
) -> TestResult<T> {
    let (inbox, inbox_receiver) = mpsc::channel(8);
    let (_closes, close_inbox) = connection_close_channel();
    let (lifecycle, lifecycle_receiver) = lifecycle_channel();
    let (admin, admin_inbox) = admin_core_channel();
    live.state.install_admin_inbox(admin_inbox)?;
    let Completions {
        storage,
        storage_reads,
        checkpoints,
        crypto,
    } = live.completions;
    let running = live.state.run(
        inbox_receiver,
        close_inbox,
        lifecycle_receiver,
        storage,
        storage_reads,
        checkpoints,
        crypto,
        CancellationToken::root(),
    );
    let mut visit_of = Visit {
        relay: RelayIdentity {
            network_id: config.network.network_id,
            server_id: config.server.server_id,
        },
        inbox,
        admin,
        audit: admin_storage.audit,
        accounts: AccountClient::of(
            config.network.network_id,
            config.accounts.account_service_public_key.clone(),
        ),
        clients: 0,
    };
    let visited = async {
        let result = visit(&mut visit_of).await;
        let stopped = lifecycle.request(LifecyclePhase::Stop).await;
        (result, stopped.is_ok())
    };
    let (exit, (result, stopped)) = tokio::join!(running, visited);
    let (storage_bridge, crypto_bridge) = live.state.into_bridges();
    let (storage, crypto) = join_bridges(storage_bridge, crypto_bridge).await;
    storage?;
    crypto?;
    live.owner.shutdown()?;
    let result = result?;
    assert!(stopped);
    assert!(matches!(exit, StateCoreExit::Stopped), "{exit:?}");
    Ok(result)
}

/// The running relay.
pub(in crate::daemon) struct Visit {
    relay: RelayIdentity,
    inbox: mpsc::Sender<StateCoreMessage>,
    admin: AdminCorePort,
    audit: AuditAuthority,
    accounts: AccountClient,
    clients: u64,
}

impl Visit {
    /// Writes into the audit log how far a command of an operator has got.
    pub(in crate::daemon) async fn record(
        &mut self,
        command: &str,
        phase: AdminAuditPhase,
    ) -> TestResult {
        let mut command = signed_command(command)?;
        command.tbs.relay = self.relay;
        command.signature = command.tbs.sign(&operator_key())?;
        let now = SystemWallClock.utc_now()?.get();
        let event = self.audit.sign(&command, phase, now)?;
        let stored = self.admin.commit_audit(event.clone()).await;
        stored.map_err(|failure| format!("{failure:?}"))?;
        Ok(self.audit.event_stored(&event)?)
    }

    /// Opens a connection through Tor.
    pub(in crate::daemon) async fn connect(&mut self) -> TestResult<Client> {
        self.clients += 1;
        let generation = ConnectionGeneration::new(self.clients);
        let sink = FrameSink::new(generation, true);
        let (acknowledgement, accepted) = oneshot::channel();
        let opened = StateCoreMessage::Opened {
            generation,
            purpose: ListenerPurpose::ClientOnion,
            source: SourceAddressKey::onion_listener(),
            sink: Arc::clone(&sink) as Arc<dyn ClientSink>,
            acknowledgement,
        };
        self.inbox.send(opened).await.map_err(|_| "it is gone")?;
        accepted.await?;
        Ok(Client {
            inbox: self.inbox.clone(),
            generation,
            sent: 0,
            heard: 0,
            sink,
        })
    }

    /// Enters the chat as a guest and returns the connection with the welcome.
    pub(in crate::daemon) async fn enter(&mut self, nickname: &str) -> TestResult<Client> {
        let mut client = self.connect().await?;
        client.say(&format!("NICK {nickname}")).await?;
        client.say(&format!("USER {nickname} 0 * :A guest")).await?;
        client.hear(" 001 ").await?;
        Ok(client)
    }

    /// Creates an account.
    pub(in crate::daemon) async fn create_account(&mut self, login: &str) -> TestResult<AccountId> {
        let mut client = self.connect().await?;
        client.start_login(LoginMechanism::Create).await?;
        let (asked, registration) = self.accounts.start_creation(login, PASSWORD, None)?;
        let challenge = client.ask(asked).await?;
        let asked = self
            .accounts
            .finish_creation(registration, challenge, ROOT)?;
        match client.ask(asked).await? {
            AccountAnswer::Created(account) => Ok(account),
            _ => Err(format!("{login} was not created").into()),
        }
    }

    /// Logs in with the password.
    pub(in crate::daemon) async fn log_in(&mut self, login: &str) -> TestResult<AccountId> {
        Ok(self.connect_as(login).await?.1)
    }

    /// Enters the chat with an account. The login is the nickname too.
    pub(in crate::daemon) async fn enter_as(&mut self, login: &str) -> TestResult<Client> {
        let mut client = self.connect_as(login).await?.0;
        client.say(&format!("NICK {login}")).await?;
        client.say(&format!("USER {login} 0 * :A member")).await?;
        client
            .say("CAP REQ :agenc.ag/channel-controls standard-replies")
            .await?;
        client.say("CAP END").await?;
        client.hear(" 001 ").await?;
        Ok(client)
    }

    /// Opens a connection and logs in with the password.
    async fn connect_as(&mut self, login: &str) -> TestResult<(Client, AccountId)> {
        let mut client = self.connect().await?;
        client.start_login(LoginMechanism::Password).await?;
        let (asked, proof) = self.accounts.start_login(login, PASSWORD)?;
        let challenge = client.ask(asked).await?;
        let action = LoginAction::OpenSession;
        let asked = self.accounts.finish_login(proof, challenge, action)?;
        match client.ask(asked).await? {
            AccountAnswer::LoggedIn { account, .. } => Ok((client, account)),
            _ => Err(format!("{login} was refused").into()),
        }
    }
}

/// A connection to the running relay.
pub(in crate::daemon) struct Client {
    inbox: mpsc::Sender<StateCoreMessage>,
    generation: ConnectionGeneration,
    sent: u64,
    heard: usize,
    sink: Arc<FrameSink>,
}

impl Client {
    pub(in crate::daemon) async fn say(&mut self, line: &str) -> TestResult {
        self.sent += 1;
        let message = parse_message(FramedLine::new(line)?)?.ok_or("an empty line")?;
        let line = StateCoreMessage::Line {
            generation: self.generation,
            sequence: self.sent,
            message: Box::new(message),
            place: None,
        };
        Ok(self.inbox.send(line).await.map_err(|_| "it is gone")?)
    }

    /// Waits for the next line with this text and skips what comes before it.
    pub(in crate::daemon) async fn hear(&mut self, text: &str) -> TestResult<String> {
        let deadline = tokio::time::Instant::now() + PATIENCE;
        loop {
            let lines = self.sink.lines();
            let mut unheard = lines.iter().enumerate().skip(self.heard);
            if let Some((number, line)) = unheard.find(|(_, line)| line.contains(text)) {
                self.heard = number + 1;
                return Ok(line.clone());
            }
            if self.sink.closed().is_some() || tokio::time::Instant::now() > deadline {
                return Err(format!("no {text:?}: {lines:?}").into());
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    }

    async fn start_login(&mut self, mechanism: LoginMechanism) -> TestResult {
        self.say("CAP LS 302").await?;
        self.say("CAP REQ :sasl").await?;
        self.say(&format!("AUTHENTICATE {}", mechanism.name()))
            .await?;
        self.hear("AUTHENTICATE +").await?;
        Ok(())
    }

    /// Sends a sealed message of a login and opens the answer.
    async fn ask(&mut self, asked: Asked) -> TestResult<AccountAnswer> {
        for chunk in split_payload(&asked.message) {
            self.say(&format!("AUTHENTICATE {}", chunk.as_str()))
                .await?;
        }
        let answer = self.hear("AUTHENTICATE ").await?;
        let (_, payload) = answer.rsplit_once(' ').ok_or("no parameter")?;
        let message = PayloadJoiner::new(MAX_LOGIN_MESSAGE_BYTES).push(payload);
        let message = message.map_err(|_| "not a payload")?;
        asked.open(&message.ok_or("the answer goes on")?)
    }
}
