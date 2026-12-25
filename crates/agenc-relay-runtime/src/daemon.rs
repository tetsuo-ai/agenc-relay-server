//! Runs one node: it starts, serves and stops.

mod error;
mod links;
mod live;
pub(crate) mod login_index;
mod maintenance;
mod open_files;
mod owners;
mod prepare;
mod recovery;
mod reload;
mod router;
mod shutdown;
#[cfg(test)]
mod tests;
mod watch;

use std::path::{Path, PathBuf};
use std::time::Duration;

use agenc_relay_admin::RelayIdentity;
use agenc_relay_config::{
    Config, ConfigError, HardeningOutcome, LimitKey, NodeRole, SecretSet, ValidationDepth,
    apply_process_hardening, load_config,
};
use agenc_relay_crypto::OsEntropy;
use tokio::runtime::Builder;
use tokio::sync::{Semaphore, mpsc};

pub use error::{DaemonError, ReconstructionSurface};
pub use prepare::check_configuration;
pub(crate) use prepare::listener_identity;
pub(crate) use recovery::{
    check_audit_log, check_conversations, check_history, storage_engine_limits,
};

use links::FederationSetup;
use live::{AdminStorage, LiveState, StateInputs};
use open_files::allow_open_files;
use owners::{FederationOwner, FederationRoleOwner, Owners, RunningOwners};
use prepare::{require_coordinator, runtime_parts, usize_value};
use recovery::LiveStorage;
use shutdown::{
    RuntimeShutdownHooks, TrackedLogFlush, unwind_live_state_and_log, unwind_live_storage_and_log,
    validate_shutdown_report,
};
use watch::{ShutdownTrigger, ShutdownWaitInputs, wait_for_shutdown};

use crate::RuntimeError;
use crate::admin::{
    AdminOwner, AdminProcessInbox, AdminServices, admin_process_channel, admin_transport_channel,
};
use crate::admission::TransportAdmission;
use crate::budget::MemoryBudget;
use crate::clock::{SystemMonotonicClock, SystemWallClock};
use crate::federation::MAX_FEDERATION_PEERS;
use crate::federation::link::INBOUND_QUEUE_ITEMS;
use crate::federation::owner::LinkOwnerShared;
use crate::listener::{ListenerContext, ListenerSpec, MAX_CLIENT_CONNECTIONS};
use crate::observe::adapter::RuntimeObserver;
use crate::observe::events::{CorrelationSource, Severity};
use crate::observe::health::{Liveness, ReadinessGate, ReadinessStage};
use crate::observe::log::{
    FileLogOwner, LogFilter, LogRetention, log_directory, prepare_log_directory,
};
use crate::observe::metrics::Metrics;
use crate::runtime_config::{
    ConfigRevision, ReloadPort, ReloadPreparationInbox, RuntimeConfigHandle, RuntimeConfigParts,
    RuntimeConfigSnapshot, reload_channel, reload_preparation_channel,
};
use crate::state_core::admin_core_channel;
use crate::state_core::inbox::{CLIENT_EVENT_CAPACITY, StateCoreMessage, connection_close_channel};
use crate::supervisor::{CrashReporter, MAX_TOTAL, exit_process, run_shutdown};
use crate::sync::Arc;
use crate::tls::{HandshakeLimiter, MAX_HANDSHAKES_IN_PROGRESS};

const RUNTIME_THREAD_NAME: &str = "arcd-tokio";
/// The exit status after a committed RESTART: the service manager starts the relay again.
pub const RESTART_EXIT_CODE: u8 = 75;

/// How a run of the daemon ended.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DaemonExit {
    /// A signal, a DIE or the service manager stopped it.
    Stopped,
    /// An operator asked for a restart.
    RestartRequested,
}

/// Runs the node that the configuration describes until something stops it.
pub fn serve(config_path: &Path) -> Result<DaemonExit, DaemonError> {
    let config = load_config(config_path, ValidationDepth::Host)?;
    require_coordinator(&config)?;
    let hardening = harden_process(&config)?;
    let secrets = SecretSet::load(&config)?;
    let (parts, listeners) = runtime_parts(&config, &secrets)?;
    allow_open_files(&config)?;
    let runtime = Builder::new_multi_thread()
        .worker_threads(usize_value(config.server.tokio_worker_threads)?)
        .thread_name(RUNTIME_THREAD_NAME)
        .enable_all()
        .build()
        .map_err(|_| DaemonError::RuntimeStart)?;
    let clock = SystemMonotonicClock::start();
    let correlation = Arc::new(CorrelationSource::from_os_entropy()?);
    CrashReporter::new(
        config.server.server_id,
        Arc::clone(&correlation),
        Arc::new(SystemWallClock),
        |code| exit_process(code),
    )
    .ok_or(DaemonError::Runtime(RuntimeError::InvalidValue))?
    .install();
    let log_directory = log_directory(&config.server.data_dir);
    prepare_log_directory(&log_directory)
        .map_err(|fault| DaemonError::File(log_directory.clone(), fault.into()))?;
    let (log_owner, log) = FileLogOwner::start(
        log_directory,
        LogRetention::hours(config.privacy.log_retention_hours)?,
        LogFilter::new(Severity::Info),
        config.server.server_id,
        Arc::clone(&correlation),
    )
    .map_err(|_| DaemonError::RuntimeStart)?;
    let observer = Arc::new(RuntimeObserver::new(
        config.server.server_id,
        clock,
        correlation,
        log,
        Arc::new(Metrics::new()),
    ));
    observer.process_started();
    if !hardening.secrets_locked {
        observer.hardening_warning();
    }
    let storage = LiveStorage::open(&config, &secrets, clock)?;
    observer.storage_recovered();
    let node = Node {
        config_path: config_path.to_path_buf(),
        config,
        secrets,
        clock,
        observer,
    };
    let result = runtime.block_on(node.run(parts, listeners, storage, log_owner));
    runtime.shutdown_timeout(Duration::ZERO);
    result
}

fn harden_process(config: &Config) -> Result<HardeningOutcome, DaemonError> {
    let outcome = apply_process_hardening(config.server.address_space_bytes());
    if !outcome.dumpable_disabled || !outcome.core_limit_zero {
        return Err(DaemonError::HostControl(ConfigError::HostControl));
    }
    if config.server.require_locked_secrets && !outcome.secrets_locked {
        return Err(DaemonError::UnlockedMemory);
    }
    Ok(outcome)
}

/// What one run of the daemon works with from its start to its end.
struct Node {
    config_path: PathBuf,
    config: Config,
    secrets: SecretSet,
    clock: SystemMonotonicClock,
    observer: Arc<RuntimeObserver>,
}

/// The parts that the state owner, the listeners and the administration share.
struct Shared {
    budget: Arc<MemoryBudget>,
    snapshot: Arc<RuntimeConfigSnapshot>,
    runtime_config: RuntimeConfigHandle,
    admission: Arc<TransportAdmission>,
    readiness: Arc<ReadinessGate>,
    liveness: Arc<Liveness>,
}

/// What the running daemon keeps to serve reloads and administrative orders.
struct Orders {
    /// The state owner stops when nobody can send to it any more, so one sender lives as long as
    /// the daemon runs.
    _inbox: mpsc::Sender<StateCoreMessage>,
    reload: ReloadPort,
    reload_preparation: ReloadPreparationInbox,
    admin_process: AdminProcessInbox,
}

impl Node {
    async fn run(
        self,
        parts: RuntimeConfigParts,
        listeners: Vec<ListenerSpec>,
        storage: LiveStorage,
        log_owner: FileLogOwner,
    ) -> Result<DaemonExit, DaemonError> {
        let deadline = tokio::time::Instant::now() + MAX_TOTAL;
        let prepared = self.prepare(parts, &storage);
        let (shared, federation) = match prepared {
            Ok(prepared) => prepared,
            Err(error) => {
                return Err(unwind_live_storage_and_log(storage, log_owner, deadline, error).await);
            }
        };
        let built = LiveState::build(StateInputs {
            config: &self.config,
            secrets: &self.secrets,
            runtime_config: &shared.snapshot,
            federation: federation.as_ref(),
            storage,
            clock: self.clock,
            liveness: Arc::clone(&shared.liveness),
            observer: Arc::clone(&self.observer),
        });
        let (mut live, admin_storage) = match built {
            Ok(live) => live,
            Err(failure) => {
                let (storage, error) = *failure;
                return Err(unwind_live_storage_and_log(storage, log_owner, deadline, error).await);
            }
        };
        let connected = self.connect(&shared, federation, &mut live, admin_storage, listeners);
        let (owners, mut orders) = match connected {
            Ok(connected) => connected,
            Err(error) => {
                return Err(unwind_live_state_and_log(live, log_owner, deadline, error).await);
            }
        };
        let storage = live.owner.port();
        let mut running = Box::pin(owners.start(live, log_owner, deadline)).await?;
        self.observer.state_core_ready();
        let wait = wait_for_shutdown(ShutdownWaitInputs {
            config_path: &self.config_path,
            runtime_config: &shared.runtime_config,
            reload: &orders.reload,
            reload_preparation: &mut orders.reload_preparation,
            admin_exited: &mut running.admin_exited,
            admin_process: &mut orders.admin_process,
            storage: &storage,
            signals: &mut running.signals,
            maintenance_exited: &mut running.maintenance_exited,
            state_exited: &mut running.state_exited,
            listener_exited: &mut running.listener_exited,
            liveness: shared.liveness,
            monotonic: self.clock,
            observer: Arc::clone(&self.observer),
        })
        .await;
        let RunningOwners {
            owner,
            log_owner,
            mut supervisor,
            control,
            lifecycle,
            admin_lifecycle,
            mut signals,
            mut listener_exited,
            ..
        } = running;
        let log_control = log_owner.control();
        let mut hooks = RuntimeShutdownHooks {
            storage_shutdown: owner.into_shutdown(),
            supervisor: &mut supervisor,
            listeners: &control,
            lifecycle: &lifecycle,
            admin: &admin_lifecycle,
            listener_exited: &mut listener_exited,
            listener_joined: false,
            readiness: shared.readiness,
            observer: self.observer,
            log_control,
            log_shutdown: log_owner.into_shutdown(),
            pending_reload: wait.pending_reload,
            log_flush: TrackedLogFlush::default(),
            stop_failure: None,
        };
        let plan = shared.runtime_config.load().shutdown_plan();
        let report = run_shutdown(plan, &mut hooks, &mut signals).await;
        finish_daemon_run(wait.trigger, validate_shutdown_report(report))
    }

    /// Publishes the first configuration and prepares the part in the federation.
    fn prepare(
        &self,
        parts: RuntimeConfigParts,
        storage: &LiveStorage,
    ) -> Result<(Shared, Option<FederationSetup>), DaemonError> {
        let config = &self.config;
        let readiness = Arc::new(ReadinessGate::new());
        readiness.mark(ReadinessStage::Configuration);
        readiness.mark(ReadinessStage::Keys);
        readiness.mark(ReadinessStage::StorageRecovered);
        let snapshot = Arc::new(RuntimeConfigSnapshot::from_parts(
            ConfigRevision::INITIAL,
            config.clone(),
            parts,
        ));
        let admission = Arc::new(TransportAdmission::new(
            snapshot.rates(),
            config
                .limits
                .values
                .get(LimitKey::DirectConnectionsPerAddress),
            Arc::clone(&storage.budget),
            Box::new(self.clock),
        )?);
        admission.install_observer(Arc::clone(&self.observer));
        let federation =
            FederationSetup::prepare(config, &self.secrets, &storage.seed, Arc::clone(&readiness))?;
        // An edge becomes ready with the link to its coordinator. Every other node has nothing to
        // wait for.
        if federation.is_none() || config.network.role == NodeRole::Coordinator {
            readiness.mark(ReadinessStage::Federation);
        }
        let shared = Shared {
            budget: Arc::clone(&storage.budget),
            runtime_config: RuntimeConfigHandle::new(Arc::clone(&snapshot)),
            snapshot,
            admission,
            readiness,
            liveness: Arc::new(Liveness::new()),
        };
        Ok((shared, federation))
    }

    /// Connects the state owner with the listeners, the administration, the federation links and
    /// the reloads.
    fn connect(
        &self,
        shared: &Shared,
        federation: Option<FederationSetup>,
        live: &mut LiveState,
        admin_storage: AdminStorage,
        listeners: Vec<ListenerSpec>,
    ) -> Result<(Owners, Orders), DaemonError> {
        let config = &self.config;
        let relay = RelayIdentity {
            network_id: config.network.network_id,
            server_id: config.server.server_id,
        };
        let (inbox, inbox_receiver) = mpsc::channel(CLIENT_EVENT_CAPACITY);
        let (connection_closes, connection_close_inbox) = connection_close_channel();
        let (admin_port, admin_inbox) = admin_transport_channel(relay);
        let (admin_core, admin_core_inbox) = admin_core_channel();
        let (reload, reload_inbox) =
            reload_channel(shared.runtime_config.clone(), Arc::clone(&shared.admission));
        let (admin_reload, reload_preparation) = reload_preparation_channel(reload.clone());
        let (admin_process, admin_process_inbox) = admin_process_channel();
        live.state.install_admin_inbox(admin_core_inbox)?;
        live.state.install_reload_inbox(reload_inbox)?;
        live.state.install_client_inputs()?;
        let admin = AdminOwner::new(
            admin_storage.audit,
            AdminServices {
                relay,
                core: admin_core,
                config: shared.runtime_config.clone(),
                reload: admin_reload,
                storage: live.owner.port(),
                backups: admin_storage.backups,
                restored_backup_time: live.owner.recovered_state().restored_backup_time(),
                federation: federation.as_ref().map(|setup| setup.control.clone()),
                process: admin_process,
                readiness: Arc::clone(&shared.readiness),
                liveness: Arc::clone(&shared.liveness),
                observer: Arc::clone(&self.observer),
                budget: Arc::clone(&shared.budget),
                entropy: Box::new(OsEntropy),
                monotonic: Box::new(self.clock),
                wall: Box::new(SystemWallClock),
            },
        );
        let mut federation_accepts = None;
        let federation = match federation {
            None => None,
            Some(setup) => {
                let (inbound, receiver) = mpsc::channel(INBOUND_QUEUE_ITEMS);
                live.state.install_federation_inbox(receiver)?;
                let role = match setup.dial {
                    Some(plan) => FederationRoleOwner::Dial(Box::new(plan)),
                    None => {
                        let (accepts, sockets) = mpsc::channel(MAX_FEDERATION_PEERS);
                        federation_accepts = Some(accepts);
                        FederationRoleOwner::Accept(sockets)
                    }
                };
                Some(FederationOwner {
                    shared: Arc::new(LinkOwnerShared::new(
                        setup.local,
                        setup.peers,
                        inbound,
                        Some(Arc::clone(&self.observer)),
                        config.limits.values.get(LimitKey::FederationOutputBytes),
                        Arc::clone(&shared.budget),
                    )),
                    control: setup.control,
                    role,
                })
            }
        };
        let context = ListenerContext {
            budget: Arc::clone(&shared.budget),
            handshakes: HandshakeLimiter::new(MAX_HANDSHAKES_IN_PROGRESS)?,
            client_slots: Arc::new(Semaphore::new(MAX_CLIENT_CONNECTIONS)),
            admission: shared.admission.clone(),
            observer: self.observer.clone(),
            inbox: inbox.clone(),
            connection_closes,
            admin: Some(admin_port),
            limits: shared.snapshot.connection_limits(),
            runtime_config: Some(shared.runtime_config.clone()),
            federation_accepts,
        };
        let owners = Owners {
            listeners,
            context,
            inbox: inbox_receiver,
            connection_closes: connection_close_inbox,
            admission: Arc::clone(&shared.admission),
            admin,
            admin_inbox,
            federation,
            readiness: Arc::clone(&shared.readiness),
            liveness: Arc::clone(&shared.liveness),
        };
        let orders = Orders {
            _inbox: inbox,
            reload,
            reload_preparation,
            admin_process: admin_process_inbox,
        };
        Ok((owners, orders))
    }
}

/// A failure while the daemon served counts more than one while it stopped.
fn finish_daemon_run(
    trigger: Result<ShutdownTrigger, DaemonError>,
    shutdown: Result<(), DaemonError>,
) -> Result<DaemonExit, DaemonError> {
    let trigger = trigger?;
    shutdown?;
    Ok(match trigger {
        ShutdownTrigger::Signal | ShutdownTrigger::CommittedDie => DaemonExit::Stopped,
        ShutdownTrigger::CommittedRestart => DaemonExit::RestartRequested,
    })
}
