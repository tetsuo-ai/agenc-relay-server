//! The state owner with the threads that work for it.

use agenc_relay_config::{Config, NodeRole, SecretSet};
use agenc_relay_crypto::OsEntropy;
use agenc_relay_storage::StorageOwner;
use tokio::sync::mpsc;

use super::links::FederationSetup;
use super::prepare::crypto_workers;
use super::recovery::LiveStorage;
use super::router::router;
use super::{DaemonError, ReconstructionSurface};
use crate::RuntimeError;
use crate::admin::{AdminBackups, AuditAuthority};
use crate::bridge::crypto::{CryptoBridge, CryptoJobOutput};
use crate::bridge::storage::StorageBridge;
use crate::bridge::{
    CryptoCompletionMessage, StorageCheckpointCompletionMessage, StorageCompletionMessage,
    StorageReadCompletionMessage,
};
use crate::clock::{SystemMonotonicClock, SystemWallClock};
use crate::conversations::KeepLimits;
use crate::federation::coordinator::RestoreContext;
use crate::observe::adapter::RuntimeObserver;
use crate::observe::health::Liveness;
use crate::registration::RegistrationRouter;
use crate::runtime_config::RuntimeConfigSnapshot;
use crate::state_core::history::HistoryState;
use crate::state_core::projector::FederationProjector;
use crate::state_core::{StateCore, StateCoreClocks, StateCoreConfig, StateCoreInputs, whowas};
use crate::sync::Arc;

/// The state owner before it runs, and what its workers send to it.
pub(super) struct LiveState {
    pub(super) owner: StorageOwner,
    pub(super) state: StateCore,
    pub(super) completions: Completions,
}

/// The results of the storage and of the cryptographic workers.
pub(super) struct Completions {
    pub(super) storage: mpsc::Receiver<StorageCompletionMessage>,
    pub(super) storage_reads: mpsc::Receiver<StorageReadCompletionMessage>,
    pub(super) checkpoints: mpsc::Receiver<StorageCheckpointCompletionMessage>,
    pub(super) crypto: mpsc::Receiver<CryptoCompletionMessage<CryptoJobOutput>>,
}

/// What the administration needs of the storage.
pub(super) struct AdminStorage {
    pub(super) audit: AuditAuthority,
    pub(super) backups: AdminBackups,
}

pub(super) struct StateInputs<'a> {
    pub(super) config: &'a Config,
    pub(super) secrets: &'a SecretSet,
    pub(super) runtime_config: &'a RuntimeConfigSnapshot,
    pub(super) federation: Option<&'a FederationSetup>,
    pub(super) storage: LiveStorage,
    pub(super) clock: SystemMonotonicClock,
    pub(super) liveness: Arc<Liveness>,
    pub(super) observer: Arc<RuntimeObserver>,
}

/// The storage has to be closed in order, so a failure gives it back.
pub(super) type StateFailure = Box<(LiveStorage, DaemonError)>;

impl LiveState {
    pub(super) fn build(inputs: StateInputs<'_>) -> Result<(Self, AdminStorage), StateFailure> {
        let StateInputs {
            config,
            secrets,
            runtime_config,
            federation,
            mut storage,
            clock,
            liveness,
            observer,
        } = inputs;
        let parts = Parts::prepare(config, secrets, runtime_config, federation, &mut storage);
        let parts = match parts {
            Ok(parts) => parts,
            Err(error) => return Err(Box::new((storage, error))),
        };
        let admin = AdminStorage {
            audit: storage.audit,
            backups: AdminBackups::new(
                storage.owner.port(),
                config.storage.backup_dir.clone(),
                secrets.backup_signing(),
                secrets.storage_master(),
                secrets.rollback_guard_root(),
                storage.backup_trust,
                config.storage.backup_max_bytes,
            ),
        };
        let state = StateCore::new(StateCoreInputs {
            config: state_config(config, runtime_config),
            reconstruction: storage.reconstruction,
            keys: storage.keys,
            bridge: parts.storage_bridge,
            crypto: parts.crypto_bridge,
            budget: storage.budget,
            liveness,
            clocks: StateCoreClocks {
                monotonic: Box::new(clock),
                wall: Box::new(SystemWallClock),
            },
            entropy: Box::new(OsEntropy),
            router: Box::new(parts.router),
            storage_control: storage.control,
            history: Some(parts.history),
            projector: parts.projector,
            observer: Some(observer),
        });
        let live = Self {
            owner: storage.owner,
            state,
            completions: parts.completions,
        };
        Ok((live, admin))
    }
}

/// Everything of the state owner that can fail.
struct Parts {
    router: RegistrationRouter,
    history: HistoryState,
    projector: Option<FederationProjector>,
    storage_bridge: StorageBridge,
    crypto_bridge: CryptoBridge,
    completions: Completions,
}

impl Parts {
    fn prepare(
        config: &Config,
        secrets: &SecretSet,
        runtime_config: &RuntimeConfigSnapshot,
        federation: Option<&FederationSetup>,
        storage: &mut LiveStorage,
    ) -> Result<Self, DaemonError> {
        let port = storage.owner.port();
        let reconstruction = &mut storage.reconstruction;
        let mut router = router(
            config,
            secrets,
            runtime_config,
            federation,
            &storage.seed,
            &mut reconstruction.account_service,
        )?;
        router.restore_edge(&port, &storage.keys)?;
        let mut history = HistoryState::load(
            config,
            &port,
            &storage.keys,
            &reconstruction.domain,
            &mut reconstruction.index,
            Arc::clone(&storage.budget),
        )
        .map_err(|error| match error {
            // The relay stored no more than fits, so its budget was larger then.
            RuntimeError::LimitExceeded => DaemonError::HistoryMemory,
            error => DaemonError::Reconstruction(ReconstructionSurface::History, error),
        })?;
        let mut projector = coordinator_projector(config, federation);
        if let Some(projector) = projector.as_mut() {
            let context = RestoreContext {
                domain: &reconstruction.domain,
                projector,
                history: Some(&mut history),
            };
            router.restore_coordinator(&port, &storage.keys, context)?;
        }
        reconstruction
            .domain
            .set_operational_limits(runtime_config.operational_limits());
        let (crypto_bridge, crypto) =
            CryptoBridge::start(crypto_workers(config)?).map_err(|_| DaemonError::RuntimeStart)?;
        let (storage_bridge, completed, storage_reads, checkpoints) =
            StorageBridge::start(port).map_err(|_| DaemonError::RuntimeStart)?;
        Ok(Self {
            router,
            history,
            projector,
            storage_bridge,
            crypto_bridge,
            completions: Completions {
                storage: completed,
                storage_reads,
                checkpoints,
                crypto,
            },
        })
    }
}

/// Only a coordinator tells other relays about every change.
fn coordinator_projector(
    config: &Config,
    federation: Option<&FederationSetup>,
) -> Option<FederationProjector> {
    (federation.is_some() && config.network.role == NodeRole::Coordinator)
        .then(|| FederationProjector::new(config.network.network_id, config.server.server_id))
}

fn state_config(config: &Config, runtime_config: &RuntimeConfigSnapshot) -> StateCoreConfig {
    StateCoreConfig {
        server_prefix: config.server.name.as_str().to_owned(),
        rate_limits: runtime_config.rates(),
        ceilings: runtime_config.storage_ceilings(),
        resource_limits: runtime_config.runtime_resource_limits(),
        whowas_records: whowas::records_of(config),
        conversation_limits: KeepLimits::from(config),
        motd: runtime_config.motd_arc(),
        public_info: runtime_config.public_info_arc(),
        secret_lookup_floor_millis: config.privacy.secret_lookup_floor_milliseconds,
    }
}
