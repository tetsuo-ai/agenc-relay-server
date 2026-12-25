//! What the daemon makes of its configuration and files before it serves.
//!
//! A start and a reload prepare the same parts in the same way. Nothing here opens the storage or
//! binds a socket, so a check of the configuration does the same.

use std::collections::BTreeMap;
use std::path::Path;
use std::time::Duration;

use agenc_relay_admin::{OperatorRecord, OperatorRegistry};
use agenc_relay_auth::OpaqueServer;
use agenc_relay_config::{
    Config, DirectMessageDefault, FileFault, LimitKey, ListenerBind, ListenerConfig, ListenerName,
    NodeRole, RATE_ROWS, SecretSet, TlsPrivateKey, TrustedKey, load_audit_trust_manifest,
    load_backup_trust_manifest, load_public_text, memory_pool, read_protected_bytes,
};
use agenc_relay_crypto::{CryptoWorkerConfig, Sha256Stream};
use agenc_relay_domain::{
    DirectMessagePolicy, GuestDirectMessagePolicy, OperationalLimitValues, OperationalLimits,
    PresencePolicy,
};
use agenc_relay_storage::StorageRuntimeLimits;
use agenc_relay_transport::{MAX_TLS_DOCUMENT_BYTES, TlsConfigError, TlsIdentity, server_config};
use agenc_relay_types::WallClock as _;
use rustls::ServerConfig;

use super::open_files::allow_open_files;
use super::{DaemonError, harden_process};
use crate::RuntimeError;
use crate::admission::{BucketKind, BucketRate, RateLimits};
use crate::budget::MemoryBudget;
use crate::clock::SystemWallClock;
use crate::connection::{
    CONTROL_ITEM_SLOTS, ConnectionLimits, MAX_DEMAND_FRAMES, QueueLimits, ReaderLimits,
};
use crate::listener::{ListenerSource, ListenerSpec, LocalAdminAdmission};
use crate::observe::log::{check_log_directory, log_directory};
use crate::purpose::{ListenerPurpose, alpn};
use crate::runtime_config::{AccountRuntimePolicy, RuntimeConfigParts};
use crate::supervisor::ShutdownPlan;
use crate::sync::Arc;

/// Checks everything that a start prepares, without opening the storage or a socket.
pub fn check_configuration(config: &Config, secrets: &SecretSet) -> Result<(), DaemonError> {
    require_coordinator(config)?;
    harden_process(config)?;
    crypto_workers(config)?;
    runtime_parts(config, secrets)?;
    if config.network.role == NodeRole::Coordinator {
        opaque_server(config, secrets)?;
    }
    allow_open_files(config)?;
    check_log_directory(&log_directory(&config.server.data_dir))
        .map_err(|(directory, fault)| DaemonError::File(directory, fault.into()))?;
    require_trusted_signers(config, secrets)
}

/// The configuration of a new edge names no coordinator yet. It can be read, but not served.
pub(super) fn require_coordinator(config: &Config) -> Result<(), DaemonError> {
    if config.network.role == NodeRole::Edge && !config.federation.enabled {
        return Err(DaemonError::NoCoordinator);
    }
    Ok(())
}

/// Reads the keys with which the coordinator checks passwords.
pub(super) fn opaque_server(
    config: &Config,
    secrets: &SecretSet,
) -> Result<OpaqueServer, DaemonError> {
    let keys = secrets.opaque_server_setup();
    let (Some(file), Some(keys)) = (&config.accounts.opaque_server_setup_file, keys) else {
        return Err(DaemonError::MissingKey("accounts.opaque_server_setup_file"));
    };
    OpaqueServer::from_bytes(keys)
        .map_err(|_| DaemonError::File(file.clone(), FileFault::Damaged.into()))
}

/// Requires that the trust manifests of the relay accept what it signs today. Otherwise no backup
/// of it could be restored, and its next start would refuse the audit log.
pub(super) fn require_trusted_signers(
    config: &Config,
    secrets: &SecretSet,
) -> Result<(), DaemonError> {
    let now = SystemWallClock
        .utc_now()
        .map_err(|_| DaemonError::Runtime(RuntimeError::InvalidValue))?
        .get();
    let backup = &config.storage.backup_trust_manifest_file;
    let audit = &config.moderation.audit_trust_manifest_file;
    for (setting, signer, manifest, trusted) in [
        (
            "storage.backup_signing_private_key_file",
            secrets.backup_signing(),
            backup,
            load_backup_trust_manifest(backup),
        ),
        (
            "moderation.audit_signing_private_key_file",
            secrets.audit_signing(),
            audit,
            load_audit_trust_manifest(audit),
        ),
    ] {
        let trusted = trusted.map_err(|error| DaemonError::File(manifest.clone(), error))?;
        let signer = signer.public_key().fingerprint();
        let counts = |key: &TrustedKey| {
            key.public_key.fingerprint() == signer && (key.not_before..key.not_after).contains(&now)
        };
        if !trusted.iter().any(counts) {
            return Err(DaemonError::UntrustedSigner(setting, manifest.clone()));
        }
    }
    Ok(())
}

/// Prepares the parts of a configuration that can change while the daemon runs, and the listeners
/// that a start opens.
pub(super) fn runtime_parts(
    config: &Config,
    secrets: &SecretSet,
) -> Result<(RuntimeConfigParts, Vec<ListenerSpec>), DaemonError> {
    let listeners = Listeners::prepare(config, secrets)?;
    let public_text = |path: Option<&Path>| {
        path.map(|path| {
            load_public_text(path)
                .map(Arc::from)
                .map_err(|error| DaemonError::File(path.to_path_buf(), error))
        })
        .transpose()
    };
    let parts = RuntimeConfigParts {
        tls_endpoints: listeners.tls,
        certificates: listeners.certificates,
        restart_digest: restart_digest(config, secrets)?,
        motd: public_text(config.privacy.motd_file.as_deref())?,
        public_info: public_text(config.privacy.public_info_file.as_deref())?,
        display_name: Arc::from(config.network.display_name.as_str()),
        operators: operator_registry(config)?,
        account_policy: account_policy(config),
        rates: configured_rates(config)?,
        operational_limits: operational_limits(config)?,
        connection_limits: connection_limits(config)?,
        storage_limits: StorageRuntimeLimits::new(
            config.storage.database_max_bytes,
            config.storage.backup_max_bytes,
            config.storage.integrity_checkpoint_manifests,
        )?,
        shutdown: shutdown_plan(config)?,
    };
    Ok((parts, listeners.specs))
}

/// The enabled listeners with what they present to their peers.
#[derive(Default)]
struct Listeners {
    specs: Vec<ListenerSpec>,
    tls: BTreeMap<ListenerName, Arc<ServerConfig>>,
    certificates: BTreeMap<ListenerName, [u8; 32]>,
}

impl Listeners {
    fn prepare(config: &Config, secrets: &SecretSet) -> Result<Self, DaemonError> {
        let mut listeners = Self::default();
        for listener in config.listeners.iter().filter(|listener| listener.enabled) {
            let tls = match alpn(listener.purpose) {
                Some(alpn) => Some(listeners.endpoint(config, secrets, listener, alpn)?),
                None => None,
            };
            let local_admin = listener.local_admin.as_ref().map(|policy| {
                LocalAdminAdmission::new(policy.allowed_uids.clone(), policy.allowed_gids.clone())
            });
            listeners.specs.push(ListenerSpec {
                name: listener.name.clone(),
                purpose: listener.purpose,
                source: match &listener.bind {
                    ListenerBind::Socket(address) => ListenerSource::Tcp(*address),
                    ListenerBind::Unix(path) => ListenerSource::Unix(path.clone()),
                },
                max_connections: usize_value(listener.max_connections)?,
                tls,
                local_admin: local_admin.transpose()?,
            });
        }
        Ok(listeners)
    }

    /// Makes the TLS configuration of a listener: its key, which has to be the one that the relay
    /// announces, and whom it lets in.
    fn endpoint(
        &mut self,
        config: &Config,
        secrets: &SecretSet,
        listener: &ListenerConfig,
        alpn: &[u8],
    ) -> Result<Arc<ServerConfig>, DaemonError> {
        let refused = |error| DaemonError::Tls(listener.name.as_str().to_owned(), error);
        let (identity, certificate) = listener_identity(secrets, listener)?;
        config.check_announced_key(listener, identity.key_sha256())?;
        let endpoint =
            server_config(identity, alpn, known_clients(config, listener)).map_err(refused)?;
        self.tls
            .insert(listener.name.clone(), Arc::clone(&endpoint));
        if let Some(certificate) = certificate {
            self.certificates.insert(listener.name.clone(), certificate);
        }
        Ok(endpoint)
    }
}

/// The key of a TLS listener with its certificate. An authority issued the certificate if the
/// configuration names a file for it, and then a digest of the two documents comes with it.
/// Otherwise the relay makes the certificate from the key.
pub(crate) fn listener_identity(
    secrets: &SecretSet,
    listener: &ListenerConfig,
) -> Result<(TlsIdentity, Option<[u8; 32]>), DaemonError> {
    let refused = |error| DaemonError::Tls(listener.name.as_str().to_owned(), error);
    let self_signed = |seed: &[u8; 32]| {
        TlsIdentity::self_signed(seed)
            .map(|identity| (identity, None))
            .map_err(refused)
    };
    if listener.purpose == ListenerPurpose::Federation {
        let seed = secrets
            .federation_tls()
            .ok_or(DaemonError::MissingKey("federation.tls_private_key_file"))?;
        return self_signed(seed);
    }
    let private_key = secrets
        .listener_tls(&listener.name)
        .ok_or(DaemonError::MissingKey("tls_private_key_file"))?;
    let private_key = match private_key {
        TlsPrivateKey::Seed(seed) => return self_signed(seed),
        TlsPrivateKey::Document(document) => document,
    };
    let path = listener
        .tls
        .as_ref()
        .and_then(|files| files.certificate_file.as_deref())
        .ok_or_else(|| refused(TlsConfigError::InvalidCertificate))?;
    let maximum = u64::try_from(MAX_TLS_DOCUMENT_BYTES).map_err(|_| RuntimeError::Overflow)?;
    let certificates = read_protected_bytes(path, maximum)
        .map_err(|error| DaemonError::File(path.to_path_buf(), error))?;
    let mut digest = Sha256Stream::new();
    digest.update(&certificates);
    digest.update(private_key);
    let identity = TlsIdentity::from_documents(&certificates, private_key).map_err(refused)?;
    Ok((identity, Some(*digest.finish().as_bytes())))
}

/// The TLS keys of those that may connect to a listener. Everybody may connect to those for
/// clients.
fn known_clients(config: &Config, listener: &ListenerConfig) -> Option<Vec<[u8; 32]>> {
    match listener.purpose {
        ListenerPurpose::Federation => Some(
            config
                .federation
                .peers
                .iter()
                .filter(|peer| peer.enabled)
                .map(|peer| peer.tls_spki_sha256)
                .collect(),
        ),
        ListenerPurpose::AdminTls => Some(
            config
                .moderation
                .operators
                .iter()
                .filter(|operator| operator.enabled)
                .filter_map(|operator| operator.tls_spki_sha256)
                .collect(),
        ),
        ListenerPurpose::ClientTls
        | ListenerPurpose::ClientWss
        | ListenerPurpose::ClientOnion
        | ListenerPurpose::AdminLocal => None,
    }
}

/// A digest over the files that only a restart reads again: secrets and trust manifests.
fn restart_digest(config: &Config, secrets: &SecretSet) -> Result<[u8; 32], DaemonError> {
    let backup = &config.storage.backup_trust_manifest_file;
    let audit = &config.moderation.audit_trust_manifest_file;
    let mut digest = Sha256Stream::new();
    digest.update(&secrets.digest());
    for (path, keys) in [
        (backup, load_backup_trust_manifest(backup)),
        (audit, load_audit_trust_manifest(audit)),
    ] {
        let keys = keys.map_err(|error| DaemonError::File(path.clone(), error))?;
        digest.update(&keys.len().to_be_bytes());
        for key in keys {
            digest.update(&key.public_key.fingerprint());
            digest.update(&key.not_before.to_be_bytes());
            digest.update(&key.not_after.to_be_bytes());
        }
    }
    Ok(*digest.finish().as_bytes())
}

fn operator_registry(config: &Config) -> Result<OperatorRegistry, DaemonError> {
    let records = config
        .moderation
        .operators
        .iter()
        .map(|operator| OperatorRecord {
            operator_id: operator.operator_id,
            signing_key_fingerprint: operator.signing_key_fingerprint,
            tls_spki_sha256: operator.tls_spki_sha256,
            local_uids: operator.local_uids.clone(),
            local_gids: operator.local_gids.clone(),
            permissions: operator.permissions,
            enabled: operator.enabled,
        });
    OperatorRegistry::from_records(records.collect())
        .map_err(|_| DaemonError::Runtime(RuntimeError::InvalidValue))
}

pub(super) const fn account_policy(config: &Config) -> AccountRuntimePolicy {
    let accounts = &config.accounts;
    AccountRuntimePolicy {
        allow_guests: accounts.allow_guests,
        registration: accounts.registration,
        default_presence: if accounts.default_public_presence {
            PresencePolicy::Public
        } else {
            PresencePolicy::Private
        },
        default_guest_direct_messages: if accounts.default_allow_guest_dm {
            GuestDirectMessagePolicy::Allow
        } else {
            GuestDirectMessagePolicy::Deny
        },
        default_direct_messages: match accounts.default_direct_messages {
            DirectMessageDefault::Allow => DirectMessagePolicy::Allow,
            DirectMessageDefault::Contacts => DirectMessagePolicy::Contacts,
            DirectMessageDefault::Deny => DirectMessagePolicy::Deny,
        },
    }
}

/// The memory that connections, requests and answers share.
pub(crate) fn memory_budget(config: &Config) -> Result<Arc<MemoryBudget>, DaemonError> {
    let server = &config.server;
    let pool = memory_pool(server.memory_budget_bytes, server.crypto_worker_threads)
        .map_err(|_| RuntimeError::InvalidValue)?;
    Ok(Arc::new(MemoryBudget::new(pool)))
}

pub(super) fn crypto_workers(config: &Config) -> Result<CryptoWorkerConfig, DaemonError> {
    CryptoWorkerConfig::new(
        limit_usize(config, LimitKey::ChannelKeyJobs)?,
        limit_usize(config, LimitKey::OpaqueJobs)?,
        usize_value(config.server.crypto_worker_threads)?,
    )
    .map_err(|_| DaemonError::Runtime(RuntimeError::InvalidValue))
}

pub(super) fn configured_rates(config: &Config) -> Result<RateLimits, DaemonError> {
    let mut limits = RateLimits::defaults();
    for kind in BucketKind::ALL {
        let row = RATE_ROWS
            .iter()
            .find(|row| row.name == kind.config_name())
            .ok_or(RuntimeError::InvalidValue)?;
        let spec = config.limits.rates.get(row.key);
        limits.set(
            kind,
            BucketRate::new(spec.refill_tokens, spec.refill_seconds, spec.burst)?,
        )?;
    }
    Ok(limits)
}

pub(super) fn connection_limits(config: &Config) -> Result<ConnectionLimits, DaemonError> {
    let batches = limit_usize(config, LimitKey::ResponseBatchesPerConnection)?;
    let items = batches
        .checked_mul(MAX_DEMAND_FRAMES)
        .and_then(|items| items.checked_add(CONTROL_ITEM_SLOTS))
        .ok_or(RuntimeError::Overflow)?;
    Ok(ConnectionLimits {
        reader: ReaderLimits::new(
            limit_usize(config, LimitKey::RequestsPerConnection)?,
            limit_usize(config, LimitKey::ParsedArenaBytes)?,
        )?,
        queue: QueueLimits::new(
            limit_usize(config, LimitKey::ClientOutputBytes)?,
            limit_usize(config, LimitKey::ClientControlOutputBytes)?,
            items,
        )?,
    })
}

pub(super) fn operational_limits(config: &Config) -> Result<OperationalLimits, DaemonError> {
    OperationalLimits::new(OperationalLimitValues {
        sessions_per_account: limit_usize(config, LimitKey::SessionsPerAccount)?,
        channels_per_session: limit_usize(config, LimitKey::ChannelsPerSession)?,
        members_per_channel: limit_usize(config, LimitKey::MembersPerChannel)?,
        channels: limit_usize(config, LimitKey::Channels)?,
        invites_per_channel: limit_usize(config, LimitKey::InvitesPerChannel)?,
        invites_per_principal: limit_usize(config, LimitKey::InvitesPerPrincipal)?,
        invites_global: limit_usize(config, LimitKey::InvitesGlobal)?,
        contacts_per_account: usize_value(config.accounts.max_contacts)?,
    })
    .map_err(|_| DaemonError::Runtime(RuntimeError::InvalidValue))
}

fn shutdown_plan(config: &Config) -> Result<ShutdownPlan, DaemonError> {
    let phases = config.server.shutdown;
    Ok(ShutdownPlan::new(
        Duration::from_secs(phases.quiesce_seconds),
        Duration::from_secs(phases.drain_seconds),
        Duration::from_secs(phases.flush_seconds),
        Duration::from_secs(phases.stop_seconds),
    )?)
}

fn limit_usize(config: &Config, key: LimitKey) -> Result<usize, DaemonError> {
    usize_value(config.limits.values.get(key))
}

pub(super) fn usize_value(value: u64) -> Result<usize, DaemonError> {
    usize::try_from(value).map_err(|_| DaemonError::Runtime(RuntimeError::Overflow))
}
