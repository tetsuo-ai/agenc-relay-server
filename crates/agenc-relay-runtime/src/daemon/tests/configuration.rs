//! What a start makes of the numbers, names and choices in the configuration.
#![forbid(unsafe_code)]

use std::os::unix::fs::PermissionsExt as _;

use agenc_relay_admin::{OperatorRecord, OperatorRegistry};
use agenc_relay_config::{
    Bound, ConfigError, DirectMessageDefault, FileFault, LIMIT_ROWS, LimitKey, MAX_CONTACTS,
    NodeRole, OperatorConfig, PathResolver, RATE_ROWS, RateSpec, RateTable, RegistrationPolicy,
    SecretSet, ShutdownPhases,
};
use agenc_relay_crypto::CryptoWorkerConfig;
use agenc_relay_domain::{
    DirectMessagePolicy, GuestDirectMessagePolicy, OperationalLimitValues, PresencePolicy,
};
use agenc_relay_types::{AdminPermission, AdminPermissionSet, OperatorId};
use rustix::process::{Resource, Rlimit, getrlimit, setrlimit};

use super::*;
use crate::RuntimeError;
use crate::admission::{BucketKind, RateLimits};
use crate::daemon::open_files::allow_open_files;
use crate::daemon::prepare::{
    account_policy, check_configuration, configured_rates, connection_limits, crypto_workers,
    memory_budget, operational_limits, require_coordinator, runtime_parts,
};
use crate::daemon::recovery::{accounting_ceilings, storage_engine_limits};
use crate::runtime_config::RuntimeConfigParts;
use crate::supervisor::ShutdownPhase;

const COORDINATOR: &str = include_str!("../../../../agenc-relay-config/tests/golden/public.toml");

/// The configuration of a coordinator that sets no limit.
fn config() -> TestResult<Config> {
    Ok(Config::parse_text(
        COORDINATOR,
        &PathResolver::none(),
        ValidationDepth::Document,
    )?)
}

/// What a start and a reload prepare from the configuration and its files.
fn parts(config: &Config) -> Result<RuntimeConfigParts, DaemonError> {
    Ok(runtime_parts(config, &SecretSet::load(config)?)?.0)
}

/// The rate that a bucket has.
fn rate(limits: &RateLimits, kind: BucketKind) -> RateSpec {
    let rate = limits.rate(kind);
    RateSpec::new(rate.refill_tokens(), rate.refill_seconds(), rate.burst())
}

#[test]
fn an_edge_needs_a_coordinator() -> TestResult {
    let mut config = config()?;
    require_coordinator(&config)?;
    config.network.role = NodeRole::Edge;
    assert!(matches!(
        require_coordinator(&config),
        Err(DaemonError::NoCoordinator)
    ));
    config.federation.enabled = true;
    require_coordinator(&config)?;
    config.network.role = NodeRole::Coordinator;
    require_coordinator(&config)?;
    Ok(())
}

/// `arcd check-config` says whether the relay would start.
#[test]
fn a_check_refuses_everything_that_would_stop_a_start() -> TestResult {
    let (relay, other) = (Relay::new()?, Relay::new()?);
    let check = |change: &dyn Fn(&mut Config)| -> TestResult<Result<(), DaemonError>> {
        let mut config = relay.config()?;
        let secrets = SecretSet::load(&config)?;
        change(&mut config);
        Ok(check_configuration(&config, &secrets))
    };
    check(&|_| ())??;
    let no_coordinator = check(&|config| config.network.role = NodeRole::Edge)?;
    assert!(matches!(no_coordinator, Err(DaemonError::NoCoordinator)));
    let no_jobs = check(&|config| {
        let values = config.limits.values.with(LimitKey::ChannelKeyJobs, 1);
        config.limits.values = values.with(LimitKey::OpaqueJobs, 1);
        config.server.crypto_worker_threads = 3;
    })?;
    assert!(matches!(
        no_jobs,
        Err(DaemonError::Runtime(RuntimeError::InvalidValue))
    ));
    // The keys of another relay would fit, but these are the keys of none.
    let damaged = relay.secret_file("damaged.key", &[0; 128])?;
    let mut config = relay.config()?;
    config.accounts.opaque_server_setup_file = Some(damaged.clone());
    let no_keys = check_configuration(&config, &SecretSet::load(&config)?);
    assert!(matches!(
        no_keys,
        Err(DaemonError::File(file, ConfigError::File(FileFault::Damaged))) if file == damaged
    ));
    let no_text = check(&|config| config.privacy.motd_file = Some("/nowhere/motd".into()))?;
    assert!(matches!(no_text, Err(DaemonError::File(_, _))));
    let no_files = check(&|config| config.listeners[0].max_connections = u64::MAX)?;
    assert!(matches!(no_files, Err(DaemonError::OpenFiles { .. })));
    let foreign = other.config()?.storage.backup_trust_manifest_file;
    let no_trust = check(&|config| {
        let manifest = &mut config.storage.backup_trust_manifest_file;
        manifest.clone_from(&foreign);
    })?;
    assert!(matches!(no_trust, Err(DaemonError::UntrustedSigner(_, _))));
    Ok(())
}

/// The database, the log and the links need files as well when every connection is taken.
#[test]
fn a_relay_may_open_a_file_for_each_connection_and_a_thousand_others() -> TestResult {
    let name = "daemon::tests::configuration::a_relay_may_open_a_file_for_each_connection_and_a_thousand_others";
    alone(name, || {
        let files = || getrlimit(Resource::Nofile);
        let Some(most) = files().maximum else {
            // This computer sets no limit that a relay could meet.
            return Ok(());
        };
        let usual = Rlimit {
            current: Some(1_024),
            maximum: Some(most),
        };
        setrlimit(Resource::Nofile, usual)?;
        let mut config = config()?;
        for listener in &mut config.listeners {
            listener.max_connections = 0;
        }
        let full = most.checked_sub(1_024).ok_or("too few files")?;
        config.listeners[0].max_connections = full;
        allow_open_files(&config)?;
        assert_eq!(files().current, Some(most), "it takes all that it may have");

        config.listeners[1].max_connections = 1;
        let (allowed, needed) = match allow_open_files(&config) {
            Err(DaemonError::OpenFiles { allowed, needed }) => (allowed, needed),
            other => return Err(format!("{other:?}").into()),
        };
        assert_eq!((allowed, needed), (most, most + 1));

        config.listeners[1].enabled = false;
        allow_open_files(&config)?;
        Ok(())
    })
}

#[test]
fn the_rates_that_nobody_configures_are_the_built_in_ones() {
    let (configured, built_in) = (RateTable::defaults(), RateLimits::defaults());
    for kind in BucketKind::ALL {
        let rows: Vec<_> = RATE_ROWS
            .iter()
            .filter(|row| row.name == kind.config_name())
            .map(|row| configured.get(row.key))
            .collect();
        assert_eq!(rows, [rate(&built_in, kind)], "{}", kind.config_name());
    }
}

#[test]
fn every_bucket_gets_the_rate_of_its_own_row() -> TestResult {
    let mut config = config()?;
    for (row, seconds) in RATE_ROWS.iter().zip(2_000..) {
        let slow = RateSpec::new(1, seconds, 1);
        config.limits.rates = config.limits.rates.with(row.key, slow);
    }
    let rates = configured_rates(&config)?;
    for kind in BucketKind::ALL {
        let name = kind.config_name();
        let row = RATE_ROWS.iter().find(|row| row.name == name);
        let expected = config.limits.rates.get(row.ok_or(name)?.key);
        assert_eq!(rate(&rates, kind), expected, "{name}");
    }
    Ok(())
}

#[test]
fn whatever_the_configuration_allows_can_be_served() -> TestResult {
    let mut config = config()?;
    for row in &RATE_ROWS {
        config.limits.rates = config.limits.rates.with(row.key, row.hard);
    }
    configured_rates(&config)?;
    config.server.crypto_worker_threads = 1;
    for pick in [|bound: Bound| bound.minimum, |bound: Bound| bound.maximum] {
        for row in &LIMIT_ROWS {
            config.limits.values = config.limits.values.with(row.key, pick(row.bound));
        }
        config.accounts.max_contacts = pick(MAX_CONTACTS);
        operational_limits(&config)?;
        connection_limits(&config)?;
        crypto_workers(&config)?;
    }
    Ok(())
}

#[test]
fn a_connection_has_room_for_its_batches_and_for_control_lines() -> TestResult {
    let mut config = config()?;
    let limits = connection_limits(&config)?;
    assert_eq!(limits.reader.requests(), 32);
    assert_eq!(limits.reader.arena_bytes(), 32_768);
    assert_eq!(limits.queue.total_bytes(), 1_048_576);
    assert_eq!(limits.queue.control_bytes(), 65_536);
    assert_eq!(limits.queue.items(), 4_104);

    let values = config.limits.values;
    config.limits.values = values
        .with(LimitKey::RequestsPerConnection, 64)
        .with(LimitKey::ParsedArenaBytes, 65_536)
        .with(LimitKey::ClientOutputBytes, 2_097_152)
        .with(LimitKey::ClientControlOutputBytes, 131_072)
        .with(LimitKey::ResponseBatchesPerConnection, 8);
    let limits = connection_limits(&config)?;
    assert_eq!(limits.reader.requests(), 64);
    assert_eq!(limits.reader.arena_bytes(), 65_536);
    assert_eq!(limits.queue.total_bytes(), 2_097_152);
    assert_eq!(limits.queue.control_bytes(), 131_072);
    // The room for batches doubles, the room for control lines stays.
    assert_eq!(limits.queue.items(), 8_200);
    Ok(())
}

#[test]
fn every_limit_of_the_domain_comes_from_its_own_key() -> TestResult {
    let mut config = config()?;
    assert_eq!(
        operational_limits(&config)?.values(),
        OperationalLimitValues {
            sessions_per_account: 8,
            channels_per_session: 64,
            members_per_channel: 4_096,
            channels: 100_000,
            invites_per_channel: 256,
            invites_per_principal: 32,
            invites_global: 100_000,
            contacts_per_account: 1_000,
        }
    );
    let values = config.limits.values;
    config.limits.values = values
        .with(LimitKey::SessionsPerAccount, 11)
        .with(LimitKey::ChannelsPerSession, 12)
        .with(LimitKey::MembersPerChannel, 13)
        .with(LimitKey::Channels, 14)
        .with(LimitKey::InvitesPerChannel, 16)
        .with(LimitKey::InvitesPerPrincipal, 15)
        .with(LimitKey::InvitesGlobal, 17);
    config.accounts.max_contacts = 18;
    assert_eq!(
        operational_limits(&config)?.values(),
        OperationalLimitValues {
            sessions_per_account: 11,
            channels_per_session: 12,
            members_per_channel: 13,
            channels: 14,
            invites_per_channel: 16,
            invites_per_principal: 15,
            invites_global: 17,
            contacts_per_account: 18,
        }
    );
    Ok(())
}

#[test]
fn channel_keys_and_logins_have_their_own_number_of_jobs() -> TestResult {
    let mut config = config()?;
    let values = config.limits.values;
    config.limits.values = values
        .with(LimitKey::ChannelKeyJobs, 2)
        .with(LimitKey::OpaqueJobs, 5);
    config.server.crypto_worker_threads = 3;
    assert_eq!(crypto_workers(&config)?, CryptoWorkerConfig::new(2, 5, 3)?);
    // Seven jobs are not enough for eight workers.
    config.server.crypto_worker_threads = 8;
    assert!(matches!(
        crypto_workers(&config),
        Err(DaemonError::Runtime(RuntimeError::InvalidValue))
    ));
    Ok(())
}

#[test]
fn connections_share_the_memory_that_workers_and_storage_leave() -> TestResult {
    let mut config = config()?;
    // 6 GiB and four workers.
    let budget = memory_budget(&config)?;
    assert_eq!(budget.capacity(), 5_217_714_208);
    assert_eq!(budget.available(), budget.capacity());

    config.server.crypto_worker_threads += 1;
    let one_worker = 75_497_472;
    assert_eq!(
        memory_budget(&config)?.capacity(),
        5_217_714_208 - one_worker
    );
    Ok(())
}

#[test]
fn the_storage_gets_the_configured_sizes() -> TestResult {
    let mut config = config()?;
    config.storage.database_max_bytes = 11;
    config.storage.backup_max_bytes = 12;
    config.storage.disk_reserve_bytes = 13;
    config.storage.disk_reserve_percent = 14;
    config.storage.integrity_checkpoint_manifests = 15;
    let engine = storage_engine_limits(&config);
    assert_eq!(engine.database_max_bytes, 11);
    assert_eq!(engine.backup_max_bytes, 12);
    assert_eq!(engine.fixed_reserve_bytes, 13);
    assert_eq!(engine.reserve_percent, 14);
    assert_eq!(engine.integrity_checkpoint_manifests, 15);
    let ceilings = accounting_ceilings(&config);
    assert_eq!(ceilings.database_max_bytes, 11);
    assert_eq!(ceilings.backup_max_bytes, 12);
    Ok(())
}

#[test]
fn new_accounts_start_with_the_configured_choices() -> TestResult {
    let mut config = config()?;
    let accounts = &mut config.accounts;
    accounts.allow_guests = true;
    accounts.registration = RegistrationPolicy::Invite;
    accounts.default_public_presence = true;
    accounts.default_allow_guest_dm = false;
    let policy = account_policy(&config);
    assert!(policy.allow_guests);
    assert_eq!(policy.registration, RegistrationPolicy::Invite);
    assert_eq!(policy.default_presence, PresencePolicy::Public);
    assert_eq!(
        policy.default_guest_direct_messages,
        GuestDirectMessagePolicy::Deny
    );

    let accounts = &mut config.accounts;
    accounts.allow_guests = false;
    accounts.registration = RegistrationPolicy::Closed;
    accounts.default_public_presence = false;
    accounts.default_allow_guest_dm = true;
    let policy = account_policy(&config);
    assert!(!policy.allow_guests);
    assert_eq!(policy.registration, RegistrationPolicy::Closed);
    assert_eq!(policy.default_presence, PresencePolicy::Private);
    assert_eq!(
        policy.default_guest_direct_messages,
        GuestDirectMessagePolicy::Allow
    );

    for (configured, expected) in [
        (DirectMessageDefault::Allow, DirectMessagePolicy::Allow),
        (
            DirectMessageDefault::Contacts,
            DirectMessagePolicy::Contacts,
        ),
        (DirectMessageDefault::Deny, DirectMessagePolicy::Deny),
    ] {
        config.accounts.default_direct_messages = configured;
        assert_eq!(account_policy(&config).default_direct_messages, expected);
    }
    Ok(())
}

#[test]
fn every_phase_of_the_shutdown_has_its_own_time() -> TestResult {
    let relay = Relay::new()?;
    let mut config = relay.config()?;
    config.server.shutdown = ShutdownPhases {
        quiesce_seconds: 1,
        drain_seconds: 2,
        flush_seconds: 3,
        stop_seconds: 4,
    };
    let plan = parts(&config)?.shutdown;
    let seconds = ShutdownPhase::ALL.map(|phase| plan.budget(phase).as_secs());
    assert_eq!(seconds, [1, 2, 3, 4]);
    Ok(())
}

#[test]
fn the_sizes_of_the_storage_can_change_with_a_reload() -> TestResult {
    let relay = Relay::new()?;
    let mut config = relay.config()?;
    config.storage.database_max_bytes = 2 << 30;
    config.storage.backup_max_bytes = 3 << 30;
    config.storage.integrity_checkpoint_manifests = 12_345;
    let limits = parts(&config)?.storage_limits;
    assert_eq!(limits.database_max_bytes(), 2 << 30);
    assert_eq!(limits.backup_max_bytes(), 3 << 30);
    assert_eq!(limits.integrity_checkpoint_manifests(), 12_345);
    Ok(())
}

#[test]
fn a_text_for_clients_that_cannot_be_read_is_named() -> TestResult {
    let relay = Relay::new()?;
    let missing = relay.config_file().with_file_name("missing.txt");
    let mut without_motd = relay.config()?;
    without_motd.privacy.motd_file = Some(missing.clone());
    let mut without_info = relay.config()?;
    without_info.privacy.public_info_file = Some(missing.clone());
    for config in [without_motd, without_info] {
        let refused = parts(&config);
        assert!(matches!(refused, Err(DaemonError::File(path, _)) if path == missing));
    }
    let bad = relay.config_file().with_file_name("bad.txt");
    std::fs::write(&bad, b"one\n\0\n")?;
    std::fs::set_permissions(&bad, std::fs::Permissions::from_mode(0o644))?;
    let mut config = relay.config()?;
    config.privacy.motd_file = Some(bad);
    let Err(DaemonError::File(_, error)) = parts(&config) else {
        return Err("a line that cannot be sent is taken".into());
    };
    assert!(error.to_string().contains("line 2"), "{error}");
    Ok(())
}

#[test]
fn operators_are_known_by_what_the_configuration_says_of_them() -> TestResult {
    let only = |permission| {
        let mut permissions = AdminPermissionSet::EMPTY;
        permissions.insert(permission);
        permissions
    };
    let records = vec![
        OperatorRecord {
            operator_id: OperatorId::from_bytes([1; 16]),
            signing_key_fingerprint: [2; 32],
            tls_spki_sha256: None,
            local_uids: vec![3, 4],
            local_gids: vec![5],
            permissions: only(AdminPermission::Observe),
            enabled: true,
        },
        OperatorRecord {
            operator_id: OperatorId::from_bytes([6; 16]),
            signing_key_fingerprint: [7; 32],
            tls_spki_sha256: Some([8; 32]),
            local_uids: vec![],
            local_gids: vec![],
            permissions: only(AdminPermission::Audit),
            enabled: false,
        },
    ];
    let configured = records.iter().map(|record| OperatorConfig {
        operator_id: record.operator_id,
        signing_key_fingerprint: record.signing_key_fingerprint,
        tls_spki_sha256: record.tls_spki_sha256,
        local_uids: record.local_uids.clone(),
        local_gids: record.local_gids.clone(),
        permissions: record.permissions,
        enabled: record.enabled,
    });
    let relay = Relay::new()?;
    let mut config = relay.config()?;
    config.moderation.operators = configured.collect();
    let known = parts(&config)?.operators;
    assert_eq!(known, OperatorRegistry::from_records(records)?);
    Ok(())
}
