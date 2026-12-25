#![forbid(unsafe_code)]

//! What a reload can change. The tables of `docs/configuration.md` have a test of their own, which
//! changes one setting after the other. Here is the rest: whole tables of an array that come and
//! go, and the settings of which the document does not give two values.

mod support;

use std::path::PathBuf;

use agenc_relay_config::{
    Config, ConfigDiff, LimitKey, ListenerBind, ListenerPurpose, RateKey, RateSpec, WssPolicy,
};
use agenc_relay_crypto::SealingKey;
use agenc_relay_types::{AdminPermissionSet, OperatorId, ServerId};
use support::{DUAL, PUBLIC, parse};

type TestResult = Result<(), Box<dyn std::error::Error>>;

/// The names of the settings that differ after this edit.
fn changed(active: &Config, edit: impl FnOnce(&mut Config)) -> ConfigDiff {
    let mut candidate = active.clone();
    edit(&mut candidate);
    ConfigDiff::compute(active, &candidate)
}

fn names(keys: &[agenc_relay_config::SchemaKey]) -> Vec<String> {
    keys.iter().map(ToString::to_string).collect()
}

#[test]
fn a_configuration_does_not_differ_from_itself() -> TestResult {
    for text in [PUBLIC, DUAL] {
        let active = parse(text)?;
        let diff = ConfigDiff::compute(&active, &active);
        assert!(diff.is_empty() && diff.raised_limit.is_none());
    }
    Ok(())
}

#[test]
fn every_change_is_named() -> TestResult {
    let active = parse(DUAL)?;
    let other_key = SealingKey::from_bytes([9; 32]).public_key()?;
    let diff = changed(&active, |config| {
        config.privacy.motd_file = Some("/etc/arcd/motd.txt".into());
        config.limits.rates = config
            .limits
            .rates
            .with(RateKey::NewDirect, RateSpec::new(2, 1, 8));
        config.server.memory_budget_bytes += 1;
        config.accounts.account_service_public_key = other_key;
        config.listeners[1].purpose = ListenerPurpose::ClientWss;
        config.listeners[1].bind = ListenerBind::Unix("/run/arcd/other.sock".into());
    });
    assert_eq!(
        names(&diff.restart_only),
        [
            "server.memory_budget_bytes",
            "listeners.endpoint[1].purpose",
            "listeners.endpoint[1].bind",
            "accounts.account_service_public_key",
        ]
    );
    assert_eq!(
        names(&diff.reloadable),
        ["limits.rate.new_direct", "privacy.motd_file"]
    );
    Ok(())
}

#[test]
fn whoever_comes_or_goes_needs_a_restart() -> TestResult {
    let mut active = parse(DUAL)?;
    active.listeners.truncate(2);
    let second_peer = agenc_relay_config::PeerConfig {
        server_id: ServerId::from_bytes([9; 16]),
        ..active.federation.peers[0].clone()
    };
    active.federation.peers.push(second_peer);
    let second_operator = agenc_relay_config::OperatorConfig {
        operator_id: OperatorId::from_bytes([9; 16]),
        ..active.moderation.operators[0].clone()
    };
    active.moderation.operators.push(second_operator);

    // Where one of them stands in the file does not matter.
    let turned = changed(&active, |config| {
        config.listeners.reverse();
        config.federation.peers.reverse();
        config.moderation.operators.reverse();
    });
    assert!(turned.is_empty());

    let without = changed(&active, |config| {
        config.listeners.remove(0);
        config.federation.peers.remove(0);
        config.moderation.operators.remove(0);
    });
    let arrays = [
        "listeners.endpoint",
        "federation.peer",
        "moderation.operator",
    ];
    assert_eq!(names(&without.restart_only), arrays);

    let renamed = changed(&active, |config| {
        config.listeners.remove(0);
        config.listeners.push(active.listeners[0].clone());
        config.federation.peers[1].server_id = ServerId::from_bytes([8; 16]);
        config.moderation.operators[1].operator_id = OperatorId::from_bytes([8; 16]);
    });
    assert_eq!(
        names(&renamed.restart_only),
        [
            "federation.peer[1].server_id",
            "moderation.operator[1].operator_id"
        ]
    );
    Ok(())
}

/// A renewed certificate for the same key is taken over while the relay runs. A certificate next to
/// a file that was a seed before, or the other way around, comes with another key.
#[test]
fn a_certificate_can_change_as_long_as_the_key_stays() -> TestResult {
    let with_certificate = |config: &Config, file: Option<&str>| {
        changed(config, |config| {
            if let Some(files) = config.listeners[0].tls.as_mut() {
                files.certificate_file = file.map(PathBuf::from);
            }
        })
    };
    let certificate = ["listeners.endpoint[0].tls_certificate_file"];
    let (authority, own) = (parse(PUBLIC)?, parse(DUAL)?);
    let renewed = with_certificate(&authority, Some("/etc/arcd/tls/renewed.crt"));
    assert_eq!(names(&renewed.reloadable), certificate);
    assert_eq!(names(&renewed.restart_only), [""; 0]);
    for diff in [
        with_certificate(&authority, None),
        with_certificate(&own, Some("/etc/arcd/tls/new.crt")),
    ] {
        assert_eq!(names(&diff.restart_only), certificate);
        assert_eq!(names(&diff.reloadable), [""; 0]);
    }
    Ok(())
}

#[test]
fn the_first_limit_that_is_higher_is_named() -> TestResult {
    let active = parse(DUAL)?;
    let with = |key: LimitKey, value: u64| {
        changed(&active, |config| {
            config.limits.values = config.limits.values.with(key, value);
        })
    };
    let connections = active.limits.values.get(LimitKey::ClientConnections);
    let raised = with(LimitKey::ClientConnections, connections + 1).raised_limit;
    assert_eq!(names(raised.as_slice()), ["limits.client_connections"]);
    let lowered = with(LimitKey::ClientConnections, connections - 1);
    assert!(lowered.raised_limit.is_none());
    // A running relay does not take these over at all.
    let bytes = active.limits.values.get(LimitKey::FederationOutputBytes);
    let link = with(LimitKey::FederationOutputBytes, bytes + 1);
    assert_eq!(
        names(&link.restart_only),
        ["limits.federation_output_bytes"]
    );
    assert!(link.raised_limit.is_none());
    Ok(())
}

#[test]
fn an_operator_can_lose_a_permission_and_a_page_its_access_at_once() -> TestResult {
    let mut active = parse(DUAL)?;
    active.listeners[0].wss = Some(WssPolicy {
        allowed_origins: Vec::new(),
        allow_missing_origin: true,
    });
    let few = AdminPermissionSet::from_names(["observe"])?;
    let diff = changed(&active, |config| {
        config.moderation.operators[0].permissions = few;
        if let Some(policy) = config.listeners[0].wss.as_mut() {
            policy.allow_missing_origin = false;
        }
    });
    assert_eq!(
        names(&diff.reloadable),
        [
            "listeners.endpoint[0].allow_missing_origin",
            "moderation.operator[0].permissions"
        ]
    );
    assert_eq!(names(&diff.restart_only), [""; 0]);
    Ok(())
}
