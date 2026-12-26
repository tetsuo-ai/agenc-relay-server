//! `arcd identity`: what a relay tells others about itself.

use std::fs;
use std::path::Path;

use agenc_relay_config::encode_base64url;
use agenc_relay_crypto::SigningKey;
use agenc_relay_runtime::offline::{
    check_relay, describe_key_file, describe_relay, initialize_node,
};
use agenc_relay_transport::TlsIdentity;

use crate::support::{
    TestResult, TestRoot, config, edge, edit, file, new_coordinator, refusal, run_database,
};

/// The value behind `name=` in what the command prints.
fn value<'a>(text: &'a str, name: &str) -> TestResult<&'a str> {
    text.lines()
        .find_map(|line| line.strip_prefix(name)?.strip_prefix('='))
        .ok_or_else(|| format!("{name} is missing").into())
}

/// The table that another relay needs.
fn peer_record(text: &str) -> TestResult<&str> {
    let start = text.find("[[federation.peer]]").ok_or("no peer record")?;
    Ok(&text[start..])
}

fn enable_federation(config_file: &Path, peer: &str) -> TestResult {
    let document = fs::read_to_string(config_file)?;
    let (before, after) = document
        .split_once("[federation]\n")
        .ok_or("no federation table")?;
    let after = after.replacen("enabled = false", "enabled = true", 1);
    let document = format!("{before}[federation]\n{after}\n{peer}");
    Ok(fs::write(config_file, document)?)
}

/// Fills in the listener that a new coordinator has as a comment.
fn listen_for_edges(config_file: &Path, address: &str) -> TestResult {
    let document = fs::read_to_string(config_file)?;
    let mut lines = Vec::new();
    let mut in_listener = false;
    for line in document.lines() {
        in_listener |= line == "# [[listeners.endpoint]]";
        match line.strip_prefix("# ").filter(|_| in_listener) {
            Some(setting) => lines.push(setting.replace("<address>:7000", address)),
            None => {
                in_listener = false;
                lines.push(line.to_owned());
            }
        }
    }
    Ok(fs::write(config_file, lines.join("\n"))?)
}

#[test]
fn two_new_relays_connect_with_the_records_that_they_print() -> TestResult {
    let root = TestRoot::create()?;
    let coordinator = new_coordinator(&root, "coordinator")?;
    let request = edge(&root, "edge", &coordinator)?;
    initialize_node(&request)?;
    let edge = request.config_file;
    listen_for_edges(&coordinator, "192.0.2.7:7000")?;
    let edge_text = describe_relay(&edge)?.to_string();
    enable_federation(&coordinator, peer_record(&edge_text)?)?;
    let coordinator_text = describe_relay(&coordinator)?.to_string();
    enable_federation(&edge, peer_record(&coordinator_text)?)?;
    check_relay(&coordinator)?;
    check_relay(&edge)?;

    let (known_edge, known_coordinator) = (config(&coordinator)?, config(&edge)?);
    let [known_edge] = known_edge.federation.peers.as_slice() else {
        return Err("the coordinator has one peer".into());
    };
    let [known_coordinator] = known_coordinator.federation.peers.as_slice() else {
        return Err("the edge has one peer".into());
    };
    for (known, text) in [
        (known_edge, &edge_text),
        (known_coordinator, &coordinator_text),
    ] {
        assert_eq!(known.server_id.to_base64url(), value(text, "server-id")?);
        assert_eq!(
            encode_base64url(&known.tls_spki_sha256),
            value(text, "federation.tls-pin")?
        );
        assert_eq!(
            encode_base64url(&known.signing_key_fingerprint),
            value(text, "federation.signing-key-fingerprint")?
        );
    }
    assert!(known_edge.endpoints.is_empty());
    assert!(coordinator_text.contains("endpoints = [\"tcp:192.0.2.7:7000\"]"));
    Ok(())
}

#[test]
fn a_coordinator_without_a_listener_for_edges_leaves_its_address_open() -> TestResult {
    let root = TestRoot::create()?;
    let config_file = new_coordinator(&root, "relay")?;
    let open = "endpoints = [\"tcp:<address>:<port>\"]";
    let text = describe_relay(&config_file)?.to_string();
    assert!(peer_record(&text)?.contains(open), "{text}");

    listen_for_edges(&config_file, "192.0.2.7:7000")?;
    switch_off(&config_file, "federation")?;
    let text = describe_relay(&config_file)?.to_string();
    assert!(peer_record(&text)?.contains(open), "{text}");
    Ok(())
}

fn switch_off(config_file: &Path, listener: &str) -> TestResult {
    let line = |enabled: bool| format!("name = \"{listener}\"\nenabled = {enabled}");
    edit(config_file, &line(true), &line(false))
}

#[test]
fn the_pins_and_fingerprints_are_those_of_the_key_files() -> TestResult {
    let root = TestRoot::create()?;
    let config_file = new_coordinator(&root, "relay")?;
    let text = describe_relay(&config_file)?.to_string();
    let keys = root.path("relay/data/keys");
    for (name, key) in [
        ("listener.public-tls", "client-tls.key"),
        ("federation", "federation-tls.key"),
    ] {
        let seed: [u8; 32] = fs::read(keys.join(key))?.as_slice().try_into()?;
        let pin = encode_base64url(TlsIdentity::self_signed(&seed)?.key_sha256());
        assert_eq!(value(&text, &format!("{name}.tls-pin"))?, pin);
        assert_eq!(value(&describe_key_file(&keys.join(key))?, "tls-pin")?, pin);
    }
    for name in ["federation", "backup", "audit"] {
        let file = keys.join(format!("{name}-signing.key"));
        let seed: [u8; 64] = fs::read(&file)?.as_slice().try_into()?;
        let key = SigningKey::from_seed(&seed).public_key();
        let fingerprint = encode_base64url(&key.fingerprint());
        let line = format!("signing-key-fingerprint={fingerprint}");
        assert!(text.contains(&format!("\n{name}.{line}\n")), "{name}");
        let public_key = encode_base64url(key.as_bytes());
        assert_eq!(
            describe_key_file(&file)?,
            format!("{line}\npublic-key={public_key}\n")
        );
    }
    // What the configuration has for the operator and for the account service.
    let operator = describe_key_file(&root.path("relay/operator.key"))?;
    let account_service = describe_key_file(&keys.join("account-service.key"))?;
    let config = config(&config_file)?;
    let fingerprint = config.moderation.operators[0].signing_key_fingerprint;
    let public_key = config.accounts.account_service_public_key;
    assert_eq!(
        value(&operator, "signing-key-fingerprint")?,
        encode_base64url(&fingerprint)
    );
    assert_eq!(
        value(&account_service, "account-service-public-key")?,
        encode_base64url(public_key.as_bytes())
    );
    Ok(())
}

#[test]
fn a_running_relay_is_described_like_a_stopped_one() -> TestResult {
    let root = TestRoot::create()?;
    let config_file = new_coordinator(&root, "relay")?;
    let stopped = describe_relay(&config_file)?.to_string();
    let relay = run_database(&config_file)?;
    assert_eq!(describe_relay(&config_file)?.to_string(), stopped);
    relay.shutdown()?;
    Ok(())
}

#[test]
fn a_file_that_holds_no_key_has_no_name() -> TestResult {
    let root = TestRoot::create()?;
    let path = root.path("a.key");
    for (length, mode, reason) in [
        (
            33,
            0o600,
            "a signing key has 64 bytes, and every other key 32",
        ),
        (65, 0o600, "more than 64 bytes"),
        (0, 0o600, "empty"),
        (32, 0o644, "0600"),
    ] {
        file(&path, &vec![7; length], mode)?;
        let message = refusal(describe_key_file(&path))?;
        assert!(message.starts_with("--key-file "), "{message}");
        assert!(message.contains(reason), "{message}");
    }
    Ok(())
}

#[test]
fn a_wrong_announced_pin_is_explained() -> TestResult {
    let root = TestRoot::create()?;
    let config_file = new_coordinator(&root, "relay")?;
    let pin = value(
        &describe_relay(&config_file)?.to_string(),
        "listener.public-tls.tls-pin",
    )?
    .to_owned();
    edit(&config_file, &pin, &encode_base64url(&[9; 32]))?;
    let message = refusal(check_relay(&config_file))?;
    assert!(message.contains("arcd identity"), "{message}");
    // The command that helps still works.
    let text = describe_relay(&config_file)?.to_string();
    assert_eq!(value(&text, "listener.public-tls.tls-pin")?, pin);
    Ok(())
}
