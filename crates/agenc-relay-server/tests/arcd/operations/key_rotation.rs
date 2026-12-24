//! Certificates and signing keys replaced on a running network.

use std::fs;
use std::path::Path;

use agenc_relay_admin::{AdminAuditCheckpoint, AdminAuditEvent};
use agenc_relay_config::encode_base64url_32;
use agenc_relay_crypto::{Ed25519PublicKey, Ed25519SecretKey};
use agenc_relay_testkit::TlsFixture;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;

use super::restore::{new_key, replace_path, restore_command, write_backup};
use super::{login_works, seed_state};
use crate::support::{
    AdminClient, Member, NodeFixture, TestResult, TrustPurpose, assert_contains, connect_tls,
    failure, register_when_available, replace_once, run_network, trust_manifest, write_private,
    write_replace,
};

/// Adds `new` beside the signing key in use to a trust manifest, and makes
/// the node sign with it from its next start.
fn rotate_signing_key(
    fixture: &NodeFixture,
    purpose: TrustPurpose,
) -> TestResult<[Ed25519PublicKey; 2]> {
    let (manifest, private_key, name) = match purpose {
        TrustPurpose::Backup => (
            "backup_trust_manifest_file",
            "backup_signing_private_key_file",
            "backup-signing-next.key",
        ),
        TrustPurpose::Audit => (
            "audit_trust_manifest_file",
            "audit_signing_private_key_file",
            "audit-signing-next.key",
        ),
    };
    let old = fixture.configured_public_key(private_key)?;
    let (path, key) = new_key(fixture, name)?;
    let new = Ed25519SecretKey::from_bytes(key).public_key();
    write_replace(
        &fixture.config_path_value(manifest)?,
        trust_manifest(purpose, &[*old.as_bytes(), *new.as_bytes()])?.as_bytes(),
    )?;
    replace_path(fixture, private_key, &path)?;
    Ok([old, new])
}

/// Installs a certificate and its key where the configuration names them.
fn install_certificate(fixture: &NodeFixture, tls: &TlsFixture) -> TestResult {
    let directory = fixture
        .config_path
        .parent()
        .ok_or_else(|| failure("configuration has no directory"))?
        .join("tls");
    write_replace(&directory.join("server.crt"), tls.leaf_certificate_der())?;
    write_replace(
        &directory.join("server.key"),
        tls.leaf_private_key_pkcs8_der(),
    )
}

/// The leaf certificate a new connection to the node is shown.
fn served_leaf(fixture: &NodeFixture) -> TestResult<Vec<u8>> {
    let mut stream = connect_tls(
        fixture.public_address,
        &fixture.dns_name,
        fixture.client_config()?,
    )?;
    while stream.conn.is_handshaking() {
        stream.conn.complete_io(&mut stream.sock)?;
    }
    stream
        .conn
        .peer_certificates()
        .and_then(|chain| chain.first())
        .map(|certificate| certificate.as_ref().to_vec())
        .ok_or_else(|| failure("the node sent no certificate"))
}

/// A renewed certificate for the same key is served after `REHASH` while
/// open connections go on; a new key changes the listener's identity, which
/// `REHASH` refuses and a restart accepts.
#[test]
fn a_certificate_is_renewed_live_and_its_key_replaced_by_a_restart() -> TestResult {
    run_network(|network, nodes| {
        let fixture = &network.edge_a;
        let mut open = register_when_available(fixture, "connected")?;
        let renewed = TlsFixture::reissue_leaf(fixture.client_tls_seed, &fixture.dns_name, 3)?;
        install_certificate(fixture, &renewed)?;
        let reply = AdminClient::connect(fixture)?
            .command_until("REHASH :certificate renewal", "REHASH")?;
        assert_contains(&reply, "NOTE REHASH OK")?;
        assert_eq!(served_leaf(fixture)?, renewed.leaf_certificate_der());
        open.send_until("PING :still-here", "PONG :still-here")?;

        let rotated = TlsFixture::rotate_leaf(fixture.client_tls_seed, &fixture.dns_name, 1)?;
        install_certificate(fixture, &rotated)?;
        let reply =
            AdminClient::connect(fixture)?.command_until("REHASH :new private key", "REHASH")?;
        assert_contains(&reply, "FAIL REHASH")?;
        assert_eq!(served_leaf(fixture)?, renewed.leaf_certificate_der());
        nodes.stop_member(network, Member::EdgeA, "new private key")?;
        nodes.start_member(network, Member::EdgeA)?;
        assert_eq!(served_leaf(fixture)?, rotated.leaf_certificate_der());
        Ok(())
    })
}

#[test]
fn a_new_federation_signing_key_links_once_the_coordinator_pins_it() -> TestResult {
    run_network(|network, nodes| {
        let account = seed_state(network)?;
        let edge = &network.edge_b;
        let old = edge.configured_public_key("signing_private_key_file")?;
        let (path, key) = new_key(edge, "federation-signing-next.key")?;
        replace_path(edge, "signing_private_key_file", &path)?;
        let new = Ed25519SecretKey::from_bytes(key).public_key();
        let pin = |key: Ed25519PublicKey| {
            format!(
                "signing_public_key = \"{}\"",
                encode_base64url_32(key.as_bytes())
            )
        };
        network
            .coordinator
            .replace_in_config(&pin(old), &pin(new))?;
        nodes.stop_member(network, Member::EdgeB, "new federation key")?;
        nodes.stop_member(network, Member::Coordinator, "new peer key")?;
        nodes.start_member(network, Member::Coordinator)?;
        nodes.start_member(network, Member::EdgeB)?;
        login_works(edge, account, "returning")
    })
}

/// Whether a backup restores under the node's current trust manifest. The
/// live directory has moved on since the backup, so a restore over it would
/// be refused as stale; the configuration used here names a state directory
/// that does not exist.
fn restores(fixture: &NodeFixture, backup: &Path, label: &str) -> TestResult {
    let current = fixture.config_value("state_dir")?;
    let mut config = fs::read_to_string(&fixture.config_path)?;
    replace_once(
        &mut config,
        &format!("state_dir = \"{current}\""),
        &format!("state_dir = \"{current}-absent\""),
    )?;
    let config_path = fixture.data_dir.join(format!("{label}.toml"));
    write_private(&config_path, config.as_bytes())?;
    let (guard, _) = new_key(fixture, &format!("{label}-guard.key"))?;
    let output = fixture.data_dir.join(format!("{label}-state"));
    let result = restore_command(fixture, &config_path, backup, &output, &guard)?.output()?;
    if result.status.success() {
        Ok(())
    } else {
        Err(failure(format!(
            "the {label} backup was refused: {}",
            String::from_utf8_lossy(&result.stderr)
        )))
    }
}

/// A backup made with the retired key and one the daemon makes with the new
/// key both restore while the manifest lists both keys.
#[test]
fn backups_of_both_signing_keys_restore_after_a_rotation() -> TestResult {
    run_network(|network, nodes| {
        let fixture = &network.edge_b;
        nodes.stop_member(network, Member::EdgeB, "backup key change")?;
        let old = write_backup(fixture, "retired-key.backup")?;
        rotate_signing_key(fixture, TrustPurpose::Backup)?;
        nodes.start_member(network, Member::EdgeB)?;
        let reply = AdminClient::connect(fixture)?
            .command_until("BACKUP CREATE :new signing key", "BACKUP")?;
        assert_contains(&reply, "NOTE BACKUP OK")?;
        nodes.stop_member(network, Member::EdgeB, "backup verification")?;
        let mut created = Vec::new();
        for entry in fs::read_dir(fixture.config_path_value("backup_dir")?)? {
            let path = entry?.path();
            if path != old {
                created.push(path);
            }
        }
        let [new] = created.as_slice() else {
            return Err(failure(format!("the daemon wrote {created:?}")));
        };
        restores(fixture, &old, "retired")?;
        restores(fixture, new, "current")
    })
}

/// The events of an audit export, whose checkpoints and events must each
/// verify under one of `keys`; returns how many events each key signed.
fn exported_events(
    fixture: &NodeFixture,
    [old, new]: &[Ed25519PublicKey; 2],
) -> TestResult<[usize; 2]> {
    let lines = AdminClient::connect(fixture)?.command_batch("AUDIT EXPORT 0 4102444800")?;
    let operator = fixture.operator_key.public_key();
    let mut signed = [0, 0];
    for line in &lines {
        let mut fields = line
            .split_ascii_whitespace()
            .skip_while(|field| *field != "AUDIT")
            .skip(1);
        let (Some(kind), Some(token)) = (fields.next(), fields.next()) else {
            continue;
        };
        let bytes = || {
            URL_SAFE_NO_PAD
                .decode(token)
                .map_err(|error| failure(format!("audit token {token:?}: {error}")))
        };
        match kind {
            "CHECKPOINT" => {
                let checkpoint = AdminAuditCheckpoint::decode_exact(&bytes()?)?;
                if checkpoint.verify(*old).is_err() {
                    checkpoint.verify(*new)?;
                }
            }
            "EVENT" => {
                let event = AdminAuditEvent::decode_exact(&bytes()?)?;
                let [by_old, by_new] = &mut signed;
                if event.verify(*old, operator).is_ok() {
                    *by_old += 1;
                } else {
                    event.verify(*new, operator)?;
                    *by_new += 1;
                }
            }
            _ => {}
        }
    }
    Ok(signed)
}

/// One export carries the events of both audit keys, each signed by the key
/// that was in use.
#[test]
fn an_audit_export_verifies_across_a_signing_key_rotation() -> TestResult {
    run_network(|network, nodes| {
        let fixture = &network.edge_a;
        AdminClient::connect(fixture)?.command_batch("STATS RUNTIME")?;
        let keys = rotate_signing_key(fixture, TrustPurpose::Audit)?;
        let [before, none] = exported_events(fixture, &keys)?;
        assert!(before > 0 && none == 0);
        nodes.stop_member(network, Member::EdgeA, "audit key change")?;
        nodes.start_member(network, Member::EdgeA)?;
        AdminClient::connect(fixture)?.command_batch("STATS STORAGE")?;
        let [old, new] = exported_events(fixture, &keys)?;
        assert!(old >= before && new > 0, "{old} old, {new} new events");
        Ok(())
    })
}
