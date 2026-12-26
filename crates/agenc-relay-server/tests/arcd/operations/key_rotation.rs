//! TLS keys and signing keys replaced on a running network.

use std::fs;
use std::path::Path;

use agenc_relay_admin::{AdminReply, RelayIdentity};
use agenc_relay_config::encode_base64url;
use agenc_relay_crypto::{PublicKey, SigningKey};
use agenc_relay_transport::{CLIENT_ALPN, ServerTrust, TlsIdentity, client_config};

use super::restore::{new_key, replace_path, restore_command, write_backup};
use super::{LOGIN, line_value, login_works, printed, refusal, seed_state};
use crate::support::{
    AdminClient, Member, NodeFixture, TestResult, arcd, assert_contains, connect_tls, failure,
    login_session, protected_path_text, provision_account, register_when_available, replace_once,
    run_network, start_node, write_private, write_replace,
};

/// What `arcd` says about a single key.
fn describe_key(path: &Path) -> TestResult<String> {
    printed(arcd().args(["identity", "--key-file"]).arg(path).output()?)
}

/// Lets the trust manifest have a new signing key for backups or for the
/// audit log beside the present one. The node signs with it from its next
/// start.
fn rotate_signing_key(fixture: &NodeFixture, purpose: &str) -> TestResult<[PublicKey; 2]> {
    let setting = format!("{purpose}_signing_private_key_file");
    let old = fixture.configured_public_key(&setting)?;
    let (path, seed) = new_key(fixture, &format!("{purpose}-signing-next.key"))?;
    let manifest = fixture.config_path_value(&format!("{purpose}_trust_manifest_file"))?;
    let keys = format!(
        "{}\n[[key]]\npublic_key = \"{}\"\nnot_before = 0\nnot_after = {}\n",
        fs::read_to_string(&manifest)?,
        line_value(&describe_key(&path)?, "public-key")?,
        i64::MAX,
    );
    write_replace(&manifest, keys.as_bytes())?;
    replace_path(fixture, &setting, &path)?;
    Ok([old, SigningKey::from_seed(&seed).public_key()])
}

/// Whether the node serves a client that knows it by this TLS key.
fn is_known_by(fixture: &NodeFixture, tls_key: [u8; 32]) -> TestResult<bool> {
    let config = client_config(ServerTrust::Key(tls_key), CLIENT_ALPN, None)?;
    Ok(connect_tls(fixture.public_address, &fixture.dns_name, config).is_ok())
}

/// `REHASH` refuses a new TLS key and open connections go on. A restart
/// serves the new key, to clients that know it.
#[test]
fn a_new_tls_key_is_served_after_a_restart() -> TestResult {
    run_network(|network, nodes| {
        let fixture = &network.edge_a;
        let mut open = register_when_available(fixture, "connected")?;
        let (path, _) = new_key::<32>(fixture, "client-tls-next.key")?;
        let identity = describe_key(&path)?;
        replace_path(fixture, "tls_private_key_file", &path)?;
        let old = fixture.tls_key;
        fixture.replace_in_config(
            &format!("dns_tls_spki_sha256 = \"{}\"", encode_base64url(&old)),
            &format!(
                "dns_tls_spki_sha256 = \"{}\"",
                line_value(&identity, "tls-pin")?
            ),
        )?;
        let new = fixture
            .load_config()?
            .network
            .dns
            .and_then(|endpoint| endpoint.tls_spki_sha256)
            .ok_or_else(|| failure("the node announces no TLS key"))?;

        let answer = AdminClient::connect(fixture)?.command("REHASH :new TLS key")?;
        assert_contains(&answer, "FAIL REHASH RESTART_REQUIRED ")?;
        assert!(is_known_by(fixture, old)? && !is_known_by(fixture, new)?);
        open.send_until("PING :still-here", "PONG :still-here")?;
        nodes.stop_member(network, Member::EdgeA, "new TLS key")?;
        nodes.start_member(network, Member::EdgeA)?;
        assert!(!is_known_by(fixture, old)? && is_known_by(fixture, new)?);
        Ok(())
    })
}

/// The operator replaces the two files of a certificate from an authority one after the other.
#[test]
fn a_renewed_certificate_is_served_without_a_restart() -> TestResult {
    let mut node = NodeFixture::standalone()?;
    let test_data = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../test-data/tls");
    let document = |name: &str| fs::read(test_data.join(name));
    let (chain, key) = (document("chain.pem")?, document("key.pem")?);
    let (renewed, renewed_key) = (document("renewed.pem")?, document("renewed-key.pem")?);
    let old = *TlsIdentity::from_documents(&chain, &key)?.key_sha256();
    let new = *TlsIdentity::from_documents(&renewed, &renewed_key)?.key_sha256();
    let chain_file = node.data_dir.join("web.pem");
    let key_file = node.data_dir.join("web.key");
    write_private(&chain_file, &chain)?;
    write_private(&key_file, &key)?;
    let pin = format!(
        "dns_tls_spki_sha256 = \"{}\"\n",
        encode_base64url(&node.tls_key)
    );
    node.replace_in_config(&pin, "")?;
    let own_key = node.config_value("tls_private_key_file")?;
    node.replace_in_config(
        &format!("tls_private_key_file = \"{own_key}\"\n"),
        &format!(
            "tls_private_key_file = \"{}\"\ntls_certificate_file = \"{}\"\n",
            protected_path_text(&key_file)?,
            protected_path_text(&chain_file)?
        ),
    )?;
    node.tls_key = old;

    let mut daemon = start_node(&node)?;
    let mut open = register_when_available(&node, "connected")?;
    let mut operator = AdminClient::connect(&node)?;
    write_replace(&chain_file, &renewed)?;
    let answer = operator.command("REHASH :renewed")?;
    assert_contains(&answer, "FAIL REHASH INVALID_CONFIG ")?;
    assert!(is_known_by(&node, old)?);
    write_replace(&key_file, &renewed_key)?;
    operator.run("REHASH :renewed")?;
    assert!(!is_known_by(&node, old)? && is_known_by(&node, new)?);
    open.send_until("PING :still-here", "PONG :still-here")?;
    daemon.shut_down(&node, "tested")
}

#[test]
fn a_new_federation_signing_key_links_once_the_coordinator_pins_it() -> TestResult {
    run_network(|network, nodes| {
        let account = seed_state(network)?;
        let edge = &network.edge_b;
        let old = edge.configured_public_key("signing_private_key_file")?;
        let (path, seed) = new_key(edge, "federation-signing-next.key")?;
        replace_path(edge, "signing_private_key_file", &path)?;
        let pin = |key: &PublicKey| {
            format!(
                "signing_key_fingerprint = \"{}\"",
                encode_base64url(&key.fingerprint())
            )
        };
        let new = SigningKey::from_seed(&seed).public_key();
        network
            .coordinator
            .replace_in_config(&pin(&old), &pin(&new))?;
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
    let config_path = fixture.config_path.with_file_name(format!("{label}.toml"));
    write_private(&config_path, config.as_bytes())?;
    let (guard, _) = new_key::<32>(fixture, &format!("{label}-guard.key"))?;
    let output = fixture.data_dir.join(format!("{label}-state"));
    let restore = restore_command(fixture, &config_path, backup, &output, &guard)?.output()?;
    printed(restore)
        .map(|_| ())
        .map_err(|error| failure(format!("the {label} backup was refused: {error}")))
}

/// A backup made with the retired key and one the daemon makes with the new
/// key both restore while the manifest lists both keys.
#[test]
fn backups_of_both_signing_keys_restore_after_a_rotation() -> TestResult {
    run_network(|network, nodes| {
        let fixture = &network.edge_b;
        nodes.stop_member(network, Member::EdgeB, "backup key change")?;
        let old = write_backup(fixture, "retired-key.backup")?;
        rotate_signing_key(fixture, "backup")?;
        nodes.start_member(network, Member::EdgeB)?;
        AdminClient::connect(fixture)?.run("BACKUP CREATE :new signing key")?;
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

/// Exports the whole audit log, of which every record has to verify under one
/// of two keys. Returns how many events each key signed.
fn signed_events(fixture: &NodeFixture, [old, new]: &[PublicKey; 2]) -> TestResult<[usize; 2]> {
    let relay = RelayIdentity {
        network_id: fixture.network_id,
        server_id: fixture.server_id,
    };
    let [mut by_old, mut by_new] = [0, 0];
    for reply in AdminClient::connect(fixture)?.run("AUDIT EXPORT 0 4102444800")? {
        match reply {
            AdminReply::Checkpoint(checkpoint) => checkpoint
                .verify(relay, old)
                .or_else(|_| checkpoint.verify(relay, new))?,
            AdminReply::Event(event) if event.verify(relay, old).is_ok() => by_old += 1,
            AdminReply::Event(event) => {
                event.verify(relay, new)?;
                by_new += 1;
            }
            _ => {}
        }
    }
    Ok([by_old, by_new])
}

/// One export carries the events of both audit keys, each signed by the key
/// that was in use.
#[test]
fn an_audit_export_verifies_across_a_signing_key_rotation() -> TestResult {
    run_network(|network, nodes| {
        let fixture = &network.edge_a;
        AdminClient::connect(fixture)?.run("STATS RUNTIME")?;
        let keys = rotate_signing_key(fixture, "audit")?;
        let [before, none] = signed_events(fixture, &keys)?;
        assert!(before > 0 && none == 0);
        nodes.stop_member(network, Member::EdgeA, "audit key change")?;
        nodes.start_member(network, Member::EdgeA)?;
        AdminClient::connect(fixture)?.run("STATS STORAGE")?;
        let [old, new] = signed_events(fixture, &keys)?;
        assert!(old >= before && new > 0, "{old} old, {new} new events");
        Ok(())
    })
}

/// The audit log keeps what the retired key signed. A relay whose manifest
/// lost this key does not start, and names the setting to correct.
#[test]
fn a_retired_audit_key_stays_in_the_trust_manifest() -> TestResult {
    let node = NodeFixture::standalone()?;
    start_node(&node)?.shut_down(&node, "audit key change")?;
    rotate_signing_key(&node, "audit")?;
    let manifest = node.config_path_value("audit_trust_manifest_file")?;
    let both = fs::read_to_string(&manifest)?;
    let (Some((version, _)), Some((_, new))) =
        (both.split_once("[[key]]"), both.rsplit_once("[[key]]"))
    else {
        return Err(failure("the manifest has no keys"));
    };
    write_replace(&manifest, format!("{version}[[key]]{new}").as_bytes())?;
    let output = arcd()
        .args(["serve", "--config"])
        .arg(&node.config_path)
        .output()?;
    let refused = refusal(output, 1)?;
    assert!(refused.contains("audit_trust_manifest_file"), "{refused}");
    write_replace(&manifest, both.as_bytes())?;
    start_node(&node)?.shut_down(&node, "tested")
}

/// Clients seal what they say about passwords to this key. The accounts stay
/// when it is replaced, and people need the new descriptor to log in.
#[test]
fn accounts_outlive_a_new_account_service_key() -> TestResult {
    let mut node = NodeFixture::standalone()?;
    let mut daemon = start_node(&node)?;
    let account = provision_account(&node, LOGIN)?;
    daemon.shut_down(&node, "new account service key")?;

    let (path, _) = new_key::<32>(&node, "account-service-next.key")?;
    replace_path(&node, "account_service_private_key_file", &path)?;
    node.replace_in_config(
        &encode_base64url(node.account_service.as_bytes()),
        line_value(&describe_key(&path)?, "account-service-public-key")?,
    )?;
    let mut daemon = start_node(&node)?;
    assert!(login_session(&node, "outdated", LOGIN, account).is_err());
    node.account_service = node.load_config()?.accounts.account_service_public_key;
    login_session(&node, "current", LOGIN, account)?.quit("tested")?;
    daemon.shut_down(&node, "tested")
}
