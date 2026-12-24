//! Backups restored into a new state directory, and the older database a
//! node refuses.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use agenc_relay_crypto::{Ed25519SecretKey, OsEntropy};
use agenc_relay_storage::BackupDestination;

use super::{CHANNEL, login_and_read_topic, login_works, seed_state};
use crate::support::{
    AdminClient, ArcClient, Member, Network, NodeDatabase, NodeFixture, Registration,
    RunningNetwork, TestResult, account_session, arcd, assert_contains, failure,
    protected_path_text, register_when_available, run_network, start_node, stderr_text,
    write_private,
};

/// What a restore changes besides the state directory and the rollback
/// guard.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum RestoreKind {
    /// The backup replaces the current state directory.
    Replace,
    /// The current state directory is gone, and with it the guard that
    /// witnesses how recent the backup is.
    Disaster,
    /// The restored rows are sealed under a new master key.
    Rekey,
}

/// What `arcd storage restore` reported.
pub(super) struct Restored {
    /// The new recovery epoch the node's peers must pin.
    pub(super) epoch: String,
    /// The source and the current state generation.
    generation: String,
}

/// Writes a signed backup of a stopped node.
pub(super) fn write_backup(fixture: &NodeFixture, name: &str) -> TestResult<PathBuf> {
    let directory = fixture.config_path_value("backup_dir")?;
    let database = NodeDatabase::open(fixture)?;
    let mut backup_id = [0_u8; 16];
    OsEntropy::fill(&mut backup_id)?;
    database
        .owner
        .port()
        .try_backup(
            BackupDestination::new(&directory, name)?,
            Ed25519SecretKey::from_bytes(
                fixture.configured_key("backup_signing_private_key_file")?,
            ),
            SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs(),
            backup_id,
        )?
        .wait()?;
    database.close()?;
    Ok(directory.join(name))
}

/// Writes a new random key beside the node's keys.
pub(super) fn new_key(fixture: &NodeFixture, name: &str) -> TestResult<(PathBuf, [u8; 32])> {
    let path = fixture.data_dir.join("keys").join(name);
    let mut key = [0_u8; 32];
    OsEntropy::fill(&mut key)?;
    write_private(&path, &key)?;
    Ok((path, key))
}

/// Points one configured path at `new`.
pub(super) fn replace_path(fixture: &NodeFixture, key: &str, new: &Path) -> TestResult {
    let old = fixture.config_value(key)?;
    fixture.replace_in_config(
        &format!("{key} = \"{old}\"\n"),
        &format!("{key} = \"{}\"\n", protected_path_text(new)?),
    )
}

/// `arcd storage restore` of `backup` into `output`, with the keys the
/// configuration names as the source keys.
pub(super) fn restore_command(
    fixture: &NodeFixture,
    config: &Path,
    backup: &Path,
    output: &Path,
    guard: &Path,
) -> TestResult<Command> {
    let mut command = arcd();
    command
        .args(["storage", "restore", "--declare-recovery-epoch", "--config"])
        .arg(config)
        .arg("--backup")
        .arg(backup)
        .arg("--source-master-key-file")
        .arg(fixture.config_path_value("master_key_file")?)
        .arg("--source-rollback-guard-key-file")
        .arg(fixture.config_path_value("rollback_guard_key_file")?)
        .arg("--output-state-directory")
        .arg(output)
        .arg("--target-rollback-guard-key-file")
        .arg(guard);
    Ok(command)
}

/// Restores a stopped node from `backup` and points its configuration at
/// the restored directory and keys. Every restore begins a new incarnation.
pub(super) fn restore_node(
    fixture: &NodeFixture,
    backup: &Path,
    kind: RestoreKind,
) -> TestResult<Restored> {
    let (guard, _) = new_key(fixture, "restored-guard.key")?;
    let output = fixture.data_dir.join("restored-state");
    let mut command = restore_command(fixture, &fixture.config_path, backup, &output, &guard)?;
    let mut paths = vec![("state_dir", output), ("rollback_guard_key_file", guard)];
    match kind {
        RestoreKind::Replace => {}
        RestoreKind::Disaster => fs::remove_dir_all(fixture.config_path_value("state_dir")?)?,
        RestoreKind::Rekey => {
            let (master, _) = new_key(fixture, "restored-master.key")?;
            command.arg("--target-master-key-file").arg(&master);
            paths.push(("master_key_file", master));
        }
    }
    let result = command.output()?;
    if !result.status.success() {
        return Err(failure(format!(
            "storage restore failed: {}",
            String::from_utf8_lossy(&result.stderr)
        )));
    }
    let receipt = String::from_utf8(result.stdout)?;
    let reported = |name: &str| {
        receipt
            .lines()
            .find_map(|line| line.strip_prefix(name))
            .ok_or_else(|| failure(format!("restore did not report {name:?}: {receipt}")))
    };
    let changed = |name: &str| {
        reported(name)?
            .split_once(" -> ")
            .filter(|(from, to)| from != to)
            .map(|(_, to)| to.trim().to_owned())
            .ok_or_else(|| failure(format!("restore kept its {name:?}: {receipt}")))
    };
    changed("server incarnation changed: ")?;
    let restored = Restored {
        epoch: changed("recovery epoch changed: ")?,
        generation: reported("state generation: ")?.to_owned(),
    };
    for (key, path) in paths {
        replace_path(fixture, key, &path)?;
    }
    Ok(restored)
}

/// Pins edge B's new recovery epoch on the coordinator, restarts the
/// coordinator, and starts edge B again.
fn return_edge_b(network: &Network, nodes: &mut RunningNetwork, epoch: &str) -> TestResult {
    network
        .coordinator
        .repin_peer_epoch(network.edge_b.server_id, epoch)?;
    nodes.stop_member(network, Member::Coordinator, "peer epoch changed")?;
    nodes.start_member(network, Member::Coordinator)?;
    nodes.start_member(network, Member::EdgeB)
}

/// The coordinator's accounts and channels come back under a new recovery
/// epoch, which both edges pin before they link again.
fn restore_the_coordinator(kind: RestoreKind) -> TestResult {
    run_network(|network, nodes| {
        let account = seed_state(network)?;
        nodes.stop_member(network, Member::Coordinator, "coordinator restore")?;
        let backup = write_backup(&network.coordinator, "coordinator.backup")?;
        let restored = restore_node(&network.coordinator, &backup, kind)?;
        assert_eq!(
            restored.generation.contains("current=unknown"),
            kind == RestoreKind::Disaster,
            "{}",
            restored.generation
        );
        network.repin_coordinator_epoch(&restored.epoch)?;
        nodes.restart_all(network)?;
        login_and_read_topic(&network.edge_b, account, "returning")?.quit("checked")?;
        account_session(&network.edge_a, "newcomer", "account-after-restore")?
            .0
            .quit("checked")
    })
}

#[test]
fn a_restored_coordinator_serves_its_accounts_and_channels() -> TestResult {
    restore_the_coordinator(RestoreKind::Replace)
}

#[test]
fn a_coordinator_is_restored_without_its_state_directory() -> TestResult {
    restore_the_coordinator(RestoreKind::Disaster)
}

#[test]
fn an_edge_is_restored_under_a_new_master_key() -> TestResult {
    run_network(|network, nodes| {
        let account = seed_state(network)?;
        nodes.stop_member(network, Member::EdgeB, "master key change")?;
        let backup = write_backup(&network.edge_b, "edge.backup")?;
        let restored = restore_node(&network.edge_b, &backup, RestoreKind::Rekey)?;
        return_edge_b(network, nodes, &restored.epoch)?;
        login_works(&network.edge_b, account, "returning")
    })
}

/// A restored edge ends the sessions it held; their clients log in again and
/// find their channels as they left them.
#[test]
fn clients_of_a_restored_edge_log_in_again() -> TestResult {
    run_network(|network, nodes| {
        let account = seed_state(network)?;
        let mut held = login_and_read_topic(&network.edge_b, account, "native")?;
        nodes.stop_member(network, Member::EdgeB, "edge restore")?;
        let backup = write_backup(&network.edge_b, "edge.backup")?;
        let restored = restore_node(&network.edge_b, &backup, RestoreKind::Replace)?;
        return_edge_b(network, nodes, &restored.epoch)?;
        assert!(
            held.send("PING :still-there").is_err()
                || held.read_until(|line| line.contains("PONG")).is_err(),
            "a session outlived its node"
        );
        login_and_read_topic(&network.edge_b, account, "native")?.quit("checked")
    })
}

/// The response to a suspected compromise of edge B: a lowered ceiling stops
/// new connections while the held ones go on, the audit trail is exported,
/// and the node returns as a new incarnation under new keys.
#[test]
fn a_compromised_edge_is_closed_and_replaced() -> TestResult {
    run_network(|network, nodes| {
        let account = seed_state(network)?;
        let edge = &network.edge_b;
        let mut held = register_when_available(edge, "held")?;
        edge.replace_in_config("max_connections = 32\n", "max_connections = 1\n")?;
        let reloaded =
            AdminClient::connect(edge)?.command_until("REHASH :close listeners", "REHASH")?;
        assert_contains(&reloaded, "NOTE REHASH OK")?;
        assert!(
            ArcClient::connect(edge)
                .and_then(|mut client| client.try_register("intruder"))
                .map_or(true, |attempt| matches!(
                    attempt,
                    Registration::Unavailable(_)
                )),
            "a connection above the lowered ceiling was served"
        );
        held.send_until("PING :held", "PONG :held")?;
        let exported = AdminClient::connect(edge)?.command_batch("AUDIT EXPORT 0 4102444800")?;
        assert_contains(&exported, " AUDIT EVENT ")?;
        drop(held);

        nodes.stop_member(network, Member::EdgeB, "compromise response")?;
        let backup = write_backup(edge, "compromised.backup")?;
        let restored = restore_node(edge, &backup, RestoreKind::Rekey)?;
        return_edge_b(network, nodes, &restored.epoch)?;
        let mut officer = login_and_read_topic(&network.edge_a, account, "officer")?;
        let mut member = register_when_available(edge, "member")?;
        member.join(CHANNEL)?;
        officer.send(&format!("NOTICE {CHANNEL} :edge b was replaced"))?;
        member.read_until(|line| line.ends_with(" :edge b was replaced"))?;
        Ok(())
    })
}

/// The rollback guard refuses an older copy of the database.
#[test]
fn a_node_refuses_an_older_database() -> TestResult {
    run_network(|network, nodes| {
        let edge = &network.edge_b;
        nodes.stop_member(network, Member::EdgeB, "older copy")?;
        let database = edge.config_path_value("state_dir")?.join("database.redb");
        let older = edge.data_dir.join("older.redb");
        fs::copy(&database, &older)?;
        nodes.start_member(network, Member::EdgeB)?;
        let mut client = register_when_available(edge, "progress")?;
        client.join("#progress")?;
        let topic = "TOPIC #progress :moved forward";
        client.send_until(topic, topic)?;
        client.quit("progress made")?;
        nodes.stop_member(network, Member::EdgeB, "rollback attempt")?;
        fs::copy(&older, &database)?;
        let before = stderr_text(edge).len();
        let status = start_node(edge)?.wait()?;
        assert!(!status.success());
        let refusal = stderr_text(edge);
        assert!(
            refusal
                .get(before..)
                .is_some_and(|text| text.contains("storage state is stale or inconsistent")),
            "{refusal}"
        );
        Ok(())
    })
}
