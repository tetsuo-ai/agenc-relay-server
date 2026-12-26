//! Backups restored into a new state directory, and the older database a
//! node refuses.

use std::fs::{self, DirBuilder, File};
use std::os::unix::fs::DirBuilderExt as _;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use agenc_relay_admin::{AdminAuditPhase, AdminReply, AuditEvent};
use agenc_relay_crypto::{OsEntropy, SigningKey};
use agenc_relay_storage::BackupDestination;

use super::{CHANNEL, login_and_read_topic, login_works, printed, seed_state};
use crate::support::{
    AdminClient, ArcClient, Member, NodeDatabase, NodeFixture, Registration, TestDevice,
    TestResult, account_session, arcd, assert_contains, negotiated, protected_path_text, refusal,
    register_when_available, retry_transient, run_network, start_node, stderr_text, write_private,
};

/// What a restore changes besides the state directory and the rollback
/// guard.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum RestoreKind {
    /// The backup replaces the current state directory.
    Replace,
    /// The current state directory is gone, and with it the guard that
    /// witnesses how recent the backup is.
    Disaster,
    /// The restored rows are sealed under a new master key.
    Rekey,
}

/// Writes a signed backup of a stopped node.
pub(crate) fn write_backup(fixture: &NodeFixture, name: &str) -> TestResult<PathBuf> {
    let directory = fixture.config_path_value("backup_dir")?;
    let database = NodeDatabase::open(fixture)?;
    let mut backup_id = [0_u8; 16];
    OsEntropy::fill(&mut backup_id)?;
    database
        .owner
        .port()
        .try_backup(
            BackupDestination::new(&directory, name)?,
            SigningKey::from_seed(&fixture.configured_key("backup_signing_private_key_file")?),
            SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs(),
            backup_id,
        )?
        .wait()?;
    database.close()?;
    Ok(directory.join(name))
}

/// Writes a new random key beside the node's keys.
pub(super) fn new_key<const BYTES: usize>(
    fixture: &NodeFixture,
    name: &str,
) -> TestResult<(PathBuf, [u8; BYTES])> {
    let path = fixture.data_dir.join("keys").join(name);
    let mut key = [0_u8; BYTES];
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
        .args(["storage", "restore", "--config"])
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

/// Restores a stopped node from `backup` and changes its configuration as the
/// command says.
pub(crate) fn restore_node(fixture: &NodeFixture, backup: &Path, kind: RestoreKind) -> TestResult {
    let (guard, _) = new_key::<32>(fixture, "restored-guard.key")?;
    let output = fixture.data_dir.join("restored-state");
    let mut command = restore_command(fixture, &fixture.config_path, backup, &output, &guard)?;
    let mut paths = vec![("state_dir", output), ("rollback_guard_key_file", guard)];
    match kind {
        RestoreKind::Replace => {}
        RestoreKind::Disaster => fs::remove_dir_all(fixture.config_path_value("state_dir")?)?,
        RestoreKind::Rekey => {
            let (master, _) = new_key::<32>(fixture, "restored-master.key")?;
            command.arg("--target-master-key-file").arg(&master);
            paths.push(("master_key_file", master));
        }
    }
    let receipt = printed(command.output()?)?;
    for (key, path) in &paths {
        let line = format!("     {key} = \"{}\"", protected_path_text(path)?);
        assert!(receipt.lines().any(|printed| printed == line), "{receipt}");
        replace_path(fixture, key, path)?;
    }
    Ok(())
}

/// The recovery epoch of the coordinator that a device reads when it logs in.
fn epoch_at_login(node: &NodeFixture, device: &TestDevice) -> TestResult<String> {
    let mut client = negotiated(node, "sasl")?;
    Ok(device.prove(node, &mut client)?.to_base64url())
}

/// The coordinator's accounts and channels come back. The edges go on meanwhile, and nobody
/// changes anything about them, because they know the coordinator by its keys. Its sessions are
/// gone, so the clients log in again. A device reads that the coordinator was restored.
fn restore_the_coordinator(kind: RestoreKind) -> TestResult {
    run_network(|network, nodes| {
        let account = seed_state(network)?;
        let device = TestDevice::with_account(&network.edge_a, "account-of-a-device")?;
        let before = epoch_at_login(&network.edge_a, &device)?;
        let mut held = login_and_read_topic(&network.edge_b, account, "native")?;
        nodes.stop_member(network, Member::Coordinator, "coordinator restore")?;
        let backup = write_backup(&network.coordinator, "coordinator.backup")?;
        restore_node(&network.coordinator, &backup, kind)?;
        nodes.start_member(network, Member::Coordinator)?;
        held.read_until(|line| line.contains(" ERROR :"))?;
        login_and_read_topic(&network.edge_b, account, "native")?.quit("checked")?;
        let after = retry_transient(&network.edge_b, || epoch_at_login(&network.edge_b, &device))?;
        assert_ne!(after, before);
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
        restore_node(&network.edge_b, &backup, RestoreKind::Rekey)?;
        nodes.start_member(network, Member::EdgeB)?;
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
        restore_node(&network.edge_b, &backup, RestoreKind::Replace)?;
        nodes.start_member(network, Member::EdgeB)?;
        assert!(
            held.send("PING :still-there").is_err()
                || held.read_until(|line| line.contains("PONG")).is_err(),
            "a session outlived its node"
        );
        login_and_read_topic(&network.edge_b, account, "native")?.quit("checked")
    })
}

/// The log in a backup ends with the command that made the backup, because the outcome came
/// later. The file can be anywhere when the relay is restored.
#[test]
fn the_log_of_a_restored_relay_says_that_its_backup_was_made() -> TestResult {
    let node = NodeFixture::standalone()?;
    let mut daemon = start_node(&node)?;
    AdminClient::connect(&node)?.run("BACKUP CREATE :nightly")?;
    daemon.shut_down(&node, "restore")?;
    let backup = fs::read_dir(node.config_path_value("backup_dir")?)?.next();
    let elsewhere = node.data_dir.join("nightly.backup");
    fs::rename(backup.ok_or("no backup")??.path(), &elsewhere)?;
    restore_node(&node, &elsewhere, RestoreKind::Disaster)?;

    let mut daemon = start_node(&node)?;
    let log = AdminClient::connect(&node)?.run("AUDIT EXPORT 0 10")?;
    let phases = log.iter().filter_map(|reply| match reply {
        AdminReply::Event(event) => match event.as_ref() {
            AuditEvent::Admin(event) => Some(event.tbs().phase),
            AuditEvent::Maintenance(_) => None,
        },
        _ => None,
    });
    let phases: Vec<_> = phases.collect();
    let export = AdminAuditPhase::Observed;
    assert_eq!(
        phases,
        [
            AdminAuditPhase::Intent,
            AdminAuditPhase::OutcomeSuccess,
            export
        ]
    );
    daemon.shut_down(&node, "restored")
}

/// A restore that was killed at once has left an empty directory.
#[test]
fn a_restore_that_was_killed_goes_on_with_resume() -> TestResult {
    let node = NodeFixture::standalone()?;
    let backup = write_backup(&node, "node.backup")?;
    let (guard, _) = new_key::<32>(&node, "restored-guard.key")?;
    let output = node.data_dir.join("restored-state");
    let unfinished = node.data_dir.join(".restored-state.agenc-construction-v1");
    DirBuilder::new().mode(0o700).create(unfinished)?;
    let mut command = restore_command(&node, &node.config_path, &backup, &output, &guard)?;
    let message = refusal(command.output()?, 3)?;
    assert!(message.contains("add --resume"), "{message}");
    printed(command.arg("--resume").output()?)?;
    assert!(output.is_dir());
    Ok(())
}

/// The lock can be the one of the new database or the one of the old database.
#[test]
fn a_restore_says_who_keeps_it_from_its_database() -> TestResult {
    let node = NodeFixture::standalone()?;
    let backup = write_backup(&node, "node.backup")?;
    let (guard, _) = new_key::<32>(&node, "restored-guard.key")?;
    let output = node.data_dir.join("restored-state");
    let unfinished = node.data_dir.join(".restored-state.agenc-construction-v1");
    DirBuilder::new().mode(0o700).create(&unfinished)?;
    let restore = || restore_command(&node, &node.config_path, &backup, &output, &guard);

    let lock_file = unfinished.join("writer.lock");
    write_private(&lock_file, b"")?;
    let lock = File::open(lock_file)?;
    lock.lock()?;
    let other = format!("another restore into {} is still running", output.display());
    for output in [restore()?.output()?, restore()?.arg("--resume").output()?] {
        let message = refusal(output, 3)?;
        assert!(message.contains(&other), "{message}");
        assert!(!message.contains("delete"), "{message}");
    }
    drop(lock);

    let mut daemon = start_node(&node)?;
    AdminClient::connect(&node)?;
    let message = refusal(restore()?.arg("--resume").output()?, 3)?;
    let state = node.config_path_value("state_dir")?;
    let relay = format!("a relay is using the database in {}", state.display());
    assert!(message.contains(&relay), "{message}");
    assert!(!message.contains("move this directory"), "{message}");
    daemon.stop()?;
    Ok(())
}

/// The new database gets the place of the old one, which was moved away.
#[test]
fn a_restore_whose_last_words_were_lost_says_them_again() -> TestResult {
    let node = NodeFixture::standalone()?;
    let backup = write_backup(&node, "node.backup")?;
    let (guard, _) = new_key::<32>(&node, "restored-guard.key")?;
    let state = node.config_path_value("state_dir")?;
    let restore = || restore_command(&node, &node.config_path, &backup, &state, &guard);
    let message = refusal(restore()?.arg("--resume").output()?, 1)?;
    assert!(message.contains("if that is the old one"), "{message}");

    fs::remove_dir_all(&state)?;
    let full = File::options().write(true).open("/dev/full")?;
    let message = refusal(restore()?.stdout(full).output()?, 3)?;
    assert!(message.contains("everything is done"), "{message}");
    let receipt = printed(restore()?.arg("--resume").output()?)?;
    assert!(receipt.contains("What to do next"), "{receipt}");
    Ok(())
}

/// A restore that was interrupted belongs to one backup and to the keys of its new database.
#[test]
fn only_the_same_backup_and_the_same_keys_go_on_with_a_restore() -> TestResult {
    let node = NodeFixture::standalone()?;
    let backup = write_backup(&node, "first.backup")?;
    let other = write_backup(&node, "second.backup")?;
    let (guard, _) = new_key::<32>(&node, "restored-guard.key")?;
    let (other_guard, _) = new_key::<32>(&node, "other-guard.key")?;
    let output = node.data_dir.join("restored-state");
    let restore = |backup: &Path, guard: &Path| {
        restore_command(&node, &node.config_path, backup, &output, guard)
    };
    printed(restore(&backup, &guard)?.output()?)?;
    // All that this restore lacks now is the name of its directory.
    let unfinished = node.data_dir.join(".restored-state.agenc-construction-v1");
    fs::rename(&output, unfinished)?;

    let another = restore(&other, &guard)?.arg("--resume").output()?;
    assert!(refusal(another, 1)?.contains("is one of another backup; name that one"));
    let wrong_key = restore(&backup, &other_guard)?.arg("--resume").output()?;
    assert!(refusal(wrong_key, 3)?.contains("name the same files as the first time"));
    printed(restore(&backup, &guard)?.arg("--resume").output()?)?;
    assert!(output.is_dir());
    Ok(())
}

/// Nobody loses unknowingly what a relay has stored since its backup.
#[test]
fn a_database_that_is_newer_or_damaged_has_to_be_moved_away_first() -> TestResult {
    let node = &NodeFixture::standalone()?;
    let backup = write_backup(node, "node.backup")?;
    let mut daemon = start_node(node)?;
    AdminClient::connect(node)?.run("STATS RUNTIME")?;
    daemon.shut_down(node, "restore")?;
    let (guard, _) = new_key::<32>(node, "restored-guard.key")?;
    let output = node.data_dir.join("restored-state");
    let mut restore = restore_command(node, &node.config_path, &backup, &output, &guard)?;
    let state = node.config_path_value("state_dir")?;
    let place = format!("the database in {}", state.display());

    let message = refusal(restore.output()?, 1)?;
    let newer = format!("{place} is not in the state of the backup");
    assert!(message.contains(&newer), "{message}");
    assert!(message.contains("move this directory away"), "{message}");

    fs::write(state.join("database.redb"), b"")?;
    let message = refusal(restore.output()?, 1)?;
    let damaged = format!("the backup or {place} cannot be used: it is damaged");
    assert!(message.contains(&damaged), "{message}");
    assert!(message.contains("move its directory away"), "{message}");

    fs::rename(&state, node.data_dir.join("old-state"))?;
    printed(restore.output()?)?;
    Ok(())
}

/// What does not fit can also be the database that the backup would replace.
#[test]
fn a_refused_restore_speaks_of_the_database_only_while_there_is_one() -> TestResult {
    let node = NodeFixture::standalone()?;
    let backup = write_backup(&node, "node.backup")?;
    let (guard, _) = new_key::<32>(&node, "restored-guard.key")?;
    let (wrong_key, _) = new_key::<32>(&node, "wrong-master.key")?;
    replace_path(&node, "master_key_file", &wrong_key)?;
    let output = node.data_dir.join("restored-state");
    let mut restore = restore_command(&node, &node.config_path, &backup, &output, &guard)?;
    let database = node.config_path_value("state_dir")?;
    let or_the_database = format!("the backup or the database in {}", database.display());

    let message = refusal(restore.output()?, 1)?;
    assert!(message.contains(&or_the_database), "{message}");
    assert!(
        message.contains("move its directory away first"),
        "{message}"
    );
    fs::remove_dir_all(database)?;
    let message = refusal(restore.output()?, 1)?;
    assert!(message.contains("the backup does not fit"), "{message}");
    assert!(!message.contains("the database"), "{message}");
    Ok(())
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
        AdminClient::connect(edge)?.run("REHASH :close listeners")?;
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
        let exported = AdminClient::connect(edge)?.command("AUDIT EXPORT 0 4102444800")?;
        assert_contains(&exported, "NOTE AUDIT EVENT ")?;
        drop(held);

        nodes.stop_member(network, Member::EdgeB, "compromise response")?;
        let backup = write_backup(edge, "compromised.backup")?;
        restore_node(edge, &backup, RestoreKind::Rekey)?;
        nodes.start_member(network, Member::EdgeB)?;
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
                .is_some_and(|text| text.contains("not in the state that its rollback guard names")),
            "{refusal}"
        );
        Ok(())
    })
}
