//! `arcd storage login-index-rotate-start` and `-finish`: the signed audit
//! events they commit, and the entries each login moves to the new key.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Output;

use agenc_relay_admin::{
    AuditChainCursor, AuditEvent, AuditLink, MaintenanceAuditEventTbs, MaintenanceOperation,
    RelayIdentity,
};
use agenc_relay_config::encode_base64url;
use agenc_relay_crypto::{LoginIndexKey, derive_login_index};
use agenc_relay_storage::{
    CommitOutcome, LOGIN_INDEX_KEY_STATE_KEY, LoginIndexKeyState, LoginIndexStoredKey,
    LoginIndexValue, LoginIndexValueKind, RecordMutation, StorageAccountingLimits,
    StorageMutationBatch, StorageMutationHead, StoredKey, TableId,
};
use agenc_relay_types::{AccountId, NormalizedLogin, TransactionId};

use super::restore::{new_key, replace_path, restore_command};
use super::{LOGIN, line_value, printed, seed_state};
use crate::support::{
    AdminClient, Member, NodeDatabase, NodeFixture, TestResult, account_session, arcd,
    engine_limits, failure, login_session, login_when_available, protected_path_text,
    provision_account, refusal, run_network, start_node, write_private,
};

const NEW_KEY: [u8; 32] = [219; 32];
const DORMANT_LOGIN: &str = "dormant-account";

/// Runs `login-index-rotate-start` with `new_key`, or `-finish` without.
fn rotate(fixture: &NodeFixture, new_key: Option<&Path>) -> TestResult<Output> {
    let mut command = arcd();
    command
        .arg("storage")
        .arg(if new_key.is_some() {
            "login-index-rotate-start"
        } else {
            "login-index-rotate-finish"
        })
        .arg("--config")
        .arg(&fixture.config_path);
    if let Some(path) = new_key {
        command.arg("--new-key-file").arg(path);
    }
    Ok(command.output()?)
}

/// The hash of the audit event that a successful rotation command reports.
fn committed(output: Output) -> TestResult<String> {
    Ok(line_value(&printed(output)?, "audit-event-hash")?.to_owned())
}

/// Requires a refused rotation that printed no receipt but the reason.
fn refused(output: &Output, reason: &str) {
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    let text = String::from_utf8_lossy(&output.stderr);
    assert!(text.contains(reason), "{text}");
}

/// Writes the new login-index key beside the node's keys.
fn write_new_key(fixture: &NodeFixture) -> TestResult<PathBuf> {
    let path = fixture.data_dir.join("keys/login-index-next.key");
    write_private(&path, &NEW_KEY)?;
    Ok(path)
}

/// Makes `new_key` the configured key and the one before it the previous.
fn configure_rotation(fixture: &NodeFixture, new_key: &Path) -> TestResult {
    let old = fixture.config_value("login_index_key_file")?;
    fixture.replace_in_config(
        &format!("login_index_key_file = \"{old}\"\n"),
        &format!(
            "login_index_key_file = \"{}\"\nlogin_index_previous_key_file = \"{old}\"\n",
            protected_path_text(new_key)?
        ),
    )
}

fn retire_previous_key(fixture: &NodeFixture) -> TestResult {
    let old = fixture.config_value("login_index_previous_key_file")?;
    fixture.replace_in_config(&format!("login_index_previous_key_file = \"{old}\"\n"), "")
}

/// Everything a rotation may change, and what it may not.
#[derive(Debug, Eq, PartialEq)]
struct Index {
    state: LoginIndexKeyState,
    generation: u64,
    commit: u64,
    credentials: Vec<(Vec<u8>, Vec<u8>)>,
    entries: Vec<(Vec<u8>, Vec<u8>)>,
    /// The places of all audit events.
    audit: Vec<AuditLink>,
    /// The last audit event, if maintenance caused it.
    maintenance: Option<MaintenanceAuditEventTbs>,
}

impl Index {
    fn read(
        fixture: &NodeFixture,
        current: [u8; 32],
        previous: Option<[u8; 32]>,
    ) -> TestResult<Self> {
        let database = NodeDatabase::open_with_login_keys(fixture, current, previous)?;
        let state = database
            .row(
                TableId::LoginIndexKeyState,
                &StoredKey::new(LOGIN_INDEX_KEY_STATE_KEY.to_vec())?,
            )?
            .ok_or_else(|| failure("no login-index key state"))?;
        let audit = audit_chain(fixture, &database)?;
        let index = Self {
            state: LoginIndexKeyState::decode(&state)?,
            generation: database.state().state_generation(),
            commit: database.state().storage_commit_sequence(),
            credentials: database.rows(TableId::OpaqueRecord)?,
            entries: database.rows(TableId::LoginIndex)?,
            audit: audit.iter().map(AuditEvent::link).collect(),
            maintenance: match audit.last() {
                Some(AuditEvent::Maintenance(event)) => Some(*event.tbs()),
                _ => None,
            },
        };
        database.close()?;
        Ok(index)
    }

    /// The key generation each live account's entry is stored under.
    fn generations(&self) -> TestResult<BTreeMap<AccountId, u32>> {
        let mut generations = BTreeMap::new();
        for (key, value) in &self.entries {
            let key = LoginIndexStoredKey::decode(key)?;
            let value = LoginIndexValue::decode(value, &key)?;
            let LoginIndexValueKind::Live { account_id, .. } = value.kind() else {
                return Err(failure("an entry is not live"));
            };
            assert!(generations.insert(*account_id, key.generation()).is_none());
        }
        Ok(generations)
    }

    /// Requires that one rotation command made `self` from `before`: one
    /// signed event more, one state generation more, and nothing else.
    fn expect_rotated_from(
        &self,
        before: &Self,
        event_hash: &str,
        operation: MaintenanceOperation,
    ) -> TestResult {
        assert_eq!(self.commit, before.commit + 1);
        assert_eq!(self.generation, before.generation + 1);
        assert_eq!(self.credentials, before.credentials);
        assert_eq!(self.entries, before.entries);
        let (Some((last, earlier)), Some(event)) = (self.audit.split_last(), self.maintenance)
        else {
            return Err(failure("the rotation left no maintenance event"));
        };
        assert_eq!(earlier, before.audit);
        assert_eq!(encode_base64url(&last.event_hash), event_hash);
        let position = event.position;
        assert_eq!(position.preceding_state_generation(), before.generation);
        assert_eq!(position.resulting_state_generation(), self.generation);
        let keys = event.transition.resulting();
        assert_eq!(event.transition.operation(), operation);
        assert_eq!(keys.current_generation(), self.state.current_generation());
        assert_eq!(
            keys.previous()
                .map(|(generation, _, count)| (generation, count)),
            self.state.previous()
        );
        Ok(())
    }
}

/// The node's audit events, whose signatures and hash chain must verify.
fn audit_chain(fixture: &NodeFixture, database: &NodeDatabase) -> TestResult<Vec<AuditEvent>> {
    let relay = RelayIdentity {
        network_id: fixture.network_id,
        server_id: fixture.server_id,
    };
    let audit_key = fixture.configured_public_key("audit_signing_private_key_file")?;
    let mut cursor = AuditChainCursor::genesis();
    let mut events = Vec::new();
    for (key, value) in database.values(TableId::Audit)? {
        let event = AuditEvent::decode_exact(value.body())?;
        let sequence = event.link().audit_sequence;
        assert_eq!(key, sequence.to_be_bytes());
        assert_eq!(value.revision(), sequence + 1);
        event.verify(relay, &audit_key)?;
        cursor = cursor.advance(event.link())?;
        events.push(event);
    }
    Ok(events)
}

#[test]
fn an_empty_index_is_rotated_by_a_signed_start_and_finish() -> TestResult {
    let fixture = &NodeFixture::standalone()?;
    let old = fixture.configured_key("login_index_key_file")?;
    let before = Index::read(fixture, old, None)?;
    assert!(before.audit.is_empty());
    let new_key = write_new_key(fixture)?;
    let original = fs::read(&fixture.config_path)?;
    let receipt = committed(rotate(fixture, Some(&new_key))?)?;
    assert_eq!(fs::read(&fixture.config_path)?, original);
    let started = Index::read(fixture, NEW_KEY, Some(old))?;
    started.expect_rotated_from(
        &before,
        &receipt,
        MaintenanceOperation::LoginIndexRotateStart,
    )?;
    assert_eq!(started.state.previous(), Some((1, 0)));
    for (current, previous) in [
        (old, None),
        (NEW_KEY, None),
        (old, Some(NEW_KEY)),
        (NEW_KEY, Some([220; 32])),
    ] {
        assert!(NodeDatabase::open_with_login_keys(fixture, current, previous).is_err());
    }
    refused(
        &rotate(fixture, Some(&new_key))?,
        "while the login index key is rotated both of its files",
    );
    configure_rotation(fixture, &new_key)?;
    let receipt = committed(rotate(fixture, None)?)?;
    assert!(NodeDatabase::open_with_login_keys(fixture, NEW_KEY, Some(old)).is_err());
    retire_previous_key(fixture)?;
    let finished = Index::read(fixture, NEW_KEY, None)?;
    finished.expect_rotated_from(
        &started,
        &receipt,
        MaintenanceOperation::LoginIndexRotateFinish,
    )?;
    assert_eq!(finished.state.previous(), None);
    refused(&rotate(fixture, None)?, "no rotation to finish");
    assert_eq!(Index::read(fixture, NEW_KEY, None)?, finished);
    Ok(())
}

/// Each login moves its own entry to the new key, and the rotation cannot
/// finish while an account that has not logged in keeps an old entry.
#[test]
fn a_rotation_finishes_once_every_account_has_logged_in() -> TestResult {
    run_network(|network, nodes| {
        let fixture = &network.coordinator;
        let active = seed_state(network)?;
        let dormant = provision_account(&network.edge_b, DORMANT_LOGIN)?;
        let old = fixture.configured_key("login_index_key_file")?;
        nodes.stop_member(network, Member::Coordinator, "login index rotation")?;
        let before = Index::read(fixture, old, None)?;
        assert_eq!(
            before.generations()?,
            BTreeMap::from([(active, 1), (dormant, 1)])
        );
        let new_key = write_new_key(fixture)?;
        let receipt = committed(rotate(fixture, Some(&new_key))?)?;
        let started = Index::read(fixture, NEW_KEY, Some(old))?;
        started.expect_rotated_from(
            &before,
            &receipt,
            MaintenanceOperation::LoginIndexRotateStart,
        )?;
        assert_eq!(started.state.previous(), Some((1, 2)));
        configure_rotation(fixture, &new_key)?;

        let mut migrate = |account, login, nickname| -> TestResult<Index> {
            nodes.start_member(network, Member::Coordinator)?;
            login_when_available(&network.edge_b, account, nickname, login)?.quit("migrated")?;
            nodes.stop_member(network, Member::Coordinator, "read login index")?;
            Index::read(fixture, NEW_KEY, Some(old))
        };
        let partial = migrate(active, LOGIN, "active")?;
        assert_eq!(partial.state.previous(), Some((1, 1)));
        assert_eq!(
            partial.generations()?,
            BTreeMap::from([(active, 2), (dormant, 1)])
        );
        assert_eq!(partial.credentials, before.credentials);
        refused(&rotate(fixture, None)?, "still need the old key");
        assert_eq!(Index::read(fixture, NEW_KEY, Some(old))?, partial);

        let migrated = migrate(dormant, DORMANT_LOGIN, "dormant")?;
        assert_eq!(migrated.state.previous(), Some((1, 0)));
        assert_eq!(
            migrated.generations()?,
            BTreeMap::from([(active, 2), (dormant, 2)])
        );
        assert_eq!(migrated.credentials, before.credentials);
        let receipt = committed(rotate(fixture, None)?)?;
        retire_previous_key(fixture)?;
        let finished = Index::read(fixture, NEW_KEY, None)?;
        finished.expect_rotated_from(
            &migrated,
            &receipt,
            MaintenanceOperation::LoginIndexRotateFinish,
        )?;
        assert_eq!(finished.state.previous(), None);
        nodes.start_member(network, Member::Coordinator)?;
        for (account, login, nickname) in [
            (active, LOGIN, "active"),
            (dormant, DORMANT_LOGIN, "dormant"),
        ] {
            login_when_available(&network.edge_b, account, nickname, login)?.quit("checked")?;
        }
        Ok(())
    })
}

/// One entry more than the command counts at a time.
const RETIRED_ENTRIES: u64 = 257;

/// Stores the logins of `RETIRED_ENTRIES` deleted accounts.
fn seed_deleted_logins(fixture: &NodeFixture) -> TestResult {
    let login_key = LoginIndexKey::from_bytes(fixture.configured_key("login_index_key_file")?);
    let database = NodeDatabase::open(fixture)?;
    let state = database.state();
    let mut writes = Vec::new();
    for index in 0..RETIRED_ENTRIES {
        let login = NormalizedLogin::prepare(&format!("retired{index:04}"))?;
        let key = LoginIndexStoredKey::new(
            1,
            derive_login_index(&login_key, fixture.network_id, &login)?,
        )?;
        let entry = LoginIndexValue::new(
            &key,
            LoginIndexValueKind::Deleted {
                expires_at: 4_000_000_000,
            },
        )?;
        writes.push(RecordMutation::put(
            TableId::LoginIndex,
            key.encode()?,
            1,
            None,
            entry.encode()?,
        )?);
    }
    let limits = engine_limits();
    let batch = StorageMutationBatch::new(
        StorageMutationHead {
            transaction_id: TransactionId::from_bytes([91; 16]),
            expected_storage_commit_sequence: state.storage_commit_sequence(),
            expected_state_generation: state.state_generation(),
            advances_state: true,
        },
        StorageAccountingLimits {
            current_logical_database_bytes: state.logical_database_bytes(),
            current_bulk_database_bytes: state.bulk_database_bytes(),
            current_backup_stream_bytes: state.backup_stream_bytes(),
            database_max_bytes: limits.database_max_bytes,
            backup_max_bytes: limits.backup_max_bytes,
        },
        writes,
        Vec::new(),
    )?;
    let outcome = database.owner.port().try_commit(batch)?.wait()?;
    assert!(matches!(outcome, CommitOutcome::Committed(_)));
    database.close()
}

/// The start counts every entry of an index longer than one read, and
/// entries nobody can log in with keep the rotation open.
#[test]
fn a_start_counts_every_entry_and_a_finish_keeps_them() -> TestResult {
    let fixture = &NodeFixture::standalone()?;
    seed_deleted_logins(fixture)?;
    let old = fixture.configured_key("login_index_key_file")?;
    let before = Index::read(fixture, old, None)?;
    assert_eq!(before.entries.len() as u64, RETIRED_ENTRIES);
    let new_key = write_new_key(fixture)?;
    let receipt = committed(rotate(fixture, Some(&new_key))?)?;
    let started = Index::read(fixture, NEW_KEY, Some(old))?;
    started.expect_rotated_from(
        &before,
        &receipt,
        MaintenanceOperation::LoginIndexRotateStart,
    )?;
    assert_eq!(started.state.previous(), Some((1, RETIRED_ENTRIES)));
    configure_rotation(fixture, &new_key)?;
    refused(&rotate(fixture, None)?, "still need the old key");
    assert_eq!(Index::read(fixture, NEW_KEY, Some(old))?, started);
    Ok(())
}

/// A backup has the entries as they were, so it needs the keys that the relay had at that time.
#[test]
fn a_backup_from_the_middle_of_a_rotation_is_restored_with_both_keys() -> TestResult {
    let node = &NodeFixture::standalone()?;
    let mut daemon = start_node(node)?;
    let (member, account) = account_session(node, "member", LOGIN)?;
    member.quit("a new key")?;
    daemon.shut_down(node, "a new key")?;
    let new_index_key = write_new_key(node)?;
    committed(rotate(node, Some(&new_index_key))?)?;
    configure_rotation(node, &new_index_key)?;
    let mut daemon = start_node(node)?;
    AdminClient::connect(node)?.run("BACKUP CREATE :between the two steps")?;
    daemon.shut_down(node, "restore")?;
    let mut backups = fs::read_dir(node.config_path_value("backup_dir")?)?;
    let backup = backups.next().ok_or("no backup")??.path();
    let state = node.config_path_value("state_dir")?;
    fs::remove_dir_all(&state)?;

    let with_both_keys = fs::read(&node.config_path)?;
    retire_previous_key(node)?;
    let (guard, _) = new_key::<32>(node, "restored-guard.key")?;
    let restore = || restore_command(node, &node.config_path, &backup, &state, &guard);
    for output in [restore()?.output()?, restore()?.arg("--resume").output()?] {
        let message = refusal(output, 3)?;
        assert!(
            message.contains("storage.login_index_previous_key_file"),
            "{message}"
        );
    }
    fs::write(&node.config_path, with_both_keys)?;
    printed(restore()?.arg("--resume").output()?)?;
    replace_path(node, "rollback_guard_key_file", &guard)?;
    let mut daemon = start_node(node)?;
    login_session(node, "returning", LOGIN, account)?.quit("checked")?;
    daemon.shut_down(node, "restored")
}
