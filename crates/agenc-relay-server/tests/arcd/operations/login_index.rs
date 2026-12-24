//! `arcd storage login-index-rotate-start` and `-finish`: the signed audit
//! events they commit, and the entries each login moves to the new key.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Output;

use agenc_relay_admin::{AuditChainCursor, AuditEvent, MaintenanceOperation};
use agenc_relay_crypto::{LoginIndexKey, derive_login_index};
use agenc_relay_runtime::state_core::durable::{KeyDeriver, TOMBSTONE_RECORD_KIND};
use agenc_relay_storage::{
    CommitOutcome, LOGIN_INDEX_KEY_STATE_KEY, LoginIndexKeyState, LoginIndexStoredKey,
    LoginIndexValue, LoginIndexValueKind, PersistentRecordValue, RecordMutation,
    StorageAccountingLimits, StorageMutationBatch, StorageMutationHead, StoredKey, TableId,
};
use agenc_relay_types::{AccountId, AccountRandomId, NormalizedLogin, TransactionId};

use super::{LOGIN, seed_state};
use crate::support::{
    Member, NodeDatabase, NodeFixture, TestResult, arcd, engine_limits, failure,
    login_when_available, protected_path_text, provision_account, run_network, write_private,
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

/// The commit sequence a successful rotation command reports.
fn committed(output: &Output) -> TestResult<u64> {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let text = str::from_utf8(&output.stdout)?;
    let values = text
        .lines()
        .flat_map(|line| line.split("; "))
        .filter_map(|field| field.strip_prefix("storage commit sequence: "))
        .collect::<Vec<_>>();
    let [value] = values.as_slice() else {
        return Err(failure(format!("no single commit sequence in {text:?}")));
    };
    Ok(value.parse()?)
}

/// Requires a refused rotation that printed no receipt.
fn refused(output: &Output) {
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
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
    audit: Vec<AuditEvent>,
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
        let index = Self {
            state: LoginIndexKeyState::decode(&state)?,
            generation: database.state().state_generation(),
            commit: database.state().storage_commit_sequence(),
            credentials: database.rows(TableId::OpaqueRecord)?,
            entries: database.rows(TableId::LoginIndex)?,
            audit: audit_chain(fixture, &database)?,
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
        receipt: u64,
        operation: MaintenanceOperation,
    ) -> TestResult {
        assert_eq!(receipt, before.commit + 1);
        // Shutdown writes an integrity checkpoint after the rotation.
        assert_eq!(self.commit, receipt + 1);
        assert_eq!(self.generation, before.generation + 1);
        assert_eq!(self.credentials, before.credentials);
        assert_eq!(self.entries, before.entries);
        let Some((AuditEvent::Maintenance(event), earlier)) = self.audit.split_last() else {
            return Err(failure("the rotation left no maintenance event"));
        };
        assert_eq!(earlier, before.audit);
        let position = event.tbs().position();
        assert_eq!(position.preceding_state_generation(), before.generation);
        assert_eq!(position.resulting_state_generation(), self.generation);
        let transition = event.tbs().transition();
        assert_eq!(transition.operation(), operation);
        assert_eq!(
            transition.resulting().current_generation(),
            self.state.current_generation()
        );
        assert_eq!(
            transition
                .resulting()
                .previous()
                .map(|(generation, _, count)| (generation, count)),
            self.state.previous()
        );
        Ok(())
    }
}

/// The node's audit events, whose signatures and hash chain must verify.
fn audit_chain(fixture: &NodeFixture, database: &NodeDatabase) -> TestResult<Vec<AuditEvent>> {
    let audit_key = fixture.configured_public_key("audit_signing_private_key_file")?;
    let mut cursor = AuditChainCursor {
        next_sequence: 0,
        previous_event_hash: [0; 32],
    };
    let mut events = Vec::new();
    for (key, value) in database.values(TableId::Audit)? {
        let event = AuditEvent::decode_exact(value.body())?;
        assert_eq!(key, event.audit_sequence().to_be_bytes());
        assert_eq!(value.revision(), event.audit_sequence() + 1);
        assert_eq!(event.network_id(), fixture.network_id);
        assert_eq!(event.server_id(), fixture.server_id);
        match &event {
            AuditEvent::Admin(event) => {
                event.verify(audit_key, fixture.operator_key.public_key())?;
            }
            AuditEvent::Maintenance(event) => {
                event.verify(fixture.network_id, fixture.server_id, audit_key)?;
            }
        }
        cursor = cursor.advance_event(&event)?;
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
    let receipt = committed(&rotate(fixture, Some(&new_key))?)?;
    assert_eq!(fs::read(&fixture.config_path)?, original);
    let started = Index::read(fixture, NEW_KEY, Some(old))?;
    started.expect_rotated_from(
        &before,
        receipt,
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
    refused(&rotate(fixture, Some(&new_key))?);
    configure_rotation(fixture, &new_key)?;
    let receipt = committed(&rotate(fixture, None)?)?;
    assert!(NodeDatabase::open_with_login_keys(fixture, NEW_KEY, Some(old)).is_err());
    retire_previous_key(fixture)?;
    let finished = Index::read(fixture, NEW_KEY, None)?;
    finished.expect_rotated_from(
        &started,
        receipt,
        MaintenanceOperation::LoginIndexRotateFinish,
    )?;
    assert_eq!(finished.state.previous(), None);
    refused(&rotate(fixture, None)?);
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
        let receipt = committed(&rotate(fixture, Some(&new_key))?)?;
        let started = Index::read(fixture, NEW_KEY, Some(old))?;
        started.expect_rotated_from(
            &before,
            receipt,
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
        refused(&rotate(fixture, None)?);
        assert_eq!(Index::read(fixture, NEW_KEY, Some(old))?, partial);

        let migrated = migrate(dormant, DORMANT_LOGIN, "dormant")?;
        assert_eq!(migrated.state.previous(), Some((1, 0)));
        assert_eq!(
            migrated.generations()?,
            BTreeMap::from([(active, 2), (dormant, 2)])
        );
        assert_eq!(migrated.credentials, before.credentials);
        let receipt = committed(&rotate(fixture, None)?)?;
        retire_previous_key(fixture)?;
        let finished = Index::read(fixture, NEW_KEY, None)?;
        finished.expect_rotated_from(
            &migrated,
            receipt,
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

/// Stores the tombstones of `RETIRED_ENTRIES` deleted accounts.
fn seed_tombstones(fixture: &NodeFixture) -> TestResult {
    let login_key = LoginIndexKey::from_bytes(fixture.configured_key("login_index_key_file")?);
    let database = NodeDatabase::open(fixture)?;
    let state = database.state();
    let revision = state.state_generation() + 1;
    let mut writes = Vec::new();
    for index in 0..RETIRED_ENTRIES {
        let mut id = [41; 16];
        id.get_mut(8..)
            .ok_or_else(|| failure("short account ID"))?
            .copy_from_slice(&index.to_be_bytes());
        let account = AccountRandomId::from_bytes(id).to_account_id();
        let row = PersistentRecordValue::new(
            TableId::Account,
            TOMBSTONE_RECORD_KIND,
            revision,
            0,
            None,
            Vec::new(),
            Vec::new(),
        )?;
        writes.push(RecordMutation::put(
            TableId::Account,
            KeyDeriver::account_key(account)?,
            1,
            None,
            row.encode()?,
        )?);
        let login = NormalizedLogin::prepare(&format!("retired{index:04}"))?;
        let key = LoginIndexStoredKey::new(
            1,
            derive_login_index(&login_key, fixture.network_id, &login)?,
        )?;
        let entry = LoginIndexValue::new(
            &key,
            LoginIndexValueKind::DeletionTombstone {
                deleted_account_id: account,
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
            resulting_state_generation: revision,
            state_advancing_plan_count: 1,
            expected_account_service_response_count: state.account_service_response_count(),
            resulting_account_service_response_count: state.account_service_response_count(),
        },
        1,
        StorageAccountingLimits {
            current_logical_database_bytes: state.logical_database_bytes(),
            current_backup_stream_bytes: state.backup_stream_bytes(),
            database_max_bytes: limits.database_max_bytes,
            backup_max_bytes: limits.backup_max_bytes,
        },
        writes,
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
    seed_tombstones(fixture)?;
    let old = fixture.configured_key("login_index_key_file")?;
    let before = Index::read(fixture, old, None)?;
    assert_eq!(before.entries.len() as u64, RETIRED_ENTRIES);
    let new_key = write_new_key(fixture)?;
    let receipt = committed(&rotate(fixture, Some(&new_key))?)?;
    let started = Index::read(fixture, NEW_KEY, Some(old))?;
    started.expect_rotated_from(
        &before,
        receipt,
        MaintenanceOperation::LoginIndexRotateStart,
    )?;
    assert_eq!(started.state.previous(), Some((1, RETIRED_ENTRIES)));
    configure_rotation(fixture, &new_key)?;
    refused(&rotate(fixture, None)?);
    assert_eq!(Index::read(fixture, NEW_KEY, Some(old))?, started);
    Ok(())
}
