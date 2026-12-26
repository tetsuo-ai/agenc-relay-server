//! What a restore keeps of each row, and the restore command from the backup to the installed
//! directory.

use std::collections::BTreeMap;
use std::error::Error;
use std::path::Path;

use agenc_relay_crypto::{LoginIndexKey, SigningKey, derive_login_index};
use agenc_relay_domain::{DurableMembership, PersistencePolicy, Role};
use agenc_relay_storage::federation_records::{FederationPeerRecord, PeerPhase};
use agenc_relay_storage::{
    AccountRecordBody, BackupDestination, BackupTrustKey, ChannelRecordBody, CommitOutcome,
    ExistingRecord, LoginIndexKeyState, LoginIndexStoredKey, LoginIndexValue, LoginIndexValueKind,
    PersistentRecordValue, ReadPlan, RecordMutation, RecordReference, RestoreCommandReceipt,
    RestoreCommandRequest, SealedRecord, StateDirectory, StorageAccountingLimits, StorageError,
    StorageMutationBatch, StorageMutationHead, StorageOpenConfig, StorageOwner, StoragePort,
    StoredKey, TableId, execute_restore_command, restored_record,
};
use agenc_relay_types::{
    AccountRandomId, NetworkId, NormalizedLogin, OpaqueCredentialId, ServerId, TransactionId,
    UserId, UtcSecond,
};

use crate::support::{
    TestDirectory, account_key_bytes, domain_body, initialized_live_fixture, key_for,
    live_open_config, protected_key_file, test_limits,
};

/// What a restore does to a valid row of one table.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Outcome {
    Kept,
    Changed,
    LeftOut,
}

fn outcome(table: TableId, key: &StoredKey, plaintext: &[u8]) -> Result<Outcome, StorageError> {
    Ok(match restored_record(table, key, plaintext)? {
        None => Outcome::LeftOut,
        Some(restored) if restored == plaintext => Outcome::Kept,
        Some(_) => Outcome::Changed,
    })
}

fn domain_row(table: TableId, kind: u16, revision: u64) -> Result<Vec<u8>, Box<dyn Error>> {
    let body = match table {
        TableId::FederationPeer => crate::federation_records::peer().encode()?,
        _ => domain_body(table, kind, vec![1])?,
    };
    let row = PersistentRecordValue::new(table, kind, revision, 1, None, Vec::new(), body)?;
    Ok(row.encode()?)
}

#[test]
fn a_restore_decides_on_every_table_and_kind_of_domain_row() -> Result<(), Box<dyn Error>> {
    use Outcome::{Changed, Kept, LeftOut};
    // One entry for each record kind, beginning with kind 1.
    let expected: [(TableId, &[Outcome]); 14] = [
        (TableId::Account, &[Changed]),
        (TableId::OpaqueRecord, &[Kept]),
        (TableId::NicknameReservation, &[Kept]),
        (TableId::SpentInvite, &[Kept]),
        (TableId::Session, &[LeftOut]),
        (TableId::Channel, &[Changed]),
        (TableId::ChannelName, &[Kept]),
        (TableId::FederationPeer, &[LeftOut]),
        (TableId::FederationOrigin, &[LeftOut]),
        (TableId::RequestResult, &[LeftOut; 2]),
        (TableId::EdgeOutbox, &[LeftOut]),
        (TableId::EdgeProjection, &[LeftOut; 2]),
        (TableId::Audit, &[Kept; 2]),
        (TableId::AuditCheckpoint, &[Kept]),
    ];
    for (table, outcomes) in expected {
        let key = key_for(table)?;
        for (kind, expected) in (1..).zip(outcomes) {
            assert_eq!(
                outcome(table, &key, &domain_row(table, kind, 1)?)?,
                *expected,
                "{table:?} {kind}"
            );
        }
    }
    let history = PersistentRecordValue::new(
        TableId::History,
        2,
        1,
        1,
        None,
        Vec::new(),
        crate::history_records::body(2)?,
    )?
    .encode()?;
    assert_eq!(
        outcome(TableId::History, &key_for(TableId::History)?, &history)?,
        Kept
    );
    Ok(())
}

#[test]
fn a_restore_keeps_finished_logins_and_leaves_out_control_rows() -> Result<(), Box<dyn Error>> {
    let network = NetworkId::from_bytes([70; 32]);
    let login_key = LoginIndexKey::from_bytes([71; 32]);
    let login = NormalizedLogin::prepare("restore-login")?;
    let index_key = LoginIndexStoredKey::new(1, derive_login_index(&login_key, network, &login)?)?;
    let account_id = AccountRandomId::from_bytes([1; 16]).to_account_id();
    for (kind, expected) in [
        (
            LoginIndexValueKind::Live {
                account_id,
                opaque_credential_id: OpaqueCredentialId::from_bytes([72; 32]),
            },
            Outcome::Kept,
        ),
        (
            LoginIndexValueKind::Deleted { expires_at: 73 },
            Outcome::Kept,
        ),
    ] {
        let value = LoginIndexValue::new(&index_key, kind)?.encode()?;
        assert_eq!(
            outcome(TableId::LoginIndex, &index_key.encode()?, &value)?,
            expected
        );
    }
    assert_eq!(
        outcome(
            TableId::LoginIndexKeyState,
            &StoredKey::new(agenc_relay_storage::LOGIN_INDEX_KEY_STATE_KEY.to_vec())?,
            &LoginIndexKeyState::stable(1, login_key.key_id(network))?.encode()?,
        )?,
        Outcome::Kept
    );
    // The new database writes control rows of its own, whatever these say.
    for table in [
        TableId::KeyCheck,
        TableId::StateMeta,
        TableId::IntegrityManifest,
        TableId::IntegrityCheckpoint,
        TableId::StorageConstruction,
    ] {
        assert_eq!(
            outcome(table, &StoredKey::new(vec![1; 8])?, &[1; 32])?,
            Outcome::LeftOut,
            "{table:?}"
        );
    }
    Ok(())
}

#[test]
fn a_restored_account_gets_the_next_revision_and_session_generation() -> Result<(), Box<dyn Error>>
{
    let key = StoredKey::new(account_key_bytes(4))?;
    let account = |revision: u64, generation: u64| -> Result<Vec<u8>, Box<dyn Error>> {
        let mut account =
            AccountRecordBody::decode(&crate::domain_records::live_body(TableId::Account, 4)?)?;
        account.revision = agenc_relay_types::Revision::new(revision);
        account.session_generation = agenc_relay_types::Generation::new(generation);
        Ok(PersistentRecordValue::new(
            TableId::Account,
            1,
            revision,
            generation,
            None,
            Vec::new(),
            AccountRecordBody::encode(&account)?,
        )?
        .encode()?)
    };
    let restored = restored_record(TableId::Account, &key, &account(9, 4)?)?
        .ok_or("the account was left out")?;
    let restored = PersistentRecordValue::decode(TableId::Account, &restored)?;
    assert_eq!((restored.revision(), restored.generation()), (10, 5));
    let body = AccountRecordBody::decode(restored.body())?;
    assert_eq!(body.revision.get(), 10);
    assert_eq!(body.session_generation.get(), 5);

    for exhausted in [account(u64::MAX, 4)?, account(9, u64::MAX)?] {
        assert_eq!(
            restored_record(TableId::Account, &key, &exhausted),
            Err(StorageError::Overflow)
        );
    }
    Ok(())
}

#[test]
fn a_restored_channel_has_no_members_invitations_or_session_references()
-> Result<(), Box<dyn Error>> {
    let mut channel =
        ChannelRecordBody::decode(&crate::domain_records::live_body(TableId::Channel, 4)?)?;
    channel.revision = agenc_relay_types::Revision::new(4);
    channel.admin_quarantined = true;
    channel.memberships = vec![DurableMembership {
        user_id: UserId::from_bytes([5; 16]),
        account_id: None,
        session_role: Role::Member,
        effective_role: Role::Member,
        membership_revision: channel.revision,
        joined_at: UtcSecond::from_unix_seconds(1),
    }];
    let key = StoredKey::new(channel.channel_id.as_bytes().to_vec())?;
    let row = |channel: &agenc_relay_domain::DurableChannel, revision: u64| {
        PersistentRecordValue::new(
            TableId::Channel,
            1,
            revision,
            0,
            None,
            vec![
                RecordReference::new(TableId::Account, StoredKey::new(account_key_bytes(1))?)?,
                RecordReference::new(TableId::Session, StoredKey::new(vec![b's'; 16])?)?,
            ],
            ChannelRecordBody::encode(channel)?,
        )?
        .encode()
    };
    let restored = restored_record(TableId::Channel, &key, &row(&channel, 4)?)?
        .ok_or("the channel was left out")?;
    let restored = PersistentRecordValue::decode(TableId::Channel, &restored)?;
    assert_eq!(restored.revision(), 5);
    let tables = restored
        .references()
        .iter()
        .map(RecordReference::table)
        .collect::<Vec<_>>();
    assert_eq!(tables, [TableId::Account]);
    let body = ChannelRecordBody::decode(restored.body())?;
    assert_eq!(body.revision.get(), 5);
    assert!(body.memberships.is_empty());
    // What an operator has closed stays closed.
    assert!(body.admin_quarantined);

    // A row that is not the row of its own channel is damaged, not one to leave out.
    assert_eq!(
        restored_record(TableId::Channel, &key, &row(&channel, 3)?),
        Err(StorageError::StaleState)
    );
    assert_eq!(
        restored_record(
            TableId::Channel,
            &StoredKey::new(vec![9; 16])?,
            &row(&channel, 4)?
        ),
        Err(StorageError::StaleState)
    );
    channel.revision = agenc_relay_types::Revision::new(u64::MAX);
    assert_eq!(
        restored_record(TableId::Channel, &key, &row(&channel, u64::MAX)?),
        Err(StorageError::Overflow)
    );

    channel.revision = agenc_relay_types::Revision::new(4);
    channel.persistence = PersistencePolicy::Ephemeral;
    channel.role_grants.clear();
    assert_eq!(
        restored_record(TableId::Channel, &key, &row(&channel, 4)?)?,
        None
    );
    Ok(())
}

#[test]
fn a_restored_edge_is_locked_out_as_before_and_new_for_the_rest() -> Result<(), Box<dyn Error>> {
    let table = TableId::FederationPeer;
    let locked_out = FederationPeerRecord {
        quarantined: true,
        ..crate::federation_records::peer()
    };
    let body = locked_out.encode()?;
    let row = PersistentRecordValue::new(table, 1, 7, 0, None, Vec::new(), body)?;
    let restored = restored_record(table, &key_for(table)?, &row.encode()?)?;
    let restored = restored.ok_or("the edge was left out")?;
    let restored = PersistentRecordValue::decode(table, &restored)?;
    assert_eq!((restored.revision(), restored.generation()), (7, 0));
    assert_eq!(
        FederationPeerRecord::decode(restored.body())?,
        FederationPeerRecord {
            server_incarnation: [0; 16],
            recovery_epoch: [0; 16],
            phase: PeerPhase::Clean,
            projection_generation: 1,
            next_delivery_sequence: 0,
            cursor: None,
            active_entry_count: 0,
            pending_generation: None,
            snapshot_required: false,
            quarantined: true,
        }
    );
    Ok(())
}

#[test]
fn stopped_daemon_restore_installs_and_reverifies_a_signed_backup() -> Result<(), Box<dyn Error>> {
    let source = initialized_live_fixture()?;
    let owner = StorageOwner::start(live_open_config(StateDirectory::open(
        source.directory.path(),
    )?))?;
    let backup_directory = TestDirectory::create()?;
    let signing_key = SigningKey::from_seed(&[151; 64]);
    let fingerprint = signing_key.public_key().fingerprint();
    let backup_name = "restore-source.agenc";
    let backup_path = backup_directory.path().join(backup_name);
    owner
        .port()
        .try_backup(
            BackupDestination::new(backup_directory.path(), backup_name)?,
            signing_key,
            1_000,
            [152; 16],
        )?
        .wait()?;
    owner.shutdown()?;

    let command_directory = TestDirectory::create()?;
    let source_master =
        protected_key_file(command_directory.path(), "source-master.key", [207; 32])?;
    let source_guard = protected_key_file(command_directory.path(), "source-guard.key", [208; 32])?;
    let login_key = protected_key_file(command_directory.path(), "login.key", [203; 32])?;
    let target_guard = protected_key_file(command_directory.path(), "target-guard.key", [153; 32])?;
    let output = command_directory.path().join("restored-state");
    let trusted = BackupTrustKey::new(fingerprint, 900, 1_100)?;
    let request = || RestoreCommandRequest {
        network_id: NetworkId::from_bytes([201; 32]),
        server_id: ServerId::from_bytes([202; 16]),
        current_state_directory: source.directory.path().to_path_buf(),
        current_master_key_file: source_master.clone(),
        current_rollback_guard_key_file: source_guard.clone(),
        backup_path: backup_path.clone(),
        source_master_key_file: source_master.clone(),
        source_rollback_guard_key_file: source_guard.clone(),
        login_index_key_file: login_key.clone(),
        login_index_previous_key_file: None,
        output_state_directory: output.clone(),
        target_rollback_guard_key_file: target_guard.clone(),
        target_master_key_file: None,
        resume: false,
        trusted_backup_keys: vec![trusted],
        limits: test_limits(),
    };
    let locked_owner = StorageOwner::start(live_open_config(StateDirectory::open(
        source.directory.path(),
    )?))?;
    let mut locked_current = request();
    locked_current.output_state_directory = command_directory.path().join("locked-current");
    assert_eq!(
        execute_restore_command(locked_current),
        Err(StorageError::WriterLocked)
    );
    locked_owner.shutdown()?;

    let divergent = initialized_live_fixture()?;
    let mut mismatched_current = request();
    mismatched_current.current_state_directory = divergent.directory.path().to_path_buf();
    mismatched_current.output_state_directory = command_directory.path().join("mismatched-current");
    assert_eq!(
        execute_restore_command(mismatched_current),
        Err(StorageError::StaleState)
    );

    let receipt =
        execute_restore_command(request()).map_err(|e| format!("restore command failed: {e:?}"))?;
    assert_eq!(receipt.output_state_directory, output);
    assert_eq!(receipt.current_state_generation, Some(0));
    assert_eq!(receipt.source_state_generation, 0);
    assert_eq!(receipt.target_state_generation, 0);
    assert_ne!(receipt.source_recovery_epoch, receipt.target_recovery_epoch);
    assert_ne!(
        receipt.source_server_incarnation,
        receipt.target_server_incarnation
    );
    assert!(
        receipt
            .output_state_directory
            .join("database.redb")
            .is_file()
    );

    let mut resumed = request();
    resumed.resume = true;
    assert_eq!(execute_restore_command(resumed)?, receipt);

    // A restore that was stopped before the rename leaves a finished staging directory.
    let staging = command_directory
        .path()
        .join(".restored-state.agenc-construction-v1");
    std::fs::rename(&output, &staging)?;
    let mut finished = request();
    finished.resume = true;
    assert_eq!(execute_restore_command(finished)?, receipt);
    assert!(output.join("database.redb").is_file());
    assert!(!staging.exists());

    Ok(())
}

/// Body sizes of the audit rows that the restore below copies: more than one transaction of a
/// restore holds in total, and at the end one row that is larger than such a transaction.
fn large_bodies() -> Vec<usize> {
    let mut bodies = vec![40_000; 100];
    bodies.push(8_400_000);
    bodies
}

/// The server was running when the backup was made, so the backup also holds the manifests of
/// new, replaced and deleted rows.
#[test]
fn a_restore_copies_many_large_rows_from_a_running_server() -> Result<(), Box<dyn Error>> {
    let source = initialized_live_fixture()?;
    let owner = StorageOwner::start(live_open_config(StateDirectory::open(
        source.directory.path(),
    )?))?;
    let port = owner.port();
    let mut accounting = source.accounting();
    let accounts = [1, 2, 3].map(account_key_bytes);
    let mut sequence = 0;
    let mut commit = |mutations: Vec<RecordMutation>| -> Result<(), Box<dyn Error>> {
        commit(&port, &mut accounting, sequence, mutations)?;
        sequence += 1;
        Ok(())
    };
    let account_row = domain_row(TableId::Account, 1, 1)?;
    commit(
        accounts
            .iter()
            .map(|key| {
                RecordMutation::put(
                    TableId::Account,
                    StoredKey::new(key.clone())?,
                    1,
                    None,
                    account_row.clone(),
                )
            })
            .collect::<Result<_, _>>()?,
    )?;
    let [replaced, deleted, _] = &accounts;
    commit(vec![
        RecordMutation::put(
            TableId::Account,
            StoredKey::new(replaced.clone())?,
            1,
            Some(existing(&port, TableId::Account, replaced)?),
            account_row.clone(),
        )?,
        RecordMutation::delete(
            TableId::Account,
            StoredKey::new(deleted.clone())?,
            existing(&port, TableId::Account, deleted)?,
        ),
    ])?;
    let mut expected = BTreeMap::new();
    let mut rows = Vec::new();
    for (index, body_bytes) in large_bodies().into_iter().enumerate() {
        let key = u64::try_from(index)?.to_be_bytes().to_vec();
        let row = PersistentRecordValue::new(
            TableId::Audit,
            1,
            1,
            0,
            None,
            Vec::new(),
            vec![u8::try_from(index)?; body_bytes],
        )?
        .encode()?;
        rows.push(RecordMutation::put(
            TableId::Audit,
            StoredKey::new(key.clone())?,
            1,
            None,
            row.clone(),
        )?);
        expected.insert(key, row);
    }
    commit(rows)?;
    let directory = TestDirectory::create()?;
    let signing_key = SigningKey::from_seed(&[151; 64]);
    let trusted = BackupTrustKey::new(signing_key.public_key().fingerprint(), 900, 1_100)?;
    port.try_backup(
        BackupDestination::new(directory.path(), "large.agenc")?,
        signing_key,
        1_000,
        [152; 16],
    )?
    .wait()?;
    owner.shutdown()?;

    let (receipt, restored) = restore_and_start(directory.path(), "large.agenc", trusted)?;
    assert_eq!(receipt.source_state_generation, 3);

    let binding = restored.recovered_state().database_binding();
    let generation = restored.recovered_state().storage_key_generation();
    assert_eq!(generation, 2);
    assert_eq!(
        restored
            .recovered_state()
            .table_record_count(TableId::Account),
        2
    );
    let port = restored.port();
    let master_key =
        live_open_config(StateDirectory::open(TestDirectory::create()?.path())?).storage_master_key;
    for (key, row) in &expected {
        let key = StoredKey::new(key.clone())?;
        let read = port
            .try_read(ReadPlan::exact(TableId::Audit, key.clone()))?
            .wait()?;
        let record = read.records.first().ok_or("an audit row is missing")?;
        let opened = SealedRecord::decode(&record.sealed_record)?.open(
            &master_key,
            binding,
            TableId::Audit,
            1,
            generation,
            &key,
        )?;
        assert_eq!(opened.expose_for_storage_codec(), row);
    }
    restored.shutdown()?;
    Ok(())
}

/// Restores a backup of the live fixture in the directory that contains it, without the database
/// it was made from, and starts the storage on the result.
pub(crate) fn restore_and_start(
    directory: &Path,
    backup: &str,
    trusted: BackupTrustKey,
) -> Result<(RestoreCommandReceipt, StorageOwner), Box<dyn Error>> {
    let output = directory.join("restored-state");
    let receipt = execute_restore_command(RestoreCommandRequest {
        network_id: NetworkId::from_bytes([201; 32]),
        server_id: ServerId::from_bytes([202; 16]),
        current_state_directory: directory.join("absent"),
        current_master_key_file: directory.join("absent-key"),
        current_rollback_guard_key_file: directory.join("absent-key"),
        backup_path: directory.join(backup),
        source_master_key_file: protected_key_file(directory, "master", [207; 32])?,
        source_rollback_guard_key_file: protected_key_file(directory, "guard", [208; 32])?,
        login_index_key_file: protected_key_file(directory, "login", [203; 32])?,
        login_index_previous_key_file: None,
        output_state_directory: output.clone(),
        target_rollback_guard_key_file: protected_key_file(directory, "target-guard", [153; 32])?,
        target_master_key_file: None,
        resume: false,
        trusted_backup_keys: vec![trusted],
        limits: test_limits(),
    })?;
    let restored = StorageOwner::start(StorageOpenConfig {
        rollback_guard_root_key: agenc_relay_crypto::RollbackGuardRootKey::from_bytes([153; 32]),
        ..live_open_config(StateDirectory::open(&output)?)
    })?;
    Ok((receipt, restored))
}

/// Commits one batch behind `sequence` earlier ones.
fn commit(
    port: &StoragePort,
    accounting: &mut StorageAccountingLimits,
    sequence: u64,
    mutations: Vec<RecordMutation>,
) -> Result<(), Box<dyn Error>> {
    let batch = StorageMutationBatch::new(
        StorageMutationHead {
            transaction_id: TransactionId::from_bytes([u8::try_from(sequence)?; 16]),
            expected_storage_commit_sequence: sequence,
            expected_state_generation: sequence,
            advances_state: true,
        },
        *accounting,
        mutations,
        Vec::new(),
    )?;
    accounting.current_logical_database_bytes = batch.resulting_logical_database_bytes();
    accounting.current_backup_stream_bytes = batch.resulting_backup_stream_bytes();
    match port.try_commit(batch)?.wait()? {
        CommitOutcome::Committed(_) => Ok(()),
        CommitOutcome::Rejected(error) => Err(error.into()),
        CommitOutcome::Indeterminate => Err("the commit was indeterminate".into()),
    }
}

/// Describes the row that a mutation replaces or deletes.
fn existing(
    port: &StoragePort,
    table: TableId,
    key: &[u8],
) -> Result<ExistingRecord, Box<dyn Error>> {
    let read = port
        .try_read(ReadPlan::exact(table, StoredKey::new(key.to_vec())?))?
        .wait()?;
    let record = read.records.first().ok_or("the row is missing")?;
    let sealed = SealedRecord::decode(&record.sealed_record)?;
    Ok(ExistingRecord::new(
        sealed.record_schema(),
        sealed.record_id()?,
        record.sealed_record.len(),
    )?)
}
