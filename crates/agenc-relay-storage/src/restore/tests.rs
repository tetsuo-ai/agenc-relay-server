//! Restores of one small backup, refused, stopped at every write and continued.

use std::collections::BTreeSet;
use std::fs::OpenOptions;
use std::io::{Cursor, Write as _};
use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _, PermissionsExt as _, symlink};
use std::sync::atomic::{AtomicU64, Ordering};

use agenc_relay_crypto::{DatabaseBinding, SigningKey};
use agenc_relay_domain::{DurableMembership, PersistencePolicy, Role};
use agenc_relay_types::{AccountRandomId, ChannelName, UserId, UtcSecond};

use super::source::read_frame_at;
use super::*;
use crate::backup::BACKUP_TRAILER_FRAME_BYTES;
use crate::construction::StorageOperation;
use crate::domain_records::fixtures;
use crate::fault::stop_everywhere;
use crate::records::hashed_row_key;
use crate::{
    BackupDestination, BackupRecord, BackupStreamWriter, BulkWrite, ChannelRecordBody,
    CommitOutcome, FilesystemCause, InitialStorageRecord, LIVE_RECORD_KIND, LoginIndexKeyState,
    PersistentRecordValue, ReadPlan, RecordMutation, RecordReference, RollbackGuard,
    SCHEMA_GENERATION, StorageAccountingLimits, StorageFaultBoundary, StorageFaultCase,
    StorageFaultSite, StorageInitializationConfig, StorageInitializationOutcome,
    StorageMutationBatch, StorageMutationHead, StorageOwner, StorageSealContext, StoredKey,
    initialize_storage,
};

const NETWORK: [u8; 32] = [1; 32];
const SERVER: [u8; 16] = [2; 16];
const LOGIN_KEY: [u8; 32] = [3; 32];
const SOURCE_MASTER: [u8; 32] = [4; 32];
const SOURCE_GUARD: [u8; 32] = [5; 32];
const TARGET_MASTER: [u8; 32] = [6; 32];
const TARGET_GUARD: [u8; 32] = [7; 32];
const SIGNER: [u8; 64] = [8; 64];
/// Rows of one transaction in these tests, so that the small backup needs several.
const FEW_ROWS: usize = 3;
/// The tables that hold rows in the source or in a restored database.
const TABLES: [TableId; 14] = [
    TableId::Account,
    TableId::NicknameReservation,
    TableId::Channel,
    TableId::ChannelName,
    TableId::Audit,
    TableId::LoginIndexKeyState,
    TableId::StorageConstruction,
    TableId::StorageOperation,
    TableId::Roster,
    TableId::Conversation,
    TableId::KeyPackage,
    TableId::ConversationState,
    TableId::ConversationData,
    TableId::OneTimeKeyPackage,
];

static SEQUENCE: AtomicU64 = AtomicU64::new(0);

type Row = (TableId, Vec<u8>, Vec<u8>);

/// A stopped server with a signed backup of its exact state, and all key files of a restore.
struct Fixture {
    root: PathBuf,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _removed = std::fs::remove_dir_all(&self.root);
    }
}

impl Fixture {
    /// Creates an empty private directory with the key files in it.
    fn without_source() -> Result<Self, StorageError> {
        let sequence = SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!("restore-{}-{sequence}", std::process::id()));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&root)
            .map_err(crate::filesystem_rejected)?;
        let fixture = Self { root };
        for (name, secret) in [
            ("login", LOGIN_KEY),
            ("source-master", SOURCE_MASTER),
            ("source-guard", SOURCE_GUARD),
            ("target-master", TARGET_MASTER),
            ("target-guard", TARGET_GUARD),
        ] {
            write_file(&fixture.path(name), 0o600, &secret)?;
        }
        Ok(fixture)
    }

    fn create() -> Result<Self, StorageError> {
        let fixture = Self::without_source()?;
        let source = fixture.path("source");
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&source)
            .map_err(crate::filesystem_rejected)?;
        let network_id = NetworkId::from_bytes(NETWORK);
        let login_state =
            LoginIndexKeyState::stable(1, LoginIndexKey::from_bytes(LOGIN_KEY).key_id(network_id))?;
        let outcome = initialize_storage(StorageInitializationConfig {
            state_directory: StateDirectory::open(&source)?,
            header_tbs: DatabaseHeaderTbs {
                server_incarnation: ServerIncarnation::from_bytes([9; 16]),
                database_instance_id: DatabaseId::from_bytes([10; 16]),
                storage_key_generation: 1,
                recovery_epoch: RecoveryEpoch::from_bytes([11; 16]),
                network_id,
                server_id: ServerId::from_bytes(SERVER),
                schema_generation: SCHEMA_GENERATION,
            },
            storage_master_key: StorageMasterKey::from_bytes(SOURCE_MASTER),
            rollback_guard_root_key: RollbackGuardRootKey::from_bytes(SOURCE_GUARD),
            initial_records: vec![InitialStorageRecord::new(
                TableId::LoginIndexKeyState,
                StoredKey::new(crate::LOGIN_INDEX_KEY_STATE_KEY.to_vec())?,
                1,
                login_state.encode()?,
            )?],
            state_generation: 1,
            limits: limits(),
        })?;
        let StorageInitializationOutcome::Complete {
            logical_database_bytes,
            backup_stream_bytes,
            ..
        } = outcome
        else {
            return Err(StorageError::Unavailable);
        };
        let owner = StorageOwner::start(open_config(&source, SOURCE_MASTER, SOURCE_GUARD)?)?;
        let batch = StorageMutationBatch::new(
            StorageMutationHead {
                transaction_id: agenc_relay_types::TransactionId::from_bytes([12; 16]),
                expected_storage_commit_sequence: 0,
                expected_state_generation: 1,
                advances_state: true,
            },
            StorageAccountingLimits {
                current_logical_database_bytes: logical_database_bytes,
                current_bulk_database_bytes: 0,
                current_backup_stream_bytes: backup_stream_bytes,
                database_max_bytes: limits().database_max_bytes,
                backup_max_bytes: limits().backup_max_bytes,
            },
            source_mutations()?,
            source_bulk_writes()?,
        )?;
        assert!(matches!(
            owner.port().try_commit(batch)?.wait()?,
            CommitOutcome::Committed(_)
        ));
        // The backup is taken after a clean restart, so that the server can stop again without
        // a change to its state.
        owner.shutdown()?;
        let owner = StorageOwner::start(open_config(&source, SOURCE_MASTER, SOURCE_GUARD)?)?;
        for (name, id) in [("backup", 1), ("other-backup", 2)] {
            owner
                .port()
                .try_backup(
                    BackupDestination::new(&fixture.root, name)?,
                    SigningKey::from_seed(&SIGNER),
                    1_000,
                    [id; 16],
                )?
                .wait()?;
        }
        owner.shutdown()?;
        Ok(fixture)
    }

    fn path(&self, name: &str) -> PathBuf {
        self.root.join(name)
    }

    fn staging(&self, name: &str) -> PathBuf {
        self.path(&format!(".{name}{STAGING_SUFFIX}"))
    }

    fn request(&self, output: &str, resume: bool) -> Result<RestoreCommandRequest, StorageError> {
        Ok(RestoreCommandRequest {
            network_id: NetworkId::from_bytes(NETWORK),
            server_id: ServerId::from_bytes(SERVER),
            current_state_directory: self.path("absent"),
            current_master_key_file: self.path("source-master"),
            current_rollback_guard_key_file: self.path("source-guard"),
            backup_path: self.path("backup"),
            source_master_key_file: self.path("source-master"),
            source_rollback_guard_key_file: self.path("source-guard"),
            login_index_key_file: self.path("login"),
            login_index_previous_key_file: None,
            output_state_directory: self.path(output),
            target_rollback_guard_key_file: self.path("target-guard"),
            target_master_key_file: Some(self.path("target-master")),
            resume,
            trusted_backup_keys: vec![BackupTrustKey::new(
                SigningKey::from_seed(&SIGNER).public_key().fingerprint(),
                0,
                u64::MAX,
            )?],
            limits: limits(),
        })
    }

    fn run(
        &self,
        output: &str,
        resume: bool,
        faults: &StorageFaultInjector,
    ) -> Result<RestoreCommandReceipt, StorageError> {
        run_restore(&self.request(output, resume)?, faults, FEW_ROWS)
    }

    fn open_backup(&self) -> Result<RestoreSource<File>, StorageError> {
        let request = self.request("unused", false)?;
        RestoreSecrets::load(&request)?.open_source(&request, limits())
    }

    /// The rows of a restored database, without what differs between two restores of one backup:
    /// the keys that are hashes of the content, and the record that names the restore.
    fn restored_rows(&self, output: &str) -> Result<Vec<Row>, StorageError> {
        let mut rows = database_rows(&self.path(output), TARGET_MASTER, TARGET_GUARD)?;
        for (table, key, plaintext) in &mut rows {
            match table {
                TableId::NicknameReservation | TableId::ChannelName => key.clear(),
                TableId::StorageOperation => {
                    key.clear();
                    plaintext.clear();
                }
                _ => {}
            }
        }
        Ok(rows)
    }
}

fn limits() -> StorageEngineLimits {
    StorageEngineLimits {
        redb_cache_bytes: 8 * 1_048_576,
        fixed_reserve_bytes: 64 * 1_048_576,
        reserve_percent: 1,
        database_max_bytes: 1_073_741_824,
        backup_max_bytes: 1_073_741_824,
        integrity_checkpoint_manifests: 10_000,
    }
}

fn open_config(
    directory: &Path,
    master_key: [u8; 32],
    guard_key: [u8; 32],
) -> Result<StorageOpenConfig, StorageError> {
    Ok(StorageOpenConfig {
        expected_network_id: NetworkId::from_bytes(NETWORK),
        expected_server_id: ServerId::from_bytes(SERVER),
        state_directory: StateDirectory::open(directory)?,
        storage_master_key: StorageMasterKey::from_bytes(master_key),
        rollback_guard_root_key: RollbackGuardRootKey::from_bytes(guard_key),
        login_index_key: LoginIndexKey::from_bytes(LOGIN_KEY),
        previous_login_index_key: None,
        limits: limits(),
    })
}

fn write_file(path: &Path, mode: u32, bytes: &[u8]) -> Result<(), StorageError> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(path)
        .map_err(crate::filesystem_rejected)?;
    file.write_all(bytes).map_err(crate::filesystem_rejected)
}

/// Opens a database as a server would and returns the rows of [`TABLES`].
fn database_rows(
    directory: &Path,
    master_key: [u8; 32],
    guard_key: [u8; 32],
) -> Result<Vec<Row>, StorageError> {
    with_engine(open_config(directory, master_key, guard_key)?, |engine| {
        engine.verify_completely()?;
        let mut rows = Vec::new();
        for table in TABLES {
            let every_key = ReadPlan::range(
                table,
                StoredKey::new(vec![0])?,
                StoredKey::new(vec![u8::MAX; 64])?,
                100,
                crate::MAX_RANGE_READ_BYTES,
            )?;
            for record in engine.read(&every_key)?.records {
                let (_stored, opened) = engine
                    .open_row(table, &record.key)?
                    .ok_or(StorageError::StaleState)?;
                rows.push((
                    table,
                    record.key.as_bytes().to_vec(),
                    opened.expose_for_storage_codec().to_vec(),
                ));
            }
        }
        Ok(rows)
    })
}

fn live(
    table: TableId,
    references: Vec<RecordReference>,
    body: Vec<u8>,
) -> Result<PersistentRecordValue, StorageError> {
    PersistentRecordValue::new(table, LIVE_RECORD_KIND, 1, 1, None, references, body)
}

/// Two accounts, a reserved nickname, a registered and a temporary channel, three audit rows,
/// and one row of each tracked table whose contents this crate does not know.
fn source_mutations() -> Result<Vec<RecordMutation>, StorageError> {
    let account_key = |seed: u8| {
        StoredKey::new(
            AccountRandomId::from_bytes([seed; 16])
                .to_text()
                .into_bytes(),
        )
    };
    let mut values = Vec::new();
    for seed in [1, 2] {
        values.push((
            Some(account_key(seed)?),
            live(
                TableId::Account,
                Vec::new(),
                fixtures::live_body(TableId::Account, seed)?,
            )?,
        ));
    }
    values.push((
        None,
        live(
            TableId::NicknameReservation,
            vec![RecordReference::new(TableId::Account, account_key(1)?)?],
            b"Nickname".to_vec(),
        )?,
    ));
    for (seed, spelling, persistence) in [
        (3, "#kept", PersistencePolicy::Registered),
        (4, "#temporary", PersistencePolicy::Ephemeral),
    ] {
        let mut channel = fixtures::channel(seed)?;
        channel.name = ChannelName::parse(spelling).map_err(|_| StorageError::InvalidEncoding)?;
        channel.persistence = persistence;
        if persistence == PersistencePolicy::Ephemeral {
            channel.role_grants.clear();
            channel.memberships.push(DurableMembership {
                user_id: UserId::from_bytes([seed; 16]),
                account_id: None,
                session_role: Role::Owner,
                effective_role: Role::Owner,
                membership_revision: channel.revision,
                joined_at: UtcSecond::from_unix_seconds(1),
            });
        }
        let key = StoredKey::new(channel.channel_id.as_bytes().to_vec())?;
        values.push((
            Some(key.clone()),
            live(
                TableId::Channel,
                Vec::new(),
                ChannelRecordBody::encode(&channel)?,
            )?,
        ));
        values.push((
            None,
            live(
                TableId::ChannelName,
                vec![RecordReference::new(TableId::Channel, key)?],
                fixtures::channel_name_body(seed, spelling)?,
            )?,
        ));
    }
    for sequence in 1_u64..=3 {
        values.push((
            Some(StoredKey::new(sequence.to_be_bytes().to_vec())?),
            live(TableId::Audit, Vec::new(), vec![1; 100])?,
        ));
    }
    let master_key = StorageMasterKey::from_bytes(SOURCE_MASTER);
    let context = StorageSealContext::new(
        &master_key,
        DatabaseBinding::new(
            NetworkId::from_bytes(NETWORK),
            ServerId::from_bytes(SERVER),
            ServerIncarnation::from_bytes([9; 16]),
            DatabaseId::from_bytes([10; 16]),
        ),
        1,
    )?;
    let known = values.into_iter().map(|(key, value)| {
        let key = match key {
            Some(key) => key,
            None => hashed_row_key(&value, &context)?.ok_or(StorageError::StaleState)?,
        };
        RecordMutation::put(value.table(), key, 1, None, value.encode()?)
    });
    let opaque = [TableId::Roster, TableId::Conversation, TableId::KeyPackage].map(|table| {
        let key = StoredKey::new(vec![table as u8; 32])?;
        RecordMutation::put(table, key, 1, None, vec![table as u8; 700])
    });
    known.chain(opaque).collect()
}

/// One small and one large row of each bulk table.
fn source_bulk_writes() -> Result<Vec<BulkWrite>, StorageError> {
    TableId::ALL
        .into_iter()
        .filter(|table| table.is_bulk())
        .flat_map(|table| [(table, 1, 100), (table, 2, 50_000)])
        .map(|(table, key, bytes)| {
            BulkWrite::put(table, StoredKey::new(vec![key])?, vec![key; bytes])
        })
        .collect()
}

#[test]
fn a_restore_leaves_out_temporary_channels_and_derives_hashed_keys_anew() -> Result<(), StorageError>
{
    let fixture = Fixture::create()?;
    let receipt = fixture.run("output", false, &StorageFaultInjector::disabled())?;
    assert_eq!(receipt.source_state_generation, 2);
    assert_eq!(receipt.target_state_generation, 2);
    assert_eq!(receipt.current_state_generation, None);

    let source = database_rows(&fixture.path("source"), SOURCE_MASTER, SOURCE_GUARD)?;
    let target = database_rows(&fixture.path("output"), TARGET_MASTER, TARGET_GUARD)?;
    let count = |rows: &[Row], table| rows.iter().filter(|(found, ..)| *found == table).count();
    for (table, in_source, in_target) in [
        (TableId::Account, 2, 2),
        (TableId::NicknameReservation, 1, 1),
        (TableId::Channel, 2, 1),
        (TableId::ChannelName, 2, 1),
        (TableId::Audit, 3, 3),
        (TableId::LoginIndexKeyState, 1, 1),
        (TableId::StorageConstruction, 0, 0),
        (TableId::StorageOperation, 0, 1),
        (TableId::Roster, 1, 1),
        (TableId::Conversation, 1, 1),
        (TableId::KeyPackage, 1, 1),
        (TableId::ConversationState, 2, 0),
        (TableId::ConversationData, 2, 0),
        (TableId::OneTimeKeyPackage, 2, 0),
    ] {
        assert_eq!(count(&source, table), in_source, "{table:?}");
        assert_eq!(count(&target, table), in_target, "{table:?}");
    }
    let row = |rows: &[Row], table| rows.iter().find(|(found, ..)| *found == table).cloned();
    let (_, source_key, source_nickname) =
        row(&source, TableId::NicknameReservation).ok_or(StorageError::StaleState)?;
    let (_, target_key, target_nickname) =
        row(&target, TableId::NicknameReservation).ok_or(StorageError::StaleState)?;
    assert_eq!(source_nickname, target_nickname);
    assert_ne!(source_key, target_key);
    for table in [TableId::Roster, TableId::Conversation, TableId::KeyPackage] {
        assert_eq!(row(&source, table), row(&target, table), "{table:?}");
    }
    let restored = open_config(&fixture.path("output"), TARGET_MASTER, TARGET_GUARD)?;
    let (state, database_instance_id) = with_engine(restored, |engine| {
        let header = *engine.boundary()?.header.tbs();
        Ok((engine.startup_scan()?, header.database_instance_id))
    })?;
    assert_eq!(state.bulk_database_bytes(), 0);
    let (_, operation_key, operation) =
        row(&target, TableId::StorageOperation).ok_or(StorageError::StaleState)?;
    assert_eq!(operation_key, receipt.storage_operation_id.as_bytes());
    assert_eq!(
        StorageOperation::decode(&operation)?,
        fixture.open_backup()?.operation(database_instance_id)
    );
    Ok(())
}

/// The records of the restores before it are in a database too. Its own is before or behind them.
#[test]
fn a_database_knows_the_backup_of_its_own_restore() -> Result<(), StorageError> {
    let fixture = Fixture::create()?;
    let earlier = fixture.run("first", false, &StorageFaultInjector::disabled())?;
    let first = open_config(&fixture.path("first"), TARGET_MASTER, TARGET_GUARD)?;
    let owner = StorageOwner::start(first)?;
    assert_eq!(owner.recovered_state().restored_backup_time(), Some(1_000));
    let later = BackupDestination::new(&fixture.root, "later")?;
    let signer = SigningKey::from_seed(&SIGNER);
    owner
        .port()
        .try_backup(later, signer, 2_000, [3; 16])?
        .wait()?;
    owner.shutdown()?;

    let guard = [77; 32];
    write_file(&fixture.path("next-guard"), 0o600, &guard)?;
    let mut orders = BTreeSet::new();
    let mut names = (2..).map(|number| format!("restore-{number}"));
    while orders.len() < 2 {
        let name = names.next().ok_or(StorageError::Overflow)?;
        let request = RestoreCommandRequest {
            backup_path: fixture.path("later"),
            source_master_key_file: fixture.path("target-master"),
            source_rollback_guard_key_file: fixture.path("target-guard"),
            target_rollback_guard_key_file: fixture.path("next-guard"),
            ..fixture.request(&name, false)?
        };
        let own = run_restore(&request, &StorageFaultInjector::disabled(), FEW_ROWS)?;
        let restored = open_config(&fixture.path(&name), TARGET_MASTER, guard)?;
        let state = with_engine(restored, |engine| engine.startup_scan())?;
        assert_eq!(state.table_record_count(TableId::StorageOperation), 2);
        assert_eq!(state.restored_backup_time(), Some(2_000));
        let [own, earlier] = [&own, &earlier].map(|run| run.storage_operation_id.as_bytes());
        orders.insert(own.cmp(earlier));
    }
    Ok(())
}

/// Stops a restore before and after everything it does to the disk, each time in a new output
/// directory, and continues it. The result is always the same database.
#[test]
fn a_restore_stopped_anywhere_continues_to_the_same_rows() -> Result<(), StorageError> {
    let fixture = Fixture::create()?;
    fixture.run("whole", false, &StorageFaultInjector::disabled())?;
    let expected = fixture.restored_rows("whole")?;
    let stops = stop_everywhere(|case, occurrence| {
        stop_and_continue(&fixture, case, occurrence, &expected)
    })?;
    for (case, stops) in stops {
        let reached = !matches!(
            case.site,
            StorageFaultSite::BackupRecord
                | StorageFaultSite::BackupFileSync
                | StorageFaultSite::BackupRename
                | StorageFaultSite::BackupDirectorySync
                | StorageFaultSite::LoginIndexRotationStart
                | StorageFaultSite::LoginIndexRotationFinish
        );
        assert_eq!(stops > 0, reached, "{case:?}");
        if case.site == StorageFaultSite::ConstructionBatch {
            assert_eq!(stops, 4, "twelve rows are four transactions");
        }
    }
    Ok(())
}

/// Stops one restore at one occurrence of `case` and continues it. Returns `false` when the restore
/// ended before that occurrence.
fn stop_and_continue(
    fixture: &Fixture,
    case: StorageFaultCase,
    occurrence: u64,
    expected: &[Row],
) -> Result<bool, StorageError> {
    let output = format!("{}-{:?}-{occurrence}", case.site as u16, case.boundary);
    let faults = StorageFaultInjector::new(case, occurrence)?;
    let outcome = fixture.run(&output, false, &faults);
    let stopped = faults.verify_fired().is_ok();
    if stopped {
        let receipt = fixture.run(&output, true, &StorageFaultInjector::disabled())?;
        match outcome {
            // Only a failure in the clean-up behind the last transaction goes unnoticed.
            Ok(first) => assert_eq!(first, receipt, "{output}"),
            Err(error) => assert_eq!(error, StorageError::DatabaseRejected, "{output}"),
        }
        assert!(!fixture.staging(&output).exists(), "{output}");
        assert_eq!(fixture.restored_rows(&output)?, expected, "{output}");
    } else {
        outcome?;
    }
    std::fs::remove_dir_all(fixture.path(&output)).map_err(crate::filesystem_rejected)?;
    Ok(stopped)
}

#[test]
fn a_restore_without_disk_space_writes_nothing_and_continues_later() -> Result<(), StorageError> {
    let fixture = Fixture::create()?;
    let refused = StorageError::FilesystemRejected(FilesystemCause::InsufficientCapacity);
    let growth = crate::MAX_STORAGE_TRANSACTION_PHYSICAL_GROWTH;
    let full = StorageFaultInjector::disabled().with_capacity_headroom(growth - 1);
    for resume in [false, true] {
        assert_eq!(fixture.run("output", resume, &full), Err(refused));
        assert!(fixture.staging("output").is_dir());
        assert!(!fixture.staging("output").join("database.redb").exists());
    }

    // A disk that fills up before the last check must not let an unverified database through.
    let stopped = StorageFaultInjector::new(
        StorageFaultCase {
            site: StorageFaultSite::ConstructionDirectoryRename,
            boundary: StorageFaultBoundary::Before,
        },
        1,
    )?;
    assert!(fixture.run("output", true, &stopped).is_err());
    stopped.verify_fired()?;
    assert_eq!(fixture.run("output", true, &full), Err(refused));
    assert!(!fixture.path("output").exists());

    let enough = StorageFaultInjector::disabled().with_capacity_headroom(growth);
    fixture.run("output", true, &enough)?;
    fixture.restored_rows("output").map(|_| ())
}

#[test]
fn a_directory_continues_only_with_its_own_backup_and_keys() -> Result<(), StorageError> {
    let fixture = Fixture::create()?;
    let disabled = StorageFaultInjector::disabled();
    let stopped = StorageFaultInjector::new(
        StorageFaultCase {
            site: StorageFaultSite::ConstructionBatch,
            boundary: StorageFaultBoundary::Before,
        },
        2,
    )?;
    assert!(fixture.run("output", false, &stopped).is_err());
    stopped.verify_fired()?;
    assert_eq!(
        fixture.run("output", false, &disabled),
        Err(StorageError::ResumeMismatch)
    );
    for finished in [false, true] {
        if finished {
            fixture.run("output", true, &disabled)?;
        }
        let mut other_backup = fixture.request("output", true)?;
        other_backup.backup_path = fixture.path("other-backup");
        assert_eq!(
            run_restore(&other_backup, &disabled, FEW_ROWS),
            Err(StorageError::ResumeMismatch),
            "{finished}"
        );
        let mut other_master = fixture.request("output", true)?;
        other_master.target_master_key_file = None;
        assert_eq!(
            run_restore(&other_master, &disabled, FEW_ROWS),
            Err(StorageError::AuthenticationFailed),
            "{finished}"
        );
    }
    fixture.run("output", true, &disabled).map(|_| ())
}

#[test]
fn a_restore_under_the_same_master_key_uses_the_next_key_generation() -> Result<(), StorageError> {
    let fixture = Fixture::create()?;
    let mut request = fixture.request("output", false)?;
    request.target_master_key_file = None;
    run_restore(&request, &StorageFaultInjector::disabled(), FEW_ROWS)?;
    let config = open_config(&fixture.path("output"), SOURCE_MASTER, TARGET_GUARD)?;
    let header = with_engine(config, |engine| Ok(engine.boundary()?.header))?;
    assert_eq!(header.tbs().storage_key_generation, 2);
    Ok(())
}

#[test]
fn a_restore_requires_trust_and_separate_guard_keys() -> Result<(), StorageError> {
    let fixture = Fixture::without_source()?;
    for count in [0, crate::MAX_BACKUP_TRUST_KEYS + 1] {
        let mut request = fixture.request("output", false)?;
        request.trusted_backup_keys = vec![BackupTrustKey::new([1; 32], 1, 2)?; count];
        assert_eq!(
            execute_restore_command(request),
            Err(StorageError::LimitExceeded)
        );
    }
    let mut request = fixture.request("output", false)?;
    request.target_rollback_guard_key_file = fixture.path("source-guard");
    assert_eq!(
        execute_restore_command(request),
        Err(StorageError::AuthenticationFailed)
    );
    assert!(!fixture.staging("output").exists());
    Ok(())
}

#[test]
fn the_current_database_is_skipped_only_when_its_directory_is_absent() -> Result<(), StorageError> {
    let fixture = Fixture::create()?;
    let secrets = RestoreSecrets::load(&fixture.request("output", false)?)?;
    let mut request = fixture.request("output", false)?;
    assert_eq!(read_current_boundary(&request, &secrets, limits())?, None);

    request.current_state_directory = fixture.path("source");
    assert_eq!(
        read_current_boundary(&request, &secrets, limits())?,
        Some(fixture.open_backup()?.boundary()?)
    );
    request.current_master_key_file = fixture.path("missing-key");
    assert!(matches!(
        read_current_boundary(&request, &secrets, limits()),
        Err(StorageError::FilesystemRejected(_))
    ));
    let mut below_file = fixture.request("output", false)?;
    below_file.current_state_directory = fixture.path("backup").join("child");
    assert!(matches!(
        read_current_boundary(&below_file, &secrets, limits()),
        Err(StorageError::FilesystemRejected(_))
    ));
    Ok(())
}

/// Whoever has moved the old database away restores to its place. A command that was stopped after
/// its last step has done everything, but nobody has heard of it.
#[test]
fn a_finished_restore_in_the_place_of_the_current_database_is_verified() -> Result<(), StorageError>
{
    let fixture = Fixture::create()?;
    let run = |resume| {
        let mut request = fixture.request("output", resume)?;
        request.current_state_directory = fixture.path("output");
        execute_restore_command(request)
    };
    let receipt = run(false)?;
    assert_eq!(receipt.current_state_generation, None);
    assert_eq!(run(true)?, receipt);
    assert_eq!(run(false), Err(StorageError::ResumeMismatch));
    Ok(())
}

/// Two copies of a database can go on by themselves and come to the same generation.
#[test]
fn a_restore_does_not_replace_other_rows_of_the_same_generation() -> Result<(), StorageError> {
    let fixture = Fixture::create()?;
    let row = RecordMutation::put(
        TableId::Audit,
        StoredKey::new(4_u64.to_be_bytes().to_vec())?,
        1,
        None,
        live(TableId::Audit, Vec::new(), vec![1; 100])?.encode()?,
    )?;
    let source = open_config(&fixture.path("source"), SOURCE_MASTER, SOURCE_GUARD)?;
    with_engine(source, |engine| {
        engine.commit_restored(vec![row], StorageFaultSite::ConstructionBatch)
    })?;
    let mut request = fixture.request("output", false)?;
    request.current_state_directory = fixture.path("source");
    let secrets = RestoreSecrets::load(&request)?;
    let current = read_current_boundary(&request, &secrets, limits())?;
    let backup = fixture.open_backup()?.boundary()?;
    let same = current.map(|current| (current.header, current.state_generation));
    assert_eq!(same, Some((backup.header, backup.state_generation)));
    assert_eq!(
        execute_restore_command(request),
        Err(StorageError::StaleState)
    );
    assert!(!fixture.staging("output").exists());
    Ok(())
}

#[test]
fn a_restore_that_fails_leaves_the_guard_to_the_next_run() -> Result<(), StorageError> {
    let fixture = Fixture::create()?;
    let case = StorageFaultCase {
        site: StorageFaultSite::ConstructionBatch,
        boundary: StorageFaultBoundary::After,
    };
    let faults = StorageFaultInjector::new(case, 2)?;
    assert!(fixture.run("output", false, &faults).is_err());
    let guard = std::fs::read(fixture.staging("output").join("rollback.guard"))
        .map_err(crate::filesystem_rejected)?;
    let root_key = RollbackGuardRootKey::from_bytes(TARGET_GUARD);
    let guard = RollbackGuard::decode_with_root(&guard, &root_key)?;
    assert_eq!(guard.tbs().storage_commit_sequence, 0);
    Ok(())
}

#[test]
fn a_target_is_the_same_server_with_an_identity_of_its_own() -> Result<(), StorageError> {
    let fixture = Fixture::without_source()?;
    let request = fixture.request("output", false)?;
    let source_header = DatabaseHeaderTbs {
        network_id: NetworkId::from_bytes(NETWORK),
        server_id: ServerId::from_bytes(SERVER),
        server_incarnation: ServerIncarnation::from_bytes([3; 16]),
        database_instance_id: DatabaseId::from_bytes([4; 16]),
        storage_key_generation: 1,
        schema_generation: SCHEMA_GENERATION,
        recovery_epoch: RecoveryEpoch::from_bytes([5; 16]),
    };
    let mut restore = Restore {
        request: &request,
        secrets: RestoreSecrets::load(&request)?,
        limits: limits(),
        directory: RestoreDirectory::open(
            &request.output_state_directory,
            false,
            StorageFaultInjector::disabled(),
        )?,
        source_header,
    };
    let target = DatabaseHeaderTbs {
        server_incarnation: ServerIncarnation::from_bytes([6; 16]),
        database_instance_id: DatabaseId::from_bytes([7; 16]),
        recovery_epoch: RecoveryEpoch::from_bytes([8; 16]),
        ..source_header
    };
    assert_eq!(restore.validate_target_header(&target), Ok(()));
    let mismatches = [
        DatabaseHeaderTbs {
            network_id: NetworkId::from_bytes([11; 32]),
            ..target
        },
        DatabaseHeaderTbs {
            server_id: ServerId::from_bytes([12; 16]),
            ..target
        },
        DatabaseHeaderTbs {
            server_incarnation: source_header.server_incarnation,
            ..target
        },
        DatabaseHeaderTbs {
            database_instance_id: source_header.database_instance_id,
            ..target
        },
        DatabaseHeaderTbs {
            recovery_epoch: source_header.recovery_epoch,
            ..target
        },
        DatabaseHeaderTbs {
            schema_generation: SCHEMA_GENERATION + 1,
            ..target
        },
        DatabaseHeaderTbs {
            storage_key_generation: 2,
            ..target
        },
    ];
    for mismatch in mismatches {
        assert_eq!(
            restore.validate_target_header(&mismatch),
            Err(StorageError::ResumeMismatch)
        );
    }

    restore.secrets.target_master = Zeroizing::new(SOURCE_MASTER);
    assert_eq!(restore.target_key_generation(), Ok(2));
    restore.source_header.storage_key_generation = u32::MAX;
    assert_eq!(
        restore.target_key_generation(),
        Err(StorageError::LimitExceeded)
    );
    Ok(())
}

#[test]
fn a_backup_is_read_only_at_the_starts_of_its_rows() -> Result<(), StorageError> {
    let fixture = Fixture::create()?;
    let mut source = fixture.open_backup()?;
    let mut starts = vec![BACKUP_RECORDS_OFFSET];
    while let Some(row) = source.read_row(*starts.last().ok_or(StorageError::StaleState)?)? {
        starts.push(row.next_offset);
    }
    let end = *starts.last().ok_or(StorageError::StaleState)?;
    let first = *starts.first().ok_or(StorageError::StaleState)?;
    for offset in (0..first).chain([end + 1, end + 1_000, u64::MAX]) {
        assert_eq!(
            source.read_row(offset).map(|_| ()),
            Err(StorageError::InvalidEncoding),
            "{offset}"
        );
    }
    for offset in (first..end).filter(|offset| !starts.contains(offset)) {
        assert!(source.read_row(offset).is_err(), "{offset}");
    }
    Ok(())
}

/// Whoever signs a backup may have read a damaged or changed database. Only the ledger can tell
/// that a row is not the one that the server committed, and a bulk row does not belong into a
/// backup at all.
#[test]
fn a_signed_backup_with_a_row_the_server_did_not_put_there_is_refused() -> Result<(), StorageError>
{
    let fixture = Fixture::create()?;
    let bytes = std::fs::read(fixture.path("backup")).map_err(crate::filesystem_rejected)?;
    let original = fixture.open_backup()?;
    let sealed = |table, key: &StoredKey, plaintext: &[u8]| {
        let context = original.seal_context()?;
        let sealed = context.seal(table, 1, [13; 24], key, plaintext)?.encode()?;
        BackupRecord::new(table, key.clone(), 1, sealed)
    };
    let request = fixture.request("output", false)?;
    let header = crate::verify_backup(
        bytes.as_slice(),
        &StorageMasterKey::from_bytes(SOURCE_MASTER),
        &RollbackGuardRootKey::from_bytes(SOURCE_GUARD),
        &request.trusted_backup_keys,
        limits().backup_max_bytes,
    )?
    .header;
    let rows_end = u64::try_from(bytes.len())
        .map_err(|_| StorageError::Overflow)?
        .checked_sub(BACKUP_TRAILER_FRAME_BYTES)
        .ok_or(StorageError::Overflow)?;
    let mut input = Cursor::new(bytes);
    let mut records = Vec::new();
    let mut offset = BACKUP_RECORDS_OFFSET;
    while offset < rows_end {
        let (record, next_offset) = read_frame_at(&mut input, offset, rows_end)?;
        records.push(record);
        offset = next_offset;
    }
    let audit = records
        .iter()
        .position(|record| record.table() == TableId::Audit)
        .ok_or(StorageError::StaleState)?;
    let audit_key = records[audit].stored_key().clone();
    let other_audit = live(TableId::Audit, Vec::new(), vec![2; 100])?.encode()?;
    let bulk_key = StoredKey::new(vec![1])?;

    for (name, replaced, record, expected) in [
        ("unchanged", 0..0, None, Ok(())),
        (
            "other-row",
            audit..audit + 1,
            Some(sealed(TableId::Audit, &audit_key, &other_audit)?),
            Err(StorageError::StaleState),
        ),
        (
            "bulk-row",
            records.len()..records.len(),
            Some(sealed(TableId::ConversationData, &bulk_key, &[1; 100])?),
            Err(StorageError::InvalidEncoding),
        ),
    ] {
        let mut stream = BackupStreamWriter::start(Vec::new(), &header, limits().backup_max_bytes)?;
        let (before, after) = (&records[..replaced.start], &records[replaced.end..]);
        for record in before.iter().chain(&record).chain(after) {
            stream.write_record(record)?;
        }
        let (stream, _receipt) = stream.finish(&SigningKey::from_seed(&SIGNER))?;
        write_file(&fixture.path(name), 0o600, &stream)?;
        let output = format!("{name}-output");
        let mut request = fixture.request(&output, false)?;
        request.backup_path = fixture.path(name);
        let outcome = run_restore(&request, &StorageFaultInjector::disabled(), FEW_ROWS);
        assert_eq!(outcome.map(|_receipt| ()), expected, "{name}");
        let staged = fixture.staging(&output).join("database.redb");
        assert!(!staged.exists(), "{name}");
    }
    Ok(())
}

#[test]
fn a_restore_requires_the_login_key_of_the_backup() -> Result<(), StorageError> {
    let fixture = Fixture::create()?;
    let mut request = fixture.request("output", false)?;
    request.login_index_key_file = fixture.path("target-guard");
    assert_eq!(
        run_restore(&request, &StorageFaultInjector::disabled(), FEW_ROWS),
        Err(StorageError::AuthenticationFailed)
    );
    assert!(!fixture.staging("output").join("database.redb").exists());
    Ok(())
}

#[test]
fn secret_files_require_an_absolute_regular_private_file_of_32_bytes() -> Result<(), StorageError> {
    let fixture = Fixture::without_source()?;
    assert_eq!(*read_secret_key(&fixture.path("login"))?, LOGIN_KEY);
    write_file(&fixture.path("short"), 0o600, &[2; 31])?;
    write_file(&fixture.path("long"), 0o600, &[2; 33])?;
    for name in ["short", "long"] {
        assert_eq!(
            read_secret_key(&fixture.path(name)).map(|_| ()),
            Err(StorageError::InvalidEncoding),
            "{name}"
        );
    }
    write_file(&fixture.path("public"), 0o600, &[3; 32])?;
    std::fs::set_permissions(
        fixture.path("public"),
        std::fs::Permissions::from_mode(0o644),
    )
    .map_err(crate::filesystem_rejected)?;
    symlink(fixture.path("login"), fixture.path("link")).map_err(crate::filesystem_rejected)?;
    for path in [
        fixture.path("public"),
        fixture.path("link"),
        PathBuf::from("relative-key"),
    ] {
        assert!(matches!(
            read_secret_key(&path).map(|_| ()),
            Err(StorageError::FilesystemRejected(_))
        ));
    }
    Ok(())
}
