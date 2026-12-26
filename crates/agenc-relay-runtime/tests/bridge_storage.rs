#![forbid(unsafe_code)]

//! Batches, reads and checkpoints that cross the storage bridge to a real storage owner and back.

use std::error::Error;
use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use agenc_relay_crypto::{LoginIndexKey, RollbackGuardRootKey, StorageMasterKey};
use agenc_relay_domain::{
    DirectMessagePolicy, DurableAccount, GuestDirectMessagePolicy, PresencePolicy,
};
use agenc_relay_runtime::bridge::MAX_STORAGE_READS;
use agenc_relay_runtime::bridge::storage::{StartedStorageBridge, StorageBridge};
use agenc_relay_storage::{
    AccountRecordBody, CheckpointOutcome, CommitOutcome, DatabaseHeaderTbs, InitialStorageRecord,
    LOGIN_INDEX_KEY_STATE_KEY, LoginIndexKeyState, PersistentRecordValue, ReadPlan, RecordMutation,
    SCHEMA_GENERATION, StateDirectory, StorageAccountingLimits, StorageEngineLimits, StorageError,
    StorageFaultBoundary, StorageFaultCase, StorageFaultInjector, StorageFaultSite,
    StorageInitializationConfig, StorageInitializationOutcome, StorageMutationBatch,
    StorageMutationHead, StorageOpenConfig, StorageOwner, StoredKey, TableId, initialize_storage,
};
use agenc_relay_types::{
    AccountRandomId, DatabaseId, DeviceList, Generation, NetworkId, RecoveryEpoch, Revision,
    ServerId, ServerIncarnation, TransactionId,
};
use tokio::sync::mpsc::Receiver;

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

const NETWORK: NetworkId = NetworkId::from_bytes([13; 32]);
const SERVER: ServerId = ServerId::from_bytes([14; 16]);
const LIMITS: StorageEngineLimits = StorageEngineLimits {
    redb_cache_bytes: 8 * 1_024 * 1_024,
    fixed_reserve_bytes: 64 * 1_024 * 1_024,
    reserve_percent: 1,
    database_max_bytes: 1_073_741_824,
    backup_max_bytes: 2_147_483_648,
    integrity_checkpoint_manifests: 100_000,
};

static NEXT_DIRECTORY: AtomicU64 = AtomicU64::new(0);

/// A new database in a private directory, which is removed when this is dropped.
struct Database {
    directory: PathBuf,
    accounting: StorageAccountingLimits,
}

impl Drop for Database {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.directory);
    }
}

impl Database {
    fn create() -> TestResult<Self> {
        let sequence = NEXT_DIRECTORY.fetch_add(1, Ordering::Relaxed);
        let directory = std::env::temp_dir().join(format!(
            "agenc-relay-bridge-{}-{sequence}",
            std::process::id()
        ));
        fs::create_dir(&directory)?;
        fs::set_permissions(&directory, fs::Permissions::from_mode(0o700))?;
        let mut database = Self {
            directory,
            accounting: StorageAccountingLimits {
                current_logical_database_bytes: 0,
                current_bulk_database_bytes: 0,
                current_backup_stream_bytes: 0,
                database_max_bytes: LIMITS.database_max_bytes,
                backup_max_bytes: LIMITS.backup_max_bytes,
            },
        };
        database.initialize()?;
        Ok(database)
    }

    fn initialize(&mut self) -> TestResult {
        let login_index = LoginIndexKey::from_bytes([15; 32]);
        let key_state = LoginIndexKeyState::stable(1, login_index.key_id(NETWORK))?;
        let outcome = initialize_storage(StorageInitializationConfig {
            state_directory: StateDirectory::open(&self.directory)?,
            header_tbs: DatabaseHeaderTbs::new(
                NETWORK,
                SERVER,
                ServerIncarnation::from_bytes([16; 16]),
                DatabaseId::from_bytes([17; 16]),
                1,
                SCHEMA_GENERATION,
                RecoveryEpoch::from_bytes([18; 16]),
            )?,
            storage_master_key: StorageMasterKey::from_bytes([19; 32]),
            rollback_guard_root_key: RollbackGuardRootKey::from_bytes([20; 32]),
            initial_records: vec![InitialStorageRecord::new(
                TableId::LoginIndexKeyState,
                StoredKey::new(LOGIN_INDEX_KEY_STATE_KEY.to_vec())?,
                1,
                key_state.encode()?,
            )?],
            state_generation: 0,
            limits: LIMITS,
        })?;
        let StorageInitializationOutcome::Complete {
            logical_database_bytes,
            backup_stream_bytes,
            ..
        } = outcome
        else {
            return Err("the end of the initialization is unknown".into());
        };
        self.accounting.current_logical_database_bytes = logical_database_bytes;
        self.accounting.current_backup_stream_bytes = backup_stream_bytes;
        Ok(())
    }

    fn open(&self, faults: StorageFaultInjector) -> TestResult<StorageOwner> {
        Ok(StorageOwner::start(StorageOpenConfig {
            expected_network_id: NETWORK,
            expected_server_id: SERVER,
            state_directory: StateDirectory::open_with_faults(&self.directory, faults)?,
            storage_master_key: StorageMasterKey::from_bytes([19; 32]),
            rollback_guard_root_key: RollbackGuardRootKey::from_bytes([20; 32]),
            login_index_key: LoginIndexKey::from_bytes([15; 32]),
            previous_login_index_key: None,
            limits: LIMITS,
        })?)
    }

    fn start(&self) -> TestResult<(StorageOwner, StartedStorageBridge)> {
        self.start_with(StorageFaultInjector::disabled())
    }

    /// Nobody can tell whether the first batch is stored.
    fn start_with_fault(&self) -> TestResult<(StorageOwner, StartedStorageBridge)> {
        let fault = StorageFaultCase {
            site: StorageFaultSite::TransactionFlush,
            boundary: StorageFaultBoundary::After,
        };
        // The first flush is that of the nonces.
        self.start_with(StorageFaultInjector::new(fault, 2)?)
    }

    fn start_with(
        &self,
        faults: StorageFaultInjector,
    ) -> TestResult<(StorageOwner, StartedStorageBridge)> {
        let owner = self.open(faults)?;
        let bridge = StorageBridge::start(owner.port())?;
        Ok((owner, bridge))
    }

    /// Stores the account `seed` in the transaction `seed`, if the database is still at this
    /// commit and generation.
    fn batch(&self, seed: u8, commit: u64, generation: u64) -> TestResult<StorageMutationBatch> {
        let value = PersistentRecordValue::new(
            TableId::Account,
            1,
            1,
            1,
            None,
            Vec::new(),
            AccountRecordBody::encode(&account(seed))?,
        )?
        .encode()?;
        Ok(StorageMutationBatch::new(
            StorageMutationHead {
                transaction_id: transaction(seed),
                expected_storage_commit_sequence: commit,
                expected_state_generation: generation,
                advances_state: true,
            },
            self.accounting,
            vec![RecordMutation::put(
                TableId::Account,
                account_key(seed)?,
                1,
                None,
                value,
            )?],
            Vec::new(),
        )?)
    }
}

const fn transaction(seed: u8) -> TransactionId {
    TransactionId::from_bytes([seed; 16])
}

fn account_key(seed: u8) -> Result<StoredKey, StorageError> {
    let text = AccountRandomId::from_bytes([seed; 16]).to_text();
    StoredKey::new(text.into_bytes())
}

fn account(seed: u8) -> DurableAccount {
    DurableAccount {
        account_id: AccountRandomId::from_bytes([seed; 16]).to_account_id(),
        root: [seed; 32],
        roster_number: 0,
        devices: DeviceList::default(),
        label: None,
        presence: PresencePolicy::Private,
        guest_direct_messages: GuestDirectMessagePolicy::Allow,
        direct_messages: DirectMessagePolicy::Allow,
        contacts: Vec::new(),
        reserved_nicknames: Vec::new(),
        session_generation: Generation::new(1),
        revision: Revision::new(1),
        admin_suspension_expires_at: None,
    }
}

async fn next<T>(receiver: &mut Receiver<T>) -> TestResult<T> {
    Ok(
        tokio::time::timeout(Duration::from_secs(60), receiver.recv())
            .await?
            .ok_or("the bridge has closed the channel")?,
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_commit_and_a_read_are_answered_under_their_own_numbers() -> TestResult {
    let database = Database::create()?;
    let (owner, (mut bridge, mut commits, mut reads, _checkpoints)) = database.start()?;
    assert_eq!(bridge.submit(database.batch(1, 0, 0)?)?, transaction(1));
    let message = next(&mut commits).await?;
    assert_eq!(message.transaction_id, transaction(1));
    let CommitOutcome::Committed(receipt) = message.outcome else {
        return Err("the batch is not committed".into());
    };
    assert_eq!(receipt.transaction_id, transaction(1));
    assert_eq!(receipt.storage_commit_sequence, 1);
    assert_eq!(receipt.state_generation, 1);
    assert_eq!(bridge.jobs(), 0);

    let present = bridge.submit_read(ReadPlan::exact(TableId::Account, account_key(1)?))?;
    let absent = bridge.submit_read(ReadPlan::exact(TableId::Account, account_key(2)?))?;
    assert_ne!(present, absent);
    for (read, records) in [(present, 1), (absent, 0)] {
        let message = next(&mut reads).await?;
        assert_eq!(message.read_id, read);
        assert_eq!(message.result?.records.len(), records);
    }
    drop(bridge);
    owner.shutdown()?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_commit_does_not_wait_until_somebody_takes_the_results_of_reads() -> TestResult {
    let database = Database::create()?;
    let (owner, (mut bridge, mut commits, mut reads, mut checkpoints)) = database.start()?;
    let plan = || Ok::<_, StorageError>(ReadPlan::exact(TableId::Account, account_key(1)?));
    let mut submitted = Vec::new();
    for _ in 0..MAX_STORAGE_READS + 3 {
        submitted.push(bridge.submit_read(plan()?)?);
    }

    // The state owner takes no result of a read as long as a batch is under way.
    bridge.submit(database.batch(1, 0, 0)?)?;
    let message = next(&mut commits).await?;
    assert!(matches!(message.outcome, CommitOutcome::Committed(_)));
    let checkpoint = bridge.submit_checkpoint()?;
    assert_eq!(next(&mut checkpoints).await?.checkpoint_id, checkpoint);

    // Those for which there was no place start one by one, before a later one.
    assert_eq!(bridge.jobs(), 3);
    let mut answered = Vec::new();
    while answered.len() < submitted.len() {
        let message = next(&mut reads).await?;
        answered.push(message.read_id);
        let has_waited = answered.len() > MAX_STORAGE_READS;
        assert_eq!(message.result?.records.len(), usize::from(has_waited));
        if answered.len() == 1 {
            submitted.push(bridge.submit_read(plan()?)?);
        }
        bridge.continue_reads();
    }
    assert_eq!(answered, submitted);
    assert_eq!(bridge.jobs(), 0);
    drop(bridge);
    owner.shutdown()?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_read_that_storage_cannot_take_any_more_is_answered_with_the_reason() -> TestResult {
    let database = Database::create()?;
    let (owner, (mut bridge, _commits, mut reads, _checkpoints)) = database.start()?;
    let plan = || Ok::<_, StorageError>(ReadPlan::exact(TableId::Account, account_key(1)?));
    let mut submitted = Vec::new();
    for _ in 0..MAX_STORAGE_READS + 2 {
        submitted.push(bridge.submit_read(plan()?)?);
    }
    let mut answered = vec![next(&mut reads).await?.read_id];
    owner.shutdown()?;
    while answered.len() < submitted.len() {
        bridge.continue_reads();
        let message = next(&mut reads).await?;
        answered.push(message.read_id);
        let has_waited = answered.len() > MAX_STORAGE_READS;
        let reason = message.result.err();
        assert_eq!(reason, has_waited.then_some(StorageError::Unavailable));
    }
    assert_eq!(answered, submitted);
    assert_eq!(bridge.jobs(), 0);
    drop(bridge);
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_batch_for_another_state_is_rejected_and_the_next_one_is_committed() -> TestResult {
    let database = Database::create()?;
    let (owner, (bridge, mut commits, _reads, _checkpoints)) = database.start()?;
    bridge.submit(database.batch(1, 5, 5)?)?;
    let message = next(&mut commits).await?;
    assert_eq!(message.transaction_id, transaction(1));
    assert!(matches!(
        message.outcome,
        CommitOutcome::Rejected(StorageError::StaleState)
    ));
    bridge.submit(database.batch(2, 0, 0)?)?;
    let message = next(&mut commits).await?;
    assert_eq!(message.transaction_id, transaction(2));
    assert!(matches!(message.outcome, CommitOutcome::Committed(_)));
    drop(bridge);
    owner.shutdown()?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_checkpoint_is_installed_once_for_the_same_commits() -> TestResult {
    let database = Database::create()?;
    let (owner, (mut bridge, mut commits, _reads, mut checkpoints)) = database.start()?;
    bridge.submit(database.batch(1, 0, 0)?)?;
    next(&mut commits).await?;

    let first = bridge.submit_checkpoint()?;
    let message = next(&mut checkpoints).await?;
    assert_eq!(message.checkpoint_id, first);
    let CheckpointOutcome::Installed(receipt) = message.outcome else {
        return Err("the checkpoint is not installed".into());
    };
    assert_eq!(receipt.cut_manifest_sequence, 1);
    assert_eq!(receipt.installation_manifest_sequence, 1);
    assert_eq!(receipt.storage_commit_sequence, 2);
    assert_eq!(receipt.state_generation, 1);

    let second = bridge.submit_checkpoint()?;
    let message = next(&mut checkpoints).await?;
    assert_eq!(message.checkpoint_id, second);
    assert!(matches!(message.outcome, CheckpointOutcome::NotNeeded));
    drop(bridge);
    owner.shutdown()?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_thread_ends_with_the_last_answer_also_if_nobody_hears_it() -> TestResult {
    let database = Database::create()?;
    let faults = StorageFaultInjector::disabled().with_held_checkpoint_scan();
    let started = database.start_with(faults.clone())?;
    let (owner, (mut bridge, mut commits, reads, checkpoints)) = started;
    bridge.submit(database.batch(5, 0, 0)?)?;
    next(&mut commits).await?;
    drop((commits, reads, checkpoints));
    bridge.submit_checkpoint()?;
    let thread = bridge.into_shutdown();
    tokio::time::sleep(Duration::from_millis(50)).await;
    let is_too_early = thread.is_complete();
    faults.release_checkpoint_scan();
    assert!(!is_too_early, "storage has not answered");
    tokio::time::timeout(Duration::from_secs(60), async {
        while !thread.is_complete() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await?;
    owner.shutdown()?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_batch_that_storage_does_not_take_is_not_in_flight() -> TestResult {
    let database = Database::create()?;
    let (owner, (bridge, mut commits, _reads, _checkpoints)) = database.start()?;
    owner.shutdown()?;
    assert_eq!(
        bridge.submit(database.batch(7, 0, 0)?).err(),
        Some(StorageError::Unavailable)
    );
    assert_eq!(bridge.jobs(), 0);
    drop(bridge);
    assert!(commits.recv().await.is_none(), "nothing is answered");
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_fault_after_the_batch_is_on_the_disk_leaves_the_commit_indeterminate() -> TestResult {
    let database = Database::create()?;
    let (owner, (bridge, mut commits, _reads, _checkpoints)) = database.start_with_fault()?;
    bridge.submit(database.batch(8, 0, 0)?)?;
    let message = next(&mut commits).await?;
    assert_eq!(message.transaction_id, transaction(8));
    assert!(matches!(message.outcome, CommitOutcome::Indeterminate));
    drop(bridge);
    let _ = owner.shutdown();
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_batch_that_storage_does_not_answer_is_indeterminate() -> TestResult {
    let database = Database::create()?;
    let (owner, (bridge, mut commits, _reads, _checkpoints)) = database.start_with_fault()?;
    // Storage ends after the first one.
    let (first, second) = (database.batch(8, 0, 0)?, database.batch(9, 1, 1)?);
    bridge.submit(first)?;
    let submitted = bridge.submit(second);
    next(&mut commits).await?;
    match submitted {
        Ok(_) => {
            let message = next(&mut commits).await?;
            assert_eq!(message.transaction_id, transaction(9));
            assert!(matches!(message.outcome, CommitOutcome::Indeterminate));
        }
        // It has ended before the second one came.
        Err(error) => assert_eq!(error, StorageError::Unavailable),
    }
    drop(bridge);
    let _ = owner.shutdown();
    Ok(())
}
