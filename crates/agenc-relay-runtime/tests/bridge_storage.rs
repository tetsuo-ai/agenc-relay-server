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
use agenc_relay_runtime::bridge::storage::{
    BridgeFailure, CompletionLedger, StartedStorageBridge, StorageBridge, SubmitError,
    classify_completion,
};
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
        let owner = self.open(StorageFaultInjector::disabled())?;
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
            AccountRecordBody::encode(&account(seed)?)?,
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

fn account(seed: u8) -> TestResult<DurableAccount> {
    Ok(DurableAccount {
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
        session_generation: Generation::new(1)?,
        revision: Revision::new(1)?,
        admin_suspension_expires_at: None,
    })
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
    assert_eq!(bridge.in_flight(), 0);

    let present = bridge.submit_read(ReadPlan::exact(TableId::Account, account_key(1)?))?;
    let absent = bridge.submit_read(ReadPlan::exact(TableId::Account, account_key(2)?))?;
    for (read, records) in [(present, 1), (absent, 0)] {
        let message = next(&mut reads).await?;
        assert_eq!(message.read_id, read);
        assert_eq!(message.result?.records.len(), records);
    }
    assert!(bridge.failure().is_none());
    bridge.shutdown()?;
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
    assert!(bridge.failure().is_none());
    bridge.shutdown()?;
    assert!(
        reads.recv().await.is_none(),
        "the lane ends with the bridge"
    );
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
    bridge.shutdown()?;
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
    bridge.shutdown()?;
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
    bridge.shutdown()?;
    owner.shutdown()?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_transaction_that_is_submitted_twice_stops_the_bridge() -> TestResult {
    let database = Database::create()?;
    let (owner, (bridge, mut commits, _reads, _checkpoints)) = database.start()?;
    let refusal = SubmitError::Bridge(BridgeFailure::DuplicateTransaction);
    // Both are ready before the first one goes, which is still under way when the second comes.
    let (first, second) = (database.batch(3, 0, 0)?, database.batch(3, 1, 1)?);
    bridge.submit(first)?;
    assert_eq!(bridge.submit(second).err(), Some(refusal));
    assert_eq!(bridge.failure(), Some(BridgeFailure::DuplicateTransaction));
    let answer = tokio::time::timeout(Duration::from_secs(60), commits.recv()).await?;
    assert!(answer.is_none(), "whose answer it would be is unknown");
    assert_eq!(bridge.submit(database.batch(4, 1, 1)?).err(), Some(refusal));
    drop(bridge);
    owner.shutdown()?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_lost_receiver_stops_the_bridge() -> TestResult {
    let database = Database::create()?;
    let (owner, (bridge, commits, _reads, _checkpoints)) = database.start()?;
    drop(commits);
    bridge.submit(database.batch(5, 0, 0)?)?;
    tokio::time::timeout(Duration::from_secs(60), async {
        while bridge.failure().is_none() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await?;
    assert_eq!(bridge.failure(), Some(BridgeFailure::ReceiverLost));
    assert_eq!(
        bridge.submit(database.batch(6, 1, 1)?).err(),
        Some(SubmitError::Bridge(BridgeFailure::ReceiverLost))
    );
    bridge.shutdown()?;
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
        Some(SubmitError::Storage(StorageError::Unavailable))
    );
    assert_eq!(bridge.in_flight(), 0);
    assert!(bridge.failure().is_none());
    bridge.shutdown()?;
    assert!(commits.recv().await.is_none(), "nothing is answered");
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_fault_after_the_guard_is_replaced_leaves_the_commit_indeterminate() -> TestResult {
    let database = Database::create()?;
    let fault = StorageFaultCase {
        site: StorageFaultSite::GuardRename,
        boundary: StorageFaultBoundary::After,
    };
    let owner = database.open(StorageFaultInjector::new(fault, 1)?)?;
    let (bridge, mut commits, _reads, _checkpoints) = StorageBridge::start(owner.port())?;
    bridge.submit(database.batch(8, 0, 0)?)?;
    let message = next(&mut commits).await?;
    assert_eq!(message.transaction_id, transaction(8));
    assert!(matches!(message.outcome, CommitOutcome::Indeterminate));
    bridge.shutdown()?;
    let _ = owner.shutdown();
    Ok(())
}

#[test]
fn the_ledger_admits_a_transaction_again_after_its_end_and_keeps_its_first_failure() -> TestResult {
    let (one, other) = (transaction(1), transaction(2));
    let ledger = CompletionLedger::new();
    ledger.begin(one)?;
    ledger.abandon(one);
    assert_eq!(ledger.in_flight(), 0);
    ledger.begin(one)?;
    ledger.finish(one)?;
    assert_eq!(
        ledger.finish(other),
        Err(BridgeFailure::DuplicateTransaction),
        "this one never began"
    );
    ledger.fail(BridgeFailure::ReceiverLost);
    assert_eq!(ledger.failure(), Some(BridgeFailure::DuplicateTransaction));
    assert_eq!(ledger.begin(one), Err(BridgeFailure::DuplicateTransaction));
    Ok(())
}

#[test]
fn an_answer_that_never_comes_is_indeterminate() {
    let (outcome, failure) = classify_completion(Err(StorageError::Unavailable));
    assert!(matches!(outcome, CommitOutcome::Indeterminate));
    assert_eq!(failure, Some(BridgeFailure::SenderLost));
    let rejected = CommitOutcome::Rejected(StorageError::QueueFull);
    let (outcome, failure) = classify_completion(Ok(rejected));
    assert!(matches!(
        outcome,
        CommitOutcome::Rejected(StorageError::QueueFull)
    ));
    assert!(failure.is_none());
}
