//! A checkpoint with a running owner: what is stored beside it, and what a start and a restore
//! make of the database behind it.

use std::error::Error;
use std::thread;
use std::time::{Duration, Instant};

use agenc_relay_crypto::SigningKey;
use agenc_relay_storage::{
    BackupDestination, CheckpointOutcome, CheckpointReceipt, CommitOutcome, PersistentRecordValue,
    RecordMutation, StateDirectory, StorageAccountingLimits, StorageControl, StorageFaultInjector,
    StorageMutationBatch, StorageMutationHead, StorageOwner, StoragePort, StoredKey, TableId,
};
use agenc_relay_types::{AccountRandomId, TransactionId};

use crate::restore::restore_and_start;
use crate::support::{
    InitializedLiveFixture, TestDirectory, initialized_live_fixture, live_open_config, test_limits,
    trusted_signer,
};

/// More manifests than the installation deletes, so that a rest of them stays.
const MANIFESTS: u64 = 300;
/// Batches that are stored beside the scan.
const BESIDE: u64 = 20;

/// Stores new accounts one by one, and keeps the state of the database that every batch names.
struct Accounts {
    port: StoragePort,
    stored: u64,
    commit_sequence: u64,
    logical_database_bytes: u64,
    backup_stream_bytes: u64,
}

impl Accounts {
    fn new(port: StoragePort, fixture: &InitializedLiveFixture) -> Self {
        Self {
            port,
            stored: 0,
            commit_sequence: 0,
            logical_database_bytes: fixture.logical_database_bytes,
            backup_stream_bytes: fixture.backup_stream_bytes,
        }
    }

    fn store_one(&mut self) -> Result<(), Box<dyn Error>> {
        let mut id = [0_u8; 16];
        id[8..].copy_from_slice(&self.stored.to_be_bytes());
        let head = StorageMutationHead {
            transaction_id: TransactionId::from_bytes(id),
            expected_storage_commit_sequence: self.commit_sequence,
            expected_state_generation: self.stored,
            advances_state: true,
        };
        let limits = test_limits();
        let accounting = StorageAccountingLimits {
            current_logical_database_bytes: self.logical_database_bytes,
            current_bulk_database_bytes: 0,
            current_backup_stream_bytes: self.backup_stream_bytes,
            database_max_bytes: limits.database_max_bytes,
            backup_max_bytes: limits.backup_max_bytes,
        };
        let key = AccountRandomId::from_bytes(id).to_text().into_bytes();
        let body = crate::domain_records::live_body(TableId::Account, 1)?;
        let account =
            PersistentRecordValue::new(TableId::Account, 1, 1, 1, None, Vec::new(), body)?;
        let account = RecordMutation::put(
            TableId::Account,
            StoredKey::new(key)?,
            1,
            None,
            account.encode()?,
        )?;
        let batch = StorageMutationBatch::new(head, accounting, vec![account], Vec::new())?;
        let CommitOutcome::Committed(receipt) = self.port.try_commit(batch)?.wait()? else {
            return Err("an account was not stored".into());
        };
        let statistics = self.port.try_statistics()?.wait()?;
        self.stored += 1;
        self.commit_sequence = receipt.storage_commit_sequence;
        self.logical_database_bytes = statistics.logical_database_bytes();
        self.backup_stream_bytes = statistics.backup_stream_bytes();
        Ok(())
    }

    fn observe_checkpoint(&mut self, receipt: &CheckpointReceipt) {
        self.commit_sequence = receipt.storage_commit_sequence;
        self.logical_database_bytes = receipt.logical_database_bytes;
        self.backup_stream_bytes = receipt.backup_stream_bytes;
    }
}

fn wait_for_the_end_of_the_scan(control: &StorageControl) -> Result<(), Box<dyn Error>> {
    let deadline = Instant::now() + Duration::from_secs(30);
    while !control.checkpoint_ready() {
        if Instant::now() > deadline {
            return Err("the scan does not end".into());
        }
        thread::sleep(Duration::from_millis(1));
    }
    Ok(())
}

#[test]
fn a_due_checkpoint_starts_by_itself_and_holds_no_batch_up() -> Result<(), Box<dyn Error>> {
    let source = initialized_live_fixture()?;
    let faults = StorageFaultInjector::disabled()
        .with_checkpoint_after(MANIFESTS)
        .with_held_checkpoint_scan();
    let owner = StorageOwner::start(live_open_config(StateDirectory::open_with_faults(
        source.directory.path(),
        faults.clone(),
    )?))?;
    let control = owner.control();
    let mut accounts = Accounts::new(owner.port(), &source);
    for _ in 0..MANIFESTS + BESIDE {
        accounts.store_one()?;
    }
    assert!(!control.checkpoint_ready());
    faults.release_checkpoint_scan();
    wait_for_the_end_of_the_scan(&control)?;

    let CheckpointOutcome::Installed(receipt) = owner.port().try_checkpoint()?.wait()? else {
        return Err("the checkpoint was not installed".into());
    };
    assert_eq!(receipt.cut_manifest_sequence, MANIFESTS);
    assert_eq!(receipt.installation_manifest_sequence, MANIFESTS + BESIDE);
    assert!(!control.checkpoint_ready());

    // A backup leaves out the manifests that the checkpoint has replaced.
    let directory = TestDirectory::create()?;
    let signing_key = SigningKey::from_seed(&[151; 64]);
    let trusted = trusted_signer(&signing_key)?;
    let backup = owner
        .port()
        .try_backup(
            BackupDestination::new(directory.path(), "behind.agenc")?,
            signing_key,
            1_000,
            [152; 16],
        )?
        .wait()?;
    let stored = MANIFESTS + BESIDE;
    let login_key_state = 1;
    let key_check_and_state = 2;
    let checkpoints = 2;
    assert_eq!(
        backup.record_count,
        stored + login_key_state + key_check_and_state + checkpoints + BESIDE
    );
    accounts.observe_checkpoint(&receipt);
    accounts.store_one()?;
    owner.shutdown()?;

    let reopened = StorageOwner::start(live_open_config(StateDirectory::open(
        source.directory.path(),
    )?))?;
    let recovered = reopened.recovered_state();
    assert_eq!(recovered.storage_commit_sequence(), stored + 2);
    assert_eq!(recovered.table_record_count(TableId::Account), stored + 1);
    reopened.shutdown()?;

    let (_receipt, restored) = restore_and_start(directory.path(), "behind.agenc", trusted)?;
    let recovered = restored.recovered_state();
    assert_eq!(recovered.table_record_count(TableId::Account), stored);
    restored.shutdown()?;
    Ok(())
}
