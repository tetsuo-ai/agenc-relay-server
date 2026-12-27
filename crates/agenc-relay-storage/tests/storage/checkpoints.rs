//! A checkpoint with a running owner: what is stored beside it, and what a start and a restore
//! make of the database behind it.

use std::error::Error;
use std::thread;
use std::time::{Duration, Instant};

use agenc_relay_crypto::SigningKey;
use agenc_relay_storage::{
    BackupDestination, CheckpointOutcome, StorageControl, StorageFaultInjector, TableId,
};

use crate::restore::restore_and_start;
use crate::support::{
    TestDirectory, commit, new_account, new_database, start, start_with_faults, trusted_signer,
};

/// More manifests than the installation deletes, so that a rest of them stays.
const MANIFESTS: u32 = 300;
/// Batches that are stored beside the scan.
const BESIDE: u32 = 20;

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
    let source = new_database()?;
    let faults = StorageFaultInjector::disabled()
        .with_checkpoint_after(MANIFESTS.into())
        .with_held_checkpoint_scan();
    let owner = start_with_faults(&source, faults.clone())?;
    let control = owner.control();
    let stored = MANIFESTS + BESIDE;
    for number in 0..stored {
        commit(&owner.port(), vec![new_account(number)?])?;
    }
    assert!(!control.checkpoint_ready());
    faults.release_checkpoint_scan();
    wait_for_the_end_of_the_scan(&control)?;

    let CheckpointOutcome::Installed(receipt) = owner.port().try_checkpoint()?.wait()? else {
        return Err("the checkpoint was not installed".into());
    };
    assert_eq!(receipt.cut_manifest_sequence, u64::from(MANIFESTS));
    assert_eq!(receipt.installation_manifest_sequence, u64::from(stored));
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
    let login_key_state = 1;
    let key_check_and_state = 2;
    let checkpoints = 2;
    assert_eq!(
        backup.record_count,
        u64::from(stored + login_key_state + key_check_and_state + checkpoints + BESIDE)
    );
    commit(&owner.port(), vec![new_account(stored)?])?;
    owner.shutdown()?;

    let reopened = start(&source)?;
    let recovered = reopened.recovered_state();
    let stored = u64::from(stored);
    assert_eq!(recovered.storage_commit_sequence(), stored + 2);
    assert_eq!(recovered.table_record_count(TableId::Account), stored + 1);
    reopened.shutdown()?;

    let (_receipt, restored) = restore_and_start(directory.path(), "behind.agenc", trusted)?;
    let recovered = restored.recovered_state();
    assert_eq!(recovered.table_record_count(TableId::Account), stored);
    restored.shutdown()?;
    Ok(())
}
