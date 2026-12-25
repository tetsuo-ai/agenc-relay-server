//! A checkpoint with a running owner: what is stored beside it, and what a start and a restore
//! make of the database behind it.

use std::error::Error;
use std::thread;
use std::time::{Duration, Instant};

use agenc_relay_crypto::SigningKey;
use agenc_relay_storage::{
    BackupDestination, CheckpointOutcome, StateDirectory, StorageFaultInjector, StorageLimitWriter,
    StorageOwner, TableId,
};

use crate::bounded_scratch::AccountDriver;
use crate::restore::restore_and_start;
use crate::support::{TestDirectory, initialized_live_fixture, live_open_config, trusted_signer};

/// More manifests than the installation deletes, so that a rest of them stays.
const MANIFESTS: u64 = 300;
/// Batches that are stored beside the scan.
const BESIDE: u64 = 20;

fn wait_for_the_end_of_the_scan(limits: &StorageLimitWriter) -> Result<(), Box<dyn Error>> {
    let deadline = Instant::now() + Duration::from_secs(30);
    while !limits.checkpoint_ready()? {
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
    let mut owner = StorageOwner::start(live_open_config(StateDirectory::open_with_faults(
        source.directory.path(),
        faults.clone(),
    )?))?;
    let limits = owner.take_limit_writer()?;
    let mut driver = AccountDriver::new(owner.port(), &source);
    for _ in 0..MANIFESTS + BESIDE {
        driver.commit_certainly(1)?;
    }
    assert!(!limits.checkpoint_ready()?);
    faults.release_checkpoint_scan();
    wait_for_the_end_of_the_scan(&limits)?;

    let CheckpointOutcome::Installed(receipt) = owner.port().try_checkpoint()?.wait()? else {
        return Err("the checkpoint was not installed".into());
    };
    assert_eq!(receipt.cut_manifest_sequence, MANIFESTS);
    assert_eq!(receipt.installation_manifest_sequence, MANIFESTS + BESIDE);
    assert!(!limits.checkpoint_ready()?);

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
    let accounts = MANIFESTS + BESIDE;
    let login_key_state = 1;
    let key_check_and_state = 2;
    let checkpoints = 2;
    assert_eq!(
        backup.record_count,
        accounts + login_key_state + key_check_and_state + checkpoints + BESIDE
    );
    driver.observe_checkpoint(&receipt);
    driver.commit_certainly(1)?;
    owner.shutdown()?;

    let reopened = StorageOwner::start(live_open_config(StateDirectory::open(
        source.directory.path(),
    )?))?;
    let recovered = reopened.recovered_state();
    assert_eq!(recovered.storage_commit_sequence(), accounts + 2);
    assert_eq!(recovered.table_record_count(TableId::Account), accounts + 1);
    reopened.shutdown()?;

    let (_receipt, restored) = restore_and_start(directory.path(), "behind.agenc", trusted)?;
    let recovered = restored.recovered_state();
    assert_eq!(recovered.table_record_count(TableId::Account), accounts);
    restored.shutdown()?;
    Ok(())
}
