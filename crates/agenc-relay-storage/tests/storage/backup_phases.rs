//! Backups that the owner of a running storage makes: beside changes, on a full disk, after a
//! failure and beside a stop.

use std::error::Error;
use std::fs;
use std::ops::Range;
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;

use agenc_relay_crypto::{RollbackGuardRootKey, SIGNATURE_BYTES, SigningKey, StorageMasterKey};
use agenc_relay_storage::{
    BackupDestination, BackupReceipt, FilesystemCause, MAX_STORAGE_TRANSACTION_PHYSICAL_GROWTH,
    StorageError, StorageFaultBoundary, StorageFaultCase, StorageFaultInjector, StorageFaultSite,
    StoragePort, verify_backup,
};

use crate::support::{
    TestDirectory, commit, directory_names, new_account, new_database, start, start_with_faults,
    trusted_signer,
};

const SIGNING_KEY: [u8; 64] = [209; 64];
const BACKUP_TEMPORARY_PREFIX: &str = ".agenc-backup-tmp-v1-";
const SCRATCH_PREFIX: &str = ".agenc-recovery-scratch-v1-";

fn names_with_prefix(directory: &Path, prefix: &str) -> Result<Vec<String>, Box<dyn Error>> {
    Ok(directory_names(directory)?
        .into_iter()
        .filter(|name| name.starts_with(prefix))
        .collect())
}

/// Adds accounts with one batch.
fn add_accounts(port: &StoragePort, numbers: Range<u32>) -> Result<(), Box<dyn Error>> {
    commit(port, numbers.map(new_account).collect::<Result<_, _>>()?)?;
    Ok(())
}

fn backup(
    port: &StoragePort,
    directory: &Path,
    name: &str,
    backup_id: u8,
) -> Result<BackupReceipt, StorageError> {
    port.try_backup(
        BackupDestination::new(directory, name)?,
        SigningKey::from_seed(&SIGNING_KEY),
        1_700_000_000,
        [backup_id; 16],
    )?
    .wait()
}

/// Verifies a published backup and returns it without its signature, which is another
/// one in every backup.
fn verified_bytes(path: &Path, receipt: &BackupReceipt) -> Result<Vec<u8>, Box<dyn Error>> {
    let mut bytes = fs::read(path)?;
    let verified = verify_backup(
        bytes.as_slice(),
        &StorageMasterKey::from_bytes([207; 32]),
        &RollbackGuardRootKey::from_bytes([208; 32]),
        &[trusted_signer(&SigningKey::from_seed(&SIGNING_KEY))?],
        receipt.stream_bytes,
    )?;
    assert_eq!(u64::try_from(bytes.len())?, receipt.stream_bytes);
    assert_eq!(&verified.receipt, receipt);
    bytes.truncate(bytes.len().saturating_sub(SIGNATURE_BYTES));
    Ok(bytes)
}

#[test]
fn a_backup_that_fits_writes_the_authenticated_length_and_one_cut_survives_interleaved_commits()
-> Result<(), Box<dyn Error>> {
    let fixture = new_database()?;
    let owner = start(&fixture)?;
    let port = owner.port();
    // More rows than one production slice holds, so every pass takes at
    // least two slices under the real budget.
    add_accounts(&port, 0..4_200)?;
    let authenticated_length = port.try_statistics()?.wait()?.backup_stream_bytes();
    let backups = TestDirectory::create()?;

    let single_cut = backup(&port, backups.path(), "single-cut.backup", 1)?;
    assert_eq!(single_cut.stream_bytes, authenticated_length);
    let single_cut_bytes = verified_bytes(&backups.path().join("single-cut.backup"), &single_cut)?;

    // The cut is captured before the commits submitted behind it are served.
    let interleaved = port.try_backup(
        BackupDestination::new(backups.path(), "interleaved.backup")?,
        SigningKey::from_seed(&SIGNING_KEY),
        1_700_000_000,
        [1; 16],
    )?;
    for number in 10_000..10_003 {
        add_accounts(&port, number..number + 1)?;
    }
    let interleaved = interleaved.wait()?;
    let interleaved_bytes =
        verified_bytes(&backups.path().join("interleaved.backup"), &interleaved)?;
    assert_eq!(interleaved.record_count, single_cut.record_count);
    assert!(
        interleaved_bytes == single_cut_bytes,
        "interleaved stream differs"
    );
    assert!(port.try_statistics()?.wait()?.backup_stream_bytes() > authenticated_length);

    // Each interleaved commit added its account row and its manifest row.
    let later = backup(&port, backups.path(), "later.backup", 2)?;
    assert_eq!(later.record_count, single_cut.record_count + 6);
    assert_eq!(
        directory_names(backups.path())?,
        vec![
            "interleaved.backup".to_owned(),
            "later.backup".to_owned(),
            "single-cut.backup".to_owned(),
        ]
    );
    assert_eq!(
        names_with_prefix(fixture.path(), SCRATCH_PREFIX)?,
        Vec::<String>::new()
    );
    owner.shutdown()?;
    Ok(())
}

#[test]
fn a_refusal_at_each_pass_boundary_leaves_no_temporary_and_the_same_name_retries()
-> Result<(), Box<dyn Error>> {
    // Every row is observed once per pass: accounting, copy, verification.
    for (pass, boundary) in [
        (0, StorageFaultBoundary::Before),
        (1, StorageFaultBoundary::After),
        (2, StorageFaultBoundary::Before),
    ] {
        let fixture = new_database()?;
        let faults = StorageFaultInjector::new(
            StorageFaultCase {
                site: StorageFaultSite::BackupRecord,
                boundary,
            },
            u64::MAX,
        )?;
        let owner = start_with_faults(&fixture, faults.clone())?;
        let port = owner.port();
        add_accounts(&port, 0..7)?;
        let backups = TestDirectory::create()?;
        let clean = backup(&port, backups.path(), "clean.backup", 1)?;
        faults.arm_after_current(clean.record_count * pass + 1)?;
        assert_eq!(
            backup(&port, backups.path(), "retry.backup", 2),
            Err(StorageError::DatabaseRejected),
            "pass {pass}"
        );
        faults.verify_fired()?;
        assert_eq!(
            directory_names(backups.path())?,
            vec!["clean.backup".to_owned()],
            "pass {pass}"
        );
        assert_eq!(
            names_with_prefix(fixture.path(), SCRATCH_PREFIX)?,
            Vec::<String>::new()
        );
        let retry = backup(&port, backups.path(), "retry.backup", 2)?;
        assert_eq!(retry.record_count, clean.record_count);
        assert_eq!(retry.stream_bytes, clean.stream_bytes);
        verified_bytes(&backups.path().join("retry.backup"), &retry)?;
        owner.shutdown()?;
    }
    Ok(())
}

#[test]
fn a_backup_leaves_the_room_that_every_change_needs() -> Result<(), Box<dyn Error>> {
    let fixture = new_database()?;
    let owner = start(&fixture)?;
    let output_length = owner.recovered_state().backup_stream_bytes();
    owner.shutdown()?;
    let needed = output_length + MAX_STORAGE_TRANSACTION_PHYSICAL_GROWTH;
    // The free space is made up: the reserve and this much.
    for (label, headroom, admits) in [
        ("minus one", needed - 1, false),
        ("equal", needed, true),
        ("plus one", needed + 1, true),
    ] {
        let backups = TestDirectory::create()?;
        let owner = start_with_faults(
            &fixture,
            StorageFaultInjector::disabled().with_capacity_headroom(headroom),
        )?;
        let outcome = backup(&owner.port(), backups.path(), "boundary.backup", 1);
        let _ = owner.shutdown();
        match outcome {
            Ok(receipt) => {
                assert!(admits, "{label} admitted");
                assert_eq!(receipt.stream_bytes, output_length);
                verified_bytes(&backups.path().join("boundary.backup"), &receipt)?;
            }
            Err(StorageError::FilesystemRejected(FilesystemCause::InsufficientCapacity)) => {
                assert!(!admits, "{label} refused");
                // Side-effect free: neither the final name nor a temporary.
                assert_eq!(directory_names(backups.path())?, Vec::<String>::new());
            }
            Err(error) => return Err(format!("{label}: {error}").into()),
        }
        assert_eq!(
            names_with_prefix(backups.path(), BACKUP_TEMPORARY_PREFIX)?,
            Vec::<String>::new()
        );
        assert_eq!(
            names_with_prefix(fixture.path(), SCRATCH_PREFIX)?,
            Vec::<String>::new()
        );
    }
    Ok(())
}

#[test]
fn a_restart_between_phases_sweeps_every_temporary_and_the_next_backup_publishes()
-> Result<(), Box<dyn Error>> {
    let fixture = new_database()?;
    let backups = TestDirectory::create()?;
    // What a kill between phases leaves behind: a backup temporary and a
    // scratch, both random-named under their fixed prefixes.
    for (directory, prefix) in [
        (backups.path(), BACKUP_TEMPORARY_PREFIX),
        (fixture.path(), SCRATCH_PREFIX),
    ] {
        let stale = directory.join(format!("{prefix}{}", "b".repeat(32)));
        fs::write(&stale, b"left behind")?;
        fs::set_permissions(&stale, fs::Permissions::from_mode(0o600))?;
    }
    let owner = start(&fixture)?;
    assert_eq!(
        names_with_prefix(fixture.path(), SCRATCH_PREFIX)?,
        Vec::<String>::new(),
        "the open did not sweep the stale scratch"
    );
    let port = owner.port();
    add_accounts(&port, 0..5)?;
    let receipt = backup(&port, backups.path(), "swept.backup", 1)?;
    verified_bytes(&backups.path().join("swept.backup"), &receipt)?;
    assert_eq!(
        directory_names(backups.path())?,
        vec!["swept.backup".to_owned()],
        "the stale temporary survived publication"
    );

    // An orderly stop while a backup may still be in its phases either
    // cancels it or lets it publish; it never leaves a temporary, and the
    // restarted owner publishes a fresh name.
    let pending = port.try_backup(
        BackupDestination::new(backups.path(), "stopped.backup")?,
        SigningKey::from_seed(&SIGNING_KEY),
        1_700_000_000,
        [2; 16],
    )?;
    owner.shutdown()?;
    match pending.wait() {
        Ok(receipt) => {
            verified_bytes(&backups.path().join("stopped.backup"), &receipt)?;
        }
        Err(StorageError::Unavailable) => assert!(!backups.path().join("stopped.backup").exists()),
        Err(error) => return Err(error.into()),
    }
    assert_eq!(
        names_with_prefix(backups.path(), BACKUP_TEMPORARY_PREFIX)?,
        Vec::<String>::new()
    );
    assert_eq!(
        names_with_prefix(fixture.path(), SCRATCH_PREFIX)?,
        Vec::<String>::new()
    );
    let owner = start(&fixture)?;
    let receipt = backup(&owner.port(), backups.path(), "restarted.backup", 3)?;
    verified_bytes(&backups.path().join("restarted.backup"), &receipt)?;
    owner.shutdown()?;
    Ok(())
}
