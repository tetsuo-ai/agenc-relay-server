//! What becomes of a few rows: changes, a backup, a checkpoint and the next start.

use std::error::Error;
use std::fs;

use agenc_relay_crypto::{RollbackGuardRootKey, SigningKey, StorageMasterKey};
use agenc_relay_storage::{
    BackupDestination, CheckpointOutcome, CommitOutcome, FilesystemCause, PersistentRecordValue,
    ReadPlan, RecordMutation, StorageError, StorageMutationBatch, StorageMutationHead,
    StorageOwner, StoragePort, StoredKey, TableId, verify_backup,
};

use crate::support::{
    TestDirectory, account_key, commit, directory_names, existing, new_account, new_database,
    present_state, start, trusted_signer,
};

const SIGNER: [u8; 64] = [22; 64];

/// The content of an account that is not the one that [`new_account`] stores.
fn other_account() -> Result<Vec<u8>, StorageError> {
    let body = crate::domain_records::live_body(TableId::Account, 2)?;
    PersistentRecordValue::new(TableId::Account, 1, 2, 1, None, Vec::new(), body)?.encode()
}

/// Stores an account, replaces it and deletes it, with one batch each.
fn store_replace_and_delete(port: &StoragePort) -> Result<(), Box<dyn Error>> {
    let table = TableId::Account;
    let key = account_key(1)?;
    commit(port, vec![new_account(1)?])?;
    let stored = Some(existing(port, table, &key)?);
    let replacement = RecordMutation::put(table, key.clone(), 1, stored, other_account()?)?;
    commit(port, vec![replacement])?;
    let stored = existing(port, table, &key)?;
    commit(port, vec![RecordMutation::delete(table, key, stored)])?;
    Ok(())
}

/// Returns the keys of all accounts.
fn accounts(port: &StoragePort) -> Result<Vec<Vec<u8>>, StorageError> {
    let range = ReadPlan::range(
        TableId::Account,
        StoredKey::new(vec![0])?,
        StoredKey::new(vec![u8::MAX])?,
        10,
        agenc_relay_storage::MAX_RANGE_READ_BYTES,
    )?;
    let rows = port.try_read(range)?.wait()?.records;
    Ok(rows.iter().map(|row| row.key.as_bytes().to_vec()).collect())
}

#[test]
fn a_batch_counts_up_and_one_for_an_earlier_state_is_refused() -> Result<(), Box<dyn Error>> {
    let database = new_database()?;
    let owner = start(&database)?;
    let port = owner.port();
    let (earlier, accounting) = present_state(&port)?;
    let receipt = commit(&port, vec![new_account(1)?])?;
    assert_eq!(receipt.storage_commit_sequence, 1);
    assert_eq!(receipt.state_generation, 1);

    let (present, _) = present_state(&port)?;
    for head in [
        earlier,
        StorageMutationHead {
            expected_storage_commit_sequence: 0,
            ..present
        },
        StorageMutationHead {
            expected_state_generation: 0,
            ..present
        },
    ] {
        let batch = StorageMutationBatch::new(head, accounting, vec![new_account(2)?], Vec::new())?;
        assert!(matches!(
            port.try_commit(batch)?.wait()?,
            CommitOutcome::Rejected(StorageError::StaleState)
        ));
    }
    assert_eq!(accounts(&port)?, [account_key(1)?.as_bytes()]);
    owner.shutdown()?;
    Ok(())
}

#[test]
fn a_row_is_only_replaced_or_deleted_as_it_is_stored() -> Result<(), Box<dyn Error>> {
    let database = new_database()?;
    let owner = start(&database)?;
    let port = owner.port();
    let table = TableId::Account;
    let key = account_key(1)?;
    commit(&port, vec![new_account(1)?])?;
    let first = existing(&port, table, &key)?;
    let replace = |before| RecordMutation::put(table, account_key(1)?, 1, before, other_account()?);
    commit(&port, vec![replace(Some(first))?])?;

    for outdated in [
        new_account(1)?,
        replace(Some(first))?,
        RecordMutation::delete(table, key.clone(), first),
        RecordMutation::delete(table, account_key(2)?, first),
    ] {
        let refusal = commit(&port, vec![outdated])
            .err()
            .map(|error| error.to_string());
        assert_eq!(refusal, Some(StorageError::StaleState.to_string()));
    }
    let second = existing(&port, table, &key)?;
    commit(&port, vec![RecordMutation::delete(table, key, second)])?;
    assert!(accounts(&port)?.is_empty());
    owner.shutdown()?;
    Ok(())
}

/// Makes a backup of a database with the manifests of three batches, and returns its bytes.
fn small_backup(owner: &StorageOwner) -> Result<Vec<u8>, Box<dyn Error>> {
    let port = owner.port();
    store_replace_and_delete(&port)?;
    let backups = TestDirectory::create()?;
    let backup = |id| {
        let destination = BackupDestination::new(backups.path(), "small.backup")?;
        port.try_backup(
            destination,
            SigningKey::from_seed(&SIGNER),
            1_800_000_000,
            [id; 16],
        )?
        .wait()
    };
    let receipt = backup(1)?;
    // The check of the keys, the counters, the state of the login index key, a checkpoint and three
    // manifests. Another length means another format.
    assert_eq!((receipt.record_count, receipt.stream_bytes), (7, 7_472));
    let bytes = fs::read(backups.path().join("small.backup"))?;

    assert_eq!(
        backup(2),
        Err(StorageError::FilesystemRejected(
            FilesystemCause::UnsafePath
        ))
    );
    assert_eq!(fs::read(backups.path().join("small.backup"))?, bytes);
    assert_eq!(directory_names(backups.path())?, ["small.backup"]);
    Ok(bytes)
}

#[test]
fn a_backup_opens_with_its_own_keys_and_as_it_was_written() -> Result<(), Box<dyn Error>> {
    let database = new_database()?;
    let owner = start(&database)?;
    let backup = small_backup(&owner)?;
    owner.shutdown()?;

    let read_with = |bytes: &[u8], master_key, guard_key, signer| {
        verify_backup(
            bytes,
            &StorageMasterKey::from_bytes([master_key; 32]),
            &RollbackGuardRootKey::from_bytes([guard_key; 32]),
            &[trusted_signer(&SigningKey::from_seed(&signer))?],
            u64::MAX,
        )
        .map(|verified| verified.receipt.stream_bytes)
    };
    let length = u64::try_from(backup.len())?;
    assert_eq!(read_with(&backup, 207, 208, SIGNER), Ok(length));
    let refused = Err(StorageError::AuthenticationFailed);
    assert_eq!(read_with(&backup, 99, 208, SIGNER), refused);
    assert_eq!(read_with(&backup, 207, 99, SIGNER), refused);
    assert_eq!(read_with(&backup, 207, 208, [99; 64]), refused);

    for shorter in [0, 1, 20, 21, 100, backup.len() - 1] {
        assert_eq!(
            read_with(&backup[..shorter], 207, 208, SIGNER),
            Err(StorageError::InvalidEncoding),
            "only {shorter} bytes"
        );
    }
    for offset in 0..backup.len() {
        let mut changed = backup.clone();
        changed[offset] ^= 1;
        let error = read_with(&changed, 207, 208, SIGNER).err();
        assert!(
            matches!(
                error,
                Some(
                    StorageError::InvalidEncoding
                        | StorageError::UnsupportedVersion
                        | StorageError::AuthenticationFailed
                        | StorageError::StaleState
                )
            ),
            "another byte at {offset}: {error:?}"
        );
    }
    Ok(())
}

#[test]
fn a_checkpoint_takes_the_place_of_the_manifests_before_it() -> Result<(), Box<dyn Error>> {
    let database = new_database()?;
    let owner = start(&database)?;
    store_replace_and_delete(&owner.port())?;
    let outcome = owner.port().try_checkpoint()?.wait()?;
    assert!(matches!(outcome, CheckpointOutcome::Installed(_)));
    owner.shutdown()?;

    let owner = start(&database)?;
    assert_eq!(owner.recovered_state().storage_commit_sequence(), 4);
    let port = owner.port();
    let is_there = |table, sequence: u64| {
        let key = StoredKey::new(sequence.to_be_bytes().to_vec())?;
        let rows = port.try_read(ReadPlan::exact(table, key))?.wait()?.records;
        Ok::<_, StorageError>(!rows.is_empty())
    };
    for manifest in 1..=3 {
        assert!(!is_there(TableId::IntegrityManifest, manifest)?);
    }
    // The one of a new database is still there, because the new one names it.
    for checkpoint in [0, 3] {
        assert!(is_there(TableId::IntegrityCheckpoint, checkpoint)?);
    }
    owner.shutdown()?;
    Ok(())
}
