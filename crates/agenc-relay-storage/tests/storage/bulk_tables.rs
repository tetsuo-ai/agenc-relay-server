//! Bulk tables through the storage owner: rows are read back in steps, are still there after a
//! restart, and are not in a backup.

use std::error::Error;
use std::fs::File;

use agenc_relay_crypto::{DatabaseBinding, RollbackGuardRootKey, SigningKey, StorageMasterKey};
use agenc_relay_storage::{
    BULK_RECORD_SCHEMA, BackupDestination, BulkWrite, CommitReceipt, ReadPlan, SealedRecord,
    StorageError, StorageMutationBatch, StorageMutationHead, StoragePort, StoredKey, TableId,
    verify_backup,
};
use agenc_relay_types::{DatabaseId, NetworkId, ServerId, ServerIncarnation};

use crate::support::{
    TestDirectory, committed, new_database, present_state, start, trusted_signer,
};

const TABLE: TableId = TableId::ConversationData;

fn key(number: u16) -> Result<StoredKey, StorageError> {
    StoredKey::new(number.to_be_bytes().to_vec())
}

/// Commits bulk writes alone.
fn commit(port: &StoragePort, writes: Vec<BulkWrite>) -> Result<CommitReceipt, Box<dyn Error>> {
    let (head, accounting) = present_state(port)?;
    let head = StorageMutationHead {
        advances_state: false,
        ..head
    };
    let batch = StorageMutationBatch::new(head, accounting, Vec::new(), writes)?;
    committed(port.try_commit(batch)?.wait()?)
}

/// Reads and opens all rows, `byte_limit` bytes at a time, and returns the length of each and
/// how many rows every step brought.
fn read_rows(
    port: &StoragePort,
    byte_limit: usize,
) -> Result<(Vec<usize>, Vec<usize>), Box<dyn Error>> {
    let master_key = StorageMasterKey::from_bytes([207; 32]);
    let binding = DatabaseBinding::new(
        NetworkId::from_bytes([201; 32]),
        ServerId::from_bytes([202; 16]),
        ServerIncarnation::from_bytes([204; 16]),
        DatabaseId::from_bytes([205; 16]),
    );
    let mut lengths = Vec::new();
    let mut steps = Vec::new();
    let mut start = key(0)?;
    loop {
        let plan = ReadPlan::range(TABLE, start, key(u16::MAX)?, 4_096, byte_limit)?;
        let result = port.try_read(plan)?.wait()?;
        steps.push(result.records.len());
        for record in &result.records {
            let sealed = SealedRecord::decode(&record.sealed_record)?;
            let schema = BULK_RECORD_SCHEMA;
            let row = sealed.open(&master_key, binding, TABLE, schema, 1, &record.key)?;
            lengths.push(row.expose_for_storage_codec().len());
        }
        let Some(last) = result.records.last().filter(|_| result.truncated) else {
            return Ok((lengths, steps));
        };
        // The key after the last one.
        start = StoredKey::new([last.key.as_bytes(), &[0]].concat())?;
    }
}

#[test]
fn bulk_rows_are_read_in_steps_survive_a_restart_and_are_not_in_a_backup()
-> Result<(), Box<dyn Error>> {
    let fixture = new_database()?;
    let owner = start(&fixture)?;
    let port = owner.port();
    let before = port.try_statistics()?.wait()?;

    let written = [1_000, 2_000, 30_000, 0, 1_000];
    let writes = (1..)
        .zip(written)
        .map(|(number, bytes)| BulkWrite::put(TABLE, key(number)?, vec![7; bytes]))
        .collect::<Result<_, _>>()?;
    let receipt = commit(&port, writes)?;
    // Each row counts its key, its sealed bytes and ten more.
    let bytes = written
        .iter()
        .map(|bytes| 2 + 56 + 10 + bytes)
        .sum::<usize>();
    assert_eq!(receipt.bulk_database_bytes, u64::try_from(bytes)?);
    assert_eq!(read_rows(&port, 5_000)?, (written.to_vec(), vec![2, 1, 2]));

    // A backup is what it would be without them.
    let backups = TestDirectory::create()?;
    let signing_key = SigningKey::from_seed(&[209; 64]);
    let trusted = trusted_signer(&signing_key)?;
    let destination = BackupDestination::new(backups.path(), "backup")?;
    let backup = port
        .try_backup(destination, signing_key, 1_700_000_000, [1; 16])?
        .wait()?;
    assert_eq!(backup.stream_bytes, before.backup_stream_bytes());
    let verified = verify_backup(
        File::open(backups.path().join("backup"))?,
        &StorageMasterKey::from_bytes([207; 32]),
        &RollbackGuardRootKey::from_bytes([208; 32]),
        &[trusted],
        backup.stream_bytes,
    )?;
    assert_eq!(verified.receipt, backup);

    owner.shutdown()?;
    let owner = start(&fixture)?;
    let port = owner.port();
    let recovered = owner.recovered_state().bulk_database_bytes();
    assert_eq!(recovered, receipt.bulk_database_bytes);
    assert_eq!(read_rows(&port, 1)?, (written.to_vec(), vec![1; 5]));
    let deletion = BulkWrite::delete_range(TABLE, key(0)?, key(4)?, 9)?;
    let receipt = commit(&port, vec![deletion])?;
    assert_eq!(receipt.range_deletions, [3]);
    assert_eq!(read_rows(&port, 5_000)?, (vec![0, 1_000], vec![2]));
    let statistics = port.try_statistics()?.wait()?;
    assert_eq!(
        statistics.bulk_database_bytes(),
        receipt.bulk_database_bytes
    );
    assert_eq!(
        statistics.logical_database_bytes(),
        before.logical_database_bytes()
    );
    owner.shutdown()?;
    Ok(())
}
