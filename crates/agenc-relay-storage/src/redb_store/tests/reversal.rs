//! Undoing manifests in a temporary database.
#![forbid(unsafe_code)]

use super::*;

fn manifest(
    number: u64,
    mutations: Vec<IntegrityRecordMutation>,
) -> Result<IntegrityManifest, StorageError> {
    IntegrityManifest::new(IntegrityManifestTbs::new(
        DatabaseId::from_bytes([5; 16]),
        number,
        number,
        0,
        0,
        StorageDigest::from_bytes([0; 32]),
        mutations,
    )?)
}

#[test]
fn a_row_can_only_be_undone_from_the_version_that_the_manifest_left() -> Result<(), StorageError> {
    let directory = TestDirectory::create("recovery")?;
    let mut scratch = RecoveryScratch::create(scratch(&directory, "recovery.redb")?, ALWAYS)?;
    let stored_key = StoredKey::new(vec![3_u8; 32])?;
    let digest = StorageDigest::from_bytes([4_u8; 32]);
    let present = IntegrityRecordVersion::Present {
        record_schema: 1,
        sealed_record_id: digest,
    };

    let mut writer = scratch.begin_current();
    writer.insert_current(TableId::RequestResult, &stored_key, 1, digest)?;
    writer.finish()?;
    assert_eq!(scratch.digest()?.0, 1);

    let other = IntegrityRecordVersion::Present {
        record_schema: 2,
        sealed_record_id: digest,
    };
    let absent = IntegrityRecordVersion::Absent;
    let mutation = |before, after| {
        IntegrityRecordMutation::new(TableId::RequestResult, stored_key.clone(), before, after)
    };
    let mut reversal = scratch.begin_reversal();
    reversal.undo(&manifest(1, vec![mutation(absent, other)?])?)?;
    assert_eq!(reversal.finish(), Err(StorageError::StaleState));

    // The row was inserted, deleted, inserted again and replaced; the newest comes first.
    let mut reversal = scratch.begin_reversal();
    reversal.undo(&manifest(4, vec![mutation(other, present)?])?)?;
    reversal.undo(&manifest(3, vec![mutation(absent, other)?])?)?;
    reversal.undo(&manifest(2, vec![mutation(present, absent)?])?)?;
    reversal.finish()?;
    assert_eq!(scratch.digest()?.0, 1);
    let mut reversal = scratch.begin_reversal();
    reversal.undo(&manifest(1, vec![mutation(absent, present)?])?)?;
    reversal.finish()?;
    assert_eq!(scratch.digest()?.0, 0);
    Ok(())
}

#[test]
fn manifests_are_undone_in_slices_that_do_not_end_with_a_manifest() -> Result<(), StorageError> {
    let directory = TestDirectory::create("reversal")?;
    let mut scratch = RecoveryScratch::create(scratch(&directory, "recovery.redb")?, ALWAYS)?;
    let digest = StorageDigest::from_bytes([4_u8; 32]);
    let manifests = 5_u64;
    let rows = SCRATCH_SLICE_ROWS / 4;
    let key = |manifest: u64, row: usize| {
        StoredKey::new([manifest.to_be_bytes(), (row as u64).to_be_bytes()].concat())
    };
    let mut writer = scratch.begin_current();
    for number in 1..=manifests {
        for row in 0..rows {
            writer.insert_current(TableId::RequestResult, &key(number, row)?, 1, digest)?;
        }
    }
    writer.finish()?;
    assert_eq!(scratch.digest()?.0, manifests * rows as u64);

    let mut reversal = scratch.begin_reversal();
    for number in (1..=manifests).rev() {
        let inserted = (0..rows)
            .map(|row| {
                IntegrityRecordMutation::new(
                    TableId::RequestResult,
                    key(number, row)?,
                    IntegrityRecordVersion::Absent,
                    IntegrityRecordVersion::Present {
                        record_schema: 1,
                        sealed_record_id: digest,
                    },
                )
            })
            .collect::<Result<Vec<_>, _>>()?;
        reversal.undo(&manifest(number, inserted)?)?;
    }
    reversal.finish()?;
    assert_eq!(scratch.digest()?.0, 0);
    // The creation, two slices of rows and two of undone manifests.
    assert_eq!(scratch.inner.charges.len(), 5);
    Ok(())
}

#[test]
fn a_damaged_scratch_has_no_digest() -> Result<(), StorageError> {
    let directory = TestDirectory::create("damaged")?;
    let mut scratch = RecoveryScratch::create(scratch(&directory, "recovery.redb")?, ALWAYS)?;
    let key = scratch_key(TableId::Session, &StoredKey::new(vec![1; 16])?);
    for (key, version_bytes) in [(&key[..2], 36), (&key, 35), (&key, 37)] {
        let transaction = scratch.inner.begin()?;
        {
            let mut table = transaction
                .open_table(VERSIONS_TABLE)
                .map_err(crate::scratch::scratch_error)?;
            table
                .insert(key, vec![1; version_bytes].as_slice())
                .map_err(crate::scratch::scratch_error)?;
        }
        scratch.inner.publish(transaction)?;
        assert_eq!(scratch.digest(), Err(StorageError::InvalidEncoding));
        let transaction = scratch.inner.begin()?;
        {
            let mut table = transaction
                .open_table(VERSIONS_TABLE)
                .map_err(crate::scratch::scratch_error)?;
            table.remove(key).map_err(crate::scratch::scratch_error)?;
        }
        scratch.inner.publish(transaction)?;
        assert_eq!(scratch.digest()?.0, 0);
    }
    Ok(())
}
