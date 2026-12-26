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
fn version_and_scratch_key_codecs_reject_invalid_forms() -> Result<(), StorageError> {
    let digest = StorageDigest::from_bytes([7_u8; 32]);
    let present = IntegrityRecordVersion::Present {
        record_schema: 3,
        sealed_record_id: digest,
    };
    let encoded = encode_present_version(present)?.ok_or(StorageError::InvalidEncoding)?;
    assert_eq!(decode_present_version(&encoded)?, present);
    assert_eq!(
        encode_present_version(IntegrityRecordVersion::Absent)?,
        None
    );
    assert_eq!(
        encode_present_version(IntegrityRecordVersion::Present {
            record_schema: 0,
            sealed_record_id: digest,
        }),
        Err(StorageError::InvalidEncoding)
    );
    assert_eq!(
        decode_present_version(&encoded[..35]),
        Err(StorageError::InvalidEncoding)
    );
    let mut zero_schema = encoded;
    zero_schema[..4].fill(0);
    assert_eq!(
        decode_present_version(&zero_schema),
        Err(StorageError::InvalidEncoding)
    );

    let stored_key = StoredKey::new(vec![9_u8; 32])?;
    let key = scratch_key(TableId::RequestResult, &stored_key)?;
    let (decoded_table, decoded_key) = decode_scratch_key(&key)?;
    assert_eq!(decoded_table, TableId::RequestResult);
    assert!(decoded_key == stored_key);
    assert!(matches!(
        decode_scratch_key(&[0]),
        Err(StorageError::InvalidEncoding)
    ));
    let untracked = scratch_key(TableId::KeyCheck, &StoredKey::new(vec![1])?)?;
    assert!(matches!(
        decode_scratch_key(&untracked),
        Err(StorageError::InvalidEncoding)
    ));
    Ok(())
}

#[test]
fn recovery_scratch_validates_versions_and_reverse_transitions() -> Result<(), StorageError> {
    let directory = TestDirectory::create("recovery")?;
    let mut scratch = RecoveryScratch::create(scratch(&directory, "recovery.redb")?, &AlwaysAdmit)?;
    let stored_key = StoredKey::new(vec![3_u8; 32])?;
    let digest = StorageDigest::from_bytes([4_u8; 32]);
    let present = IntegrityRecordVersion::Present {
        record_schema: 1,
        sealed_record_id: digest,
    };

    let mut writer = scratch.begin_current();
    writer.insert_current(TableId::RequestResult, &stored_key, 1, digest)?;
    writer.finish()?;
    let mut writer = scratch.begin_current();
    writer.insert_current(TableId::RequestResult, &stored_key, 1, digest)?;
    assert_eq!(writer.finish(), Err(StorageError::StaleState));
    assert_eq!(scratch.digest()?.0, 1);

    // A row can only be undone from the version that the manifest left.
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
    let usage = scratch.close();
    assert_eq!(usage.transactions, 4);
    assert!(!directory.path().join("recovery.redb").exists());
    Ok(())
}

#[test]
fn manifests_are_undone_in_slices_that_do_not_end_with_a_manifest() -> Result<(), StorageError> {
    let directory = TestDirectory::create("reversal")?;
    let mut scratch = RecoveryScratch::create(scratch(&directory, "recovery.redb")?, &AlwaysAdmit)?;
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
    assert_eq!(scratch.close().transactions, 5);
    Ok(())
}

#[test]
fn recovery_digest_rejects_malformed_scratch_rows() -> Result<(), StorageError> {
    let directory = TestDirectory::create("malformed-recovery")?;
    let mut scratch = RecoveryScratch::create(scratch(&directory, "recovery.redb")?, &AlwaysAdmit)?;
    let transaction = scratch.inner.begin()?;
    {
        let mut table = transaction
            .open_table(RECOVERY_SCRATCH_TABLE)
            .map_err(|_| StorageError::DatabaseRejected)?;
        table
            .insert(&[0_u8, 0, 1][..], &[0_u8; 36][..])
            .map_err(|_| StorageError::DatabaseRejected)?;
    }
    scratch.inner.publish(transaction)?;
    assert_eq!(scratch.digest(), Err(StorageError::InvalidEncoding));
    Ok(())
}
