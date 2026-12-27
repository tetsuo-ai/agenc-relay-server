//! What a batch has to say about the database that it changes, and what it costs.
#![forbid(unsafe_code)]

use super::*;

#[test]
fn rows_count_their_bytes_and_a_fixed_part_each() -> Result<(), StorageError> {
    assert_eq!(row_charges(0, 0), Ok((0, 0)));
    let row = logical_record_charge(8, 100)?;
    assert_eq!(row_charges(1, 108), Ok((row, backup_charge(row)?)));
    assert_eq!(row_charges(3, 324), Ok((3 * row, 3 * backup_charge(row)?)));
    for (rows, bytes) in [(u64::MAX, 0), (1, u64::MAX), (1, u64::MAX - 10)] {
        assert_eq!(row_charges(rows, bytes), Err(StorageError::Overflow));
    }
    Ok(())
}

#[test]
fn a_batch_has_to_name_every_counter_of_the_state_before_it() -> Result<(), StorageError> {
    let mut fixture = EngineFixture::create()?;
    let engine = fixture.engine_mut()?;
    let head = current_head(engine);
    let accounting = engine.accounting();
    let valid = mutation_batch(head, accounting)?;
    engine.validate_batch_head(&valid)?;

    let mut wrong = head;
    wrong.expected_storage_commit_sequence += 1;
    let batch = mutation_batch(wrong, accounting)?;
    assert_eq!(
        engine.validate_batch_head(&batch),
        Err(StorageError::StaleState)
    );

    let mut wrong = head;
    wrong.expected_state_generation += 1;
    let batch = mutation_batch(wrong, accounting)?;
    assert_eq!(
        engine.validate_batch_head(&batch),
        Err(StorageError::StaleState)
    );

    for mismatch in [
        StorageAccountingLimits {
            current_logical_database_bytes: accounting.current_logical_database_bytes + 1,
            ..accounting
        },
        StorageAccountingLimits {
            current_bulk_database_bytes: accounting.current_bulk_database_bytes + 1,
            ..accounting
        },
        StorageAccountingLimits {
            current_backup_stream_bytes: accounting.current_backup_stream_bytes + 1,
            ..accounting
        },
    ] {
        let batch = mutation_batch(head, mismatch)?;
        assert_eq!(
            engine.validate_batch_head(&batch),
            Err(StorageError::StaleState)
        );
    }
    Ok(())
}

#[test]
fn a_stored_record_has_to_have_the_length_the_schema_and_the_id_that_a_batch_names()
-> Result<(), StorageError> {
    let master = StorageMasterKey::from_bytes([44; 32]);
    let binding = agenc_relay_crypto::DatabaseBinding::new(
        NetworkId::from_bytes([45; 32]),
        ServerId::from_bytes([46; 16]),
        ServerIncarnation::from_bytes([47; 16]),
        DatabaseId::from_bytes([48; 16]),
    );
    let key = StoredKey::new(AccountRandomId::from_bytes([49; 16]).to_text().into_bytes())?;
    let encoded = StorageSealContext::new(&master, binding, 1)?
        .seal(TableId::Account, 1, [50; 24], &key, b"record")?
        .encode()?;
    let sealed = SealedRecord::decode(&encoded)?;
    let expected = ExistingRecord::new(1, sealed.record_id()?, encoded.len())?;
    verify_existing(expected, &encoded)?;
    assert_eq!(
        verify_existing(
            ExistingRecord::new(1, sealed.record_id()?, encoded.len() + 1)?,
            &encoded,
        ),
        Err(StorageError::StaleState)
    );
    assert_eq!(
        verify_existing(
            ExistingRecord::new(2, sealed.record_id()?, encoded.len())?,
            &encoded,
        ),
        Err(StorageError::StaleState)
    );
    assert_eq!(
        verify_existing(
            ExistingRecord::new(1, StorageDigest::from_bytes([51; 32]), encoded.len(),)?,
            &encoded,
        ),
        Err(StorageError::StaleState)
    );
    Ok(())
}

#[test]
fn reads_find_committed_rows_and_restored_rows_keep_the_state_generation()
-> Result<(), StorageError> {
    let mut fixture = EngineFixture::create()?;
    let engine = fixture.engine_mut()?;
    let batch = mutation_batch(current_head(engine), engine.accounting())?;
    assert!(matches!(engine.commit(batch), CommitOutcome::Committed(_)));

    let key = StoredKey::new(AccountRandomId::from_bytes([40; 16]).to_text().into_bytes())?;
    let missing = account_key_for_test(66)?;
    assert_eq!(
        engine
            .read(&ReadPlan::exact(TableId::Account, key.clone()))?
            .records
            .len(),
        1
    );
    assert!(
        engine
            .read(&ReadPlan::exact(TableId::Account, missing.clone()))?
            .records
            .is_empty()
    );
    let range = ReadPlan::range(
        TableId::Account,
        StoredKey::new(vec![0])?,
        StoredKey::new(vec![u8::MAX; 64])?,
        4,
        crate::MAX_RANGE_READ_BYTES,
    )?;
    assert_eq!(engine.read(&range)?.records.len(), 1);
    assert!(engine.open_row(TableId::Account, &key)?.is_some());
    assert!(engine.open_row(TableId::Account, &missing)?.is_none());

    let before = engine.boundary()?;
    engine.commit_restored(
        vec![RecordMutation::put(
            TableId::Account,
            missing.clone(),
            1,
            None,
            account_plaintext(1)?,
        )?],
        StorageFaultSite::ConstructionBatch,
    )?;
    let after = engine.boundary()?;
    assert_eq!(after.header, before.header);
    assert_eq!(after.state_generation, before.state_generation);
    assert_ne!(after.control_record_hash, before.control_record_hash);
    assert!(engine.open_row(TableId::Account, &missing)?.is_some());

    assert!(engine.checkpoint_cut_would_advance());
    engine.checkpoint_now()?;
    assert!(!engine.checkpoint_cut_would_advance());
    engine.checkpoint_now()?;
    engine.verify_completely()
}

#[test]
fn a_row_is_stored_replaced_and_deleted_and_nothing_is_sealed_without_a_nonce()
-> Result<(), StorageError> {
    let mut fixture = EngineFixture::create()?;
    let engine = fixture.engine_mut()?;
    let key = account_key_for_test(92)?;
    let initial = batch_with(
        engine,
        RecordMutation::put(
            TableId::Account,
            StoredKey::new(key.as_bytes().to_vec())?,
            1,
            None,
            account_plaintext(1)?,
        )?,
    )?;
    assert_eq!(
        engine
            .prepare_rows(&initial, || Err(StorageError::InvalidEncoding))
            .map(|_| ()),
        Err(StorageError::InvalidEncoding)
    );
    assert!(matches!(
        engine.commit(initial),
        CommitOutcome::Committed(_)
    ));

    let existing = existing_record(engine, TableId::Account, &key)?;
    let replacement = batch_with(
        engine,
        RecordMutation::put(
            TableId::Account,
            StoredKey::new(key.as_bytes().to_vec())?,
            1,
            Some(existing),
            account_plaintext(2)?,
        )?,
    )?;
    engine.validate_existing_records(&replacement)?;
    assert!(matches!(
        engine.commit(replacement),
        CommitOutcome::Committed(_)
    ));

    let existing = existing_record(engine, TableId::Account, &key)?;
    let deletion = batch_with(
        engine,
        RecordMutation::delete(
            TableId::Account,
            StoredKey::new(key.as_bytes().to_vec())?,
            existing,
        ),
    )?;
    engine.validate_existing_records(&deletion)?;
    assert!(matches!(
        engine.commit(deletion),
        CommitOutcome::Committed(_)
    ));
    Ok(())
}

#[test]
fn sealed_rows_have_to_come_to_what_the_batch_has_counted() -> Result<(), StorageError> {
    let mut fixture = EngineFixture::create()?;
    let engine = fixture.engine_mut()?;
    let batch = mutation_batch(current_head(engine), engine.accounting())?;
    let mut nonces =
        draw_nonces_with_faults(batch.seal_count(), &StorageFaultInjector::disabled())?.into_iter();
    let mut rows = engine.prepare_rows(&batch, || {
        nonces.next().ok_or(StorageError::InvalidEncoding)
    })?;
    verify_prepared_accounting(&batch, &rows)?;
    rows.manifest
        .as_mut()
        .ok_or(StorageError::StaleState)?
        .record
        .push(0);
    assert_eq!(
        verify_prepared_accounting(&batch, &rows),
        Err(StorageError::StaleState)
    );
    Ok(())
}

#[test]
fn a_batch_is_refused_if_a_row_is_there_against_its_word_or_missing_or_its_manifest_is_there()
-> Result<(), StorageError> {
    let mut fixture = EngineFixture::create()?;
    let engine = fixture.engine_mut()?;
    let key = account_key_for_test(95)?;
    let before_insert = batch_with(
        engine,
        RecordMutation::put(
            TableId::Account,
            StoredKey::new(key.as_bytes().to_vec())?,
            1,
            None,
            account_plaintext(1)?,
        )?,
    )?;
    let committed = batch_with(
        engine,
        RecordMutation::put(
            TableId::Account,
            StoredKey::new(key.as_bytes().to_vec())?,
            1,
            None,
            account_plaintext(1)?,
        )?,
    )?;
    assert!(matches!(
        engine.commit(committed),
        CommitOutcome::Committed(_)
    ));
    assert_eq!(
        engine.validate_existing_records(&before_insert),
        Err(StorageError::StaleState)
    );

    let existing = existing_record(engine, TableId::Account, &key)?;
    let missing = account_key_for_test(96)?;
    let expects_present = batch_with(
        engine,
        RecordMutation::delete(TableId::Account, missing, existing),
    )?;
    assert_eq!(
        engine.validate_existing_records(&expects_present),
        Err(StorageError::StaleState)
    );

    let next_manifest = engine.state_meta.tbs().manifest_sequence + 1;
    commit_rows(
        engine,
        &[RedbWrite {
            table: TableId::IntegrityManifest,
            key: &next_manifest.to_be_bytes(),
            value: Some(b"collision"),
        }],
    )?;
    let valid_existing = existing_record(engine, TableId::Account, &key)?;
    let otherwise_valid = batch_with(
        engine,
        RecordMutation::delete(
            TableId::Account,
            StoredKey::new(key.as_bytes().to_vec())?,
            valid_existing,
        ),
    )?;
    assert_eq!(
        engine.validate_existing_records(&otherwise_valid),
        Err(StorageError::StaleState)
    );
    Ok(())
}
