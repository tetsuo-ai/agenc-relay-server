//! Which databases are opened, for the relay and only to look at them.
#![forbid(unsafe_code)]

use super::*;

#[test]
fn read_only_inspection_matches_startup_without_persistent_changes() -> Result<(), StorageError> {
    let mut fixture = EngineFixture::create()?;
    let expected = fixture.engine()?.startup_scan()?;
    drop(fixture.engine.take());
    let writer_lock = fixture.path.join("writer.lock");
    std::fs::remove_file(&writer_lock).map_err(crate::filesystem_rejected)?;
    for name in [
        format!(".agenc-recovery-scratch-v1-{}", "a".repeat(32)),
        format!(".rollback.guard.agenc-tmp-v1-{}", "b".repeat(32)),
    ] {
        let _file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(fixture.path.join(name))
            .map_err(crate::filesystem_rejected)?;
    }
    let before = directory_fingerprint(&fixture.path)?;

    let inspected = inspect_storage(inspection_config(&fixture.path)?)?;
    assert_recovered_durable_facts_match(*inspected.state(), expected);
    let key_check = ReadPlan::exact(TableId::KeyCheck, StoredKey::new(KEY_CHECK_KEY.to_vec())?);
    assert_eq!(inspected.read(&key_check)?.records.len(), 1);
    let first = StorageEngine::open_inspection(inspection_config(&fixture.path)?)?;
    let second = StorageEngine::open_inspection(inspection_config(&fixture.path)?)?;
    assert_recovered_durable_facts_match(first.startup_scan()?, expected);
    assert_recovered_durable_facts_match(second.startup_scan()?, expected);
    drop(first);
    drop(second);

    assert_eq!(directory_fingerprint(&fixture.path)?, before);
    assert!(!writer_lock.exists());
    Ok(())
}

#[test]
fn read_only_inspection_rejects_a_live_writer() -> Result<(), StorageError> {
    let fixture = EngineFixture::create()?;
    assert_eq!(
        inspect_storage(inspection_config(&fixture.path)?).err(),
        Some(StorageError::DatabaseRejected)
    );
    Ok(())
}

#[test]
fn read_only_inspection_accepts_a_database_that_is_further_than_its_guard_and_writes_nothing()
-> Result<(), StorageError> {
    let mut fixture = EngineFixture::create()?;
    commit_advancing(fixture.engine_mut()?, 91)?;
    drop(fixture.engine.take());
    let before = directory_fingerprint(&fixture.path)?;

    let recovered = inspect_storage(inspection_config(&fixture.path)?)?;
    assert_eq!(recovered.state().storage_commit_sequence(), 1);
    drop(recovered);
    assert_eq!(directory_fingerprint(&fixture.path)?, before);
    Ok(())
}

#[test]
fn startup_scan_rejects_authenticated_accounting_and_untracked_singleton_corruption()
-> Result<(), StorageError> {
    for logical in [true, false] {
        let mut fixture = EngineFixture::create()?;
        let engine = fixture.engine_mut()?;
        let mut state = *engine.state_meta.tbs();
        if logical {
            state.logical_database_bytes += 1;
        } else {
            state.backup_stream_bytes += 1;
        }
        authenticate_state(engine, state)?;
        assert_eq!(engine.startup_scan(), Err(StorageError::StaleState));
    }

    let mut fixture = EngineFixture::create()?;
    let engine = fixture.engine_mut()?;
    commit_rows(
        engine,
        &[RedbWrite {
            table: TableId::KeyCheck,
            key: KEY_CHECK_KEY,
            value: None,
        }],
    )?;
    assert_eq!(engine.startup_scan(), Err(StorageError::StaleState));
    Ok(())
}

#[test]
fn open_rejects_each_expected_server_identity_mismatch() -> Result<(), StorageError> {
    let mut fixture = EngineFixture::create()?;
    drop(fixture.engine.take());
    let correct_network = NetworkId::from_bytes([21; 32]);
    let correct_server = ServerId::from_bytes([22; 16]);
    assert!(matches!(
        StorageEngine::open(reopen_config(
            &fixture.path,
            NetworkId::from_bytes([90; 32]),
            correct_server,
        )?),
        Err(StorageError::AuthenticationFailed)
    ));
    assert!(matches!(
        StorageEngine::open(reopen_config(
            &fixture.path,
            correct_network,
            ServerId::from_bytes([91; 16]),
        )?),
        Err(StorageError::AuthenticationFailed)
    ));
    assert!(
        StorageEngine::open(reopen_config(
            &fixture.path,
            correct_network,
            correct_server,
        )?)
        .is_ok()
    );
    Ok(())
}

#[test]
fn open_rejects_manifest_inventory_and_key_check_identifier_corruption() -> Result<(), StorageError>
{
    let mut fixture = EngineFixture::create()?;
    let engine = fixture.engine_mut()?;
    let manifest_key = 1_u64.to_be_bytes();
    let placeholder = vec![0_u8; crate::MIN_SEALED_RECORD_BYTES];
    commit_rows(
        engine,
        &[RedbWrite {
            table: TableId::IntegrityManifest,
            key: &manifest_key,
            value: Some(&placeholder),
        }],
    )?;
    drop(fixture.engine.take());
    assert!(matches!(
        StorageEngine::open(reopen_config(
            &fixture.path,
            NetworkId::from_bytes([21; 32]),
            ServerId::from_bytes([22; 16]),
        )?),
        Err(StorageError::StaleState),
    ));
    drop(fixture);

    let mut fixture = EngineFixture::create()?;
    let engine = fixture.engine_mut()?;
    let key = StoredKey::new(KEY_CHECK_KEY.to_vec())?;
    let replacement = StorageSealContext::new(
        &StorageMasterKey::from_bytes([27; 32]),
        engine.binding,
        engine.header.tbs().storage_key_generation,
    )?
    .seal(TableId::KeyCheck, 1, [107; 24], &key, &[108; 32])?
    .encode()?;
    commit_rows(
        engine,
        &[RedbWrite {
            table: TableId::KeyCheck,
            key: KEY_CHECK_KEY,
            value: Some(&replacement),
        }],
    )?;
    drop(fixture.engine.take());
    assert!(matches!(
        StorageEngine::open(reopen_config(
            &fixture.path,
            NetworkId::from_bytes([21; 32]),
            ServerId::from_bytes([22; 16]),
        )?),
        Err(StorageError::AuthenticationFailed),
    ));
    Ok(())
}

#[test]
fn rows_with_hashed_keys_are_refused_under_every_other_key() -> Result<(), StorageError> {
    let fixture = EngineFixture::create()?;
    let context = fixture.engine()?.seal_context()?;
    for (table, body) in [
        (TableId::NicknameReservation, b"Nickname".to_vec()),
        (
            TableId::ChannelName,
            crate::domain_records::fixtures::channel_name_body(1, "#Channel")?,
        ),
    ] {
        let value = PersistentRecordValue::new(table, 1, 1, 0, None, Vec::new(), body)?;
        let key = hashed_row_key(&value, &context)?.ok_or(StorageError::StaleState)?;
        verify_hashed_key(&key, &value, &context)?;
        assert_eq!(
            verify_hashed_key(&StoredKey::new(vec![0; 32])?, &value, &context),
            Err(StorageError::AuthenticationFailed)
        );
    }
    let account = PersistentRecordValue::new(
        TableId::Account,
        1,
        1,
        1,
        None,
        Vec::new(),
        crate::domain_records::fixtures::live_body(TableId::Account, 1)?,
    )?;
    verify_hashed_key(&account_key_for_test(1)?, &account, &context)
}
