//! Which databases are opened, for the relay and only to look at them.
#![forbid(unsafe_code)]

use super::*;

#[test]
fn an_inspection_finds_what_a_start_finds_and_changes_nothing() -> Result<(), StorageError> {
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
    assert_eq!(*inspected.state(), expected);
    let key_check = ReadPlan::exact(
        TableId::KeyCheck,
        StoredKey::new(KEY_CHECK_STORED_KEY.to_vec())?,
    );
    assert_eq!(inspected.read(&key_check)?.records.len(), 1);
    let first = StorageEngine::open_inspection(inspection_config(&fixture.path)?)?;
    let second = StorageEngine::open_inspection(inspection_config(&fixture.path)?)?;
    assert_eq!(first.startup_scan()?, expected);
    assert_eq!(second.startup_scan()?, expected);
    drop(first);
    drop(second);

    assert_eq!(directory_fingerprint(&fixture.path)?, before);
    assert!(!writer_lock.exists());
    Ok(())
}

#[test]
fn an_inspection_is_refused_while_the_relay_has_the_database() -> Result<(), StorageError> {
    let fixture = EngineFixture::create()?;
    assert_eq!(
        inspect_storage(inspection_config(&fixture.path)?).err(),
        Some(StorageError::DatabaseRejected)
    );
    Ok(())
}

#[test]
fn an_inspection_accepts_a_database_that_is_further_than_its_guard_and_writes_nothing()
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
fn a_start_refuses_wrong_totals_and_a_missing_key_check() -> Result<(), StorageError> {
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
            key: KEY_CHECK_STORED_KEY,
            value: None,
        }],
    )?;
    assert_eq!(engine.startup_scan(), Err(StorageError::StaleState));
    Ok(())
}

#[test]
fn an_opening_refuses_another_network_or_server() -> Result<(), StorageError> {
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
fn an_opening_refuses_a_manifest_too_many_and_another_key_check() -> Result<(), StorageError> {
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
    let key = StoredKey::new(KEY_CHECK_STORED_KEY.to_vec())?;
    let replacement = StorageSealContext::new(
        &StorageMasterKey::from_bytes([27; 32]),
        engine.header.tbs().binding(),
        engine.header.tbs().storage_key_generation,
    )?
    .seal(TableId::KeyCheck, 1, [107; 24], &key, &[108; 32])?
    .encode()?;
    commit_rows(
        engine,
        &[RedbWrite {
            table: TableId::KeyCheck,
            key: KEY_CHECK_STORED_KEY,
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
fn a_row_whose_key_is_a_hash_is_refused_under_every_other_key() -> Result<(), StorageError> {
    let fixture = EngineFixture::create()?;
    let context = fixture.engine()?.seal_context()?;
    let account = RecordReference::new(TableId::Account, account_key_for_test(1)?)?;
    let channel = RecordReference::new(TableId::Channel, StoredKey::new(vec![1; 16])?)?;
    let name = crate::domain_records::fixtures::channel_name_body(1, "#Channel")?;
    for (table, names, body) in [
        (TableId::NicknameReservation, account, b"Nickname".to_vec()),
        (TableId::ChannelName, channel, name),
    ] {
        let value = PersistentRecordValue::new(table, 1, 1, 0, None, vec![names], body)?;
        let key = hashed_row_key(&value, &context)?.ok_or(StorageError::StaleState)?;
        let content = value.encode()?;
        assert_eq!(row_references(table, &key, &content, &context)?.len(), 1);
        let other_key = StoredKey::new(vec![0; 32])?;
        let refused = row_references(table, &other_key, &content, &context);
        assert_eq!(refused.map(|_| ()), Err(StorageError::AuthenticationFailed));
    }
    Ok(())
}
