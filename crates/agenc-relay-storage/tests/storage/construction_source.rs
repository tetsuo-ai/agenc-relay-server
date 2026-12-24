//! Readers that serve sealed construction sources from a database or a backup.

use std::error::Error;
use std::fs::{self, OpenOptions};
use std::io::Cursor;
use std::os::unix::fs::PermissionsExt as _;

use agenc_relay_crypto::{
    DatabaseBinding, LoginIndexKey, RollbackGuardRootKey, StorageMasterKey, StorageTable,
    derive_storage_index,
};
use agenc_relay_storage::{
    BackupConstructionSourceReader, ConstructionSourceDatabase, ConstructionSourceReader as _,
    DatabaseConstructionSourceReader, InitialStorageRecord, LoginIndexKeyState,
    PersistentRecordValue, RecordReference, SCHEMA_GENERATION, StateDirectory,
    StorageConstructionSource, StorageConstructionSourceKind, StorageError,
    StorageInitializationConfig, StorageInitializationMode, StorageInitializationOutcome,
    StorageOpenConfig, StorageOwner, StorageSealContext, StoredKey, TableId, initialize_storage,
};
use agenc_relay_types::{DatabaseId, NetworkId, RecoveryEpoch, ServerId, ServerIncarnation};

use crate::support::{
    TestDirectory, account_key_bytes, construction_limits, digest, initialized_live_fixture,
    live_open_config, scratch_admission, test_limits,
};

#[test]
fn reconstructed_source_rebuilds_rekey_plan_and_enforces_key_generation()
-> Result<(), Box<dyn Error>> {
    let root = TestDirectory::create()?;
    let source_path = root.path().join("source-state");
    fs::create_dir(&source_path)?;
    fs::set_permissions(&source_path, fs::Permissions::from_mode(0o700))?;
    let network = NetworkId::from_bytes([70; 32]);
    let server = ServerId::from_bytes([71; 16]);
    let incarnation = ServerIncarnation::from_bytes([72; 16]);
    let source_database = DatabaseId::from_bytes([73; 16]);
    let source_master_bytes = [74; 32];
    let source_guard_bytes = [75; 32];
    let login_key_bytes = [76; 32];
    let source_binding = DatabaseBinding::new(network, server, incarnation, source_database);
    let nickname_index = derive_storage_index(
        &StorageMasterKey::from_bytes(source_master_bytes),
        source_binding,
        StorageTable::new(TableId::NicknameReservation.as_u16())?,
        1,
        b"nick-one",
    )?;
    let account_key = StoredKey::new(account_key_bytes(1))?;
    let nickname_key = StoredKey::new(nickname_index.expose_for_storage_key().to_vec())?;
    let login_key = LoginIndexKey::from_bytes(login_key_bytes);
    let login_state = LoginIndexKeyState::stable(1, login_key.key_id(network))?;
    let initial_records = vec![
        InitialStorageRecord::new(
            TableId::Account,
            StoredKey::new(account_key.as_bytes().to_vec())?,
            1,
            PersistentRecordValue::new(
                TableId::Account,
                1,
                1,
                1,
                None,
                Vec::new(),
                crate::domain_records::live_body(TableId::Account, 1)?,
            )?
            .encode()?,
        )?,
        InitialStorageRecord::new(
            TableId::NicknameReservation,
            nickname_key,
            1,
            PersistentRecordValue::new(
                TableId::NicknameReservation,
                1,
                1,
                0,
                None,
                vec![RecordReference::new(
                    TableId::Account,
                    StoredKey::new(account_key.as_bytes().to_vec())?,
                )?],
                b"Nick-One".to_vec(),
            )?
            .encode()?,
        )?,
        InitialStorageRecord::new(
            TableId::LoginIndexKeyState,
            StoredKey::new(agenc_relay_storage::LOGIN_INDEX_KEY_STATE_KEY.to_vec())?,
            1,
            login_state.encode()?,
        )?,
    ];
    let limits = test_limits();
    let initialized = initialize_storage(StorageInitializationConfig {
        state_directory: StateDirectory::open(&source_path)?,
        header_tbs: agenc_relay_storage::DatabaseHeaderTbs::new(
            network,
            server,
            incarnation,
            source_database,
            1,
            SCHEMA_GENERATION,
            RecoveryEpoch::from_bytes([77; 16]),
        )?,
        storage_master_key: StorageMasterKey::from_bytes(source_master_bytes),
        rollback_guard_root_key: RollbackGuardRootKey::from_bytes(source_guard_bytes),
        mode: StorageInitializationMode::Live,
        initial_records,
        account_service_response_count: 0,
        state_generation: 1,
        predecessor_guard_hash: digest(0),
        limits,
    })?;
    assert!(matches!(
        initialized,
        StorageInitializationOutcome::Complete { .. }
    ));
    let source = ConstructionSourceDatabase::open(StorageOpenConfig {
        expected_network_id: network,
        expected_server_id: server,
        state_directory: StateDirectory::open(&source_path)?,
        storage_master_key: StorageMasterKey::from_bytes(source_master_bytes),
        rollback_guard_root_key: RollbackGuardRootKey::from_bytes(source_guard_bytes),
        login_index_key: LoginIndexKey::from_bytes(login_key_bytes),
        previous_login_index_key: None,
        limits,
    })?;
    assert_eq!(source.rekey_entry_count()?, 3);
    let transition = source
        .login_index_transition_preflight(LoginIndexKey::from_bytes([99; 32]).key_id(network))?;
    assert_eq!(transition.current_generation(), 2);
    assert_eq!(transition.previous(), Some((1, 0)));

    let target_binding = DatabaseBinding::new(
        network,
        server,
        incarnation,
        DatabaseId::from_bytes([78; 16]),
    );
    let invalid_file = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .open(root.path().join("invalid-plan.redb"))?;
    let admission = scratch_admission(&invalid_file)?;
    assert!(matches!(
        source.rebuild_rekey_plan(
            invalid_file,
            &StorageMasterKey::from_bytes([79; 32]),
            target_binding,
            2,
            construction_limits(),
            admission,
        ),
        Err(StorageError::InvalidEncoding)
    ));
    let new_key_file = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .open(root.path().join("new-key-plan.redb"))?;
    let admission = scratch_admission(&new_key_file)?;
    let new_key_plan = source.rebuild_rekey_plan(
        new_key_file,
        &StorageMasterKey::from_bytes([79; 32]),
        target_binding,
        1,
        construction_limits(),
        admission,
    )?;
    assert_eq!(new_key_plan.entry_count(), 3);
    let same_key_file = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .open(root.path().join("same-key-plan.redb"))?;
    let admission = scratch_admission(&same_key_file)?;
    let same_key_plan = source.rebuild_rekey_plan(
        same_key_file,
        &StorageMasterKey::from_bytes(source_master_bytes),
        target_binding,
        2,
        construction_limits(),
        admission,
    )?;
    assert_eq!(same_key_plan.entry_count(), 3);
    Ok(())
}

#[test]
fn backup_construction_reader_rejects_invalid_generation_stream_and_source_kind()
-> Result<(), Box<dyn Error>> {
    let binding = DatabaseBinding::new(
        NetworkId::from_bytes([31; 32]),
        ServerId::from_bytes([32; 16]),
        ServerIncarnation::from_bytes([33; 16]),
        DatabaseId::from_bytes([34; 16]),
    );
    assert_eq!(
        BackupConstructionSourceReader::new(
            Cursor::new(Vec::<u8>::new()),
            StorageMasterKey::from_bytes([35; 32]),
            binding,
            0,
            agenc_relay_storage::BACKUP_FIXED_STREAM_BYTES,
        )
        .map(|_| ()),
        Err(StorageError::InvalidEncoding)
    );
    assert_eq!(
        BackupConstructionSourceReader::new(
            Cursor::new(Vec::<u8>::new()),
            StorageMasterKey::from_bytes([35; 32]),
            binding,
            1,
            agenc_relay_storage::BACKUP_FIXED_STREAM_BYTES - 1,
        )
        .map(|_| ()),
        Err(StorageError::InvalidEncoding)
    );
    let stream_bytes = agenc_relay_storage::BACKUP_FIXED_STREAM_BYTES;
    let mut reader = BackupConstructionSourceReader::new(
        Cursor::new(vec![0; usize::try_from(stream_bytes)?]),
        StorageMasterKey::from_bytes([35; 32]),
        binding,
        1,
        stream_bytes,
    )?;
    let database_reference = StorageConstructionSource::new(
        StorageConstructionSourceKind::DatabaseRecord,
        TableId::Account,
        StoredKey::new(account_key_bytes(1))?,
        1,
        digest(1),
        0,
    )?;
    assert_eq!(
        reader.read_source(&database_reference).map(|_| ()),
        Err(StorageError::InvalidEncoding)
    );
    let end_reference = StorageConstructionSource::new(
        StorageConstructionSourceKind::BackupRecord,
        TableId::Account,
        StoredKey::new(account_key_bytes(1))?,
        1,
        digest(1),
        stream_bytes,
    )?;
    assert_eq!(
        reader.read_source(&end_reference).map(|_| ()),
        Err(StorageError::InvalidEncoding)
    );
    Ok(())
}

#[test]
fn construction_source_readers_reject_missing_rows_and_every_backup_frame_mismatch()
-> Result<(), Box<dyn Error>> {
    let live = initialized_live_fixture()?;
    let owner = StorageOwner::start(live_open_config(StateDirectory::open(
        live.directory.path(),
    )?))?;
    let port = owner.port();
    let binding = DatabaseBinding::new(
        NetworkId::from_bytes([201; 32]),
        ServerId::from_bytes([202; 16]),
        ServerIncarnation::from_bytes([204; 16]),
        DatabaseId::from_bytes([205; 16]),
    );
    assert_eq!(
        DatabaseConstructionSourceReader::new(
            port.clone(),
            StorageMasterKey::from_bytes([207; 32]),
            binding,
            0,
        )
        .map(|_| ()),
        Err(StorageError::InvalidEncoding)
    );
    let mut database_reader = DatabaseConstructionSourceReader::new(
        port.clone(),
        StorageMasterKey::from_bytes([207; 32]),
        binding,
        1,
    )?;
    let missing_key = StoredKey::new(account_key_bytes(254))?;
    let missing = StorageConstructionSource::new(
        StorageConstructionSourceKind::DatabaseRecord,
        TableId::Account,
        missing_key,
        1,
        digest(1),
        0,
    )?;
    assert_eq!(
        database_reader.read_source(&missing).map(|_| ()),
        Err(StorageError::StaleState)
    );
    let backup_kind = StorageConstructionSource::new(
        StorageConstructionSourceKind::BackupRecord,
        TableId::Account,
        StoredKey::new(account_key_bytes(1))?,
        1,
        digest(1),
        1,
    )?;
    assert_eq!(
        database_reader.read_source(&backup_kind).map(|_| ()),
        Err(StorageError::InvalidEncoding)
    );
    drop(database_reader);
    drop(port);
    owner.shutdown()?;

    let backup_binding = DatabaseBinding::new(
        NetworkId::from_bytes([31; 32]),
        ServerId::from_bytes([32; 16]),
        ServerIncarnation::from_bytes([33; 16]),
        DatabaseId::from_bytes([34; 16]),
    );
    let stream_bytes = agenc_relay_storage::BACKUP_FIXED_STREAM_BYTES;
    let frame_reference = |table, key, schema, offset| {
        StorageConstructionSource::new(
            StorageConstructionSourceKind::BackupRecord,
            table,
            key,
            schema,
            digest(2),
            offset,
        )
    };
    for length in [0_u32, u32::MAX] {
        let mut stream = vec![0; usize::try_from(stream_bytes)?];
        stream
            .get_mut(1..5)
            .ok_or("missing backup frame length")?
            .copy_from_slice(&length.to_be_bytes());
        let mut reader = BackupConstructionSourceReader::new(
            Cursor::new(stream),
            StorageMasterKey::from_bytes([35; 32]),
            backup_binding,
            1,
            stream_bytes,
        )?;
        let reference = frame_reference(
            TableId::Account,
            StoredKey::new(account_key_bytes(1))?,
            1,
            1,
        )?;
        assert_eq!(
            reader.read_source(&reference).map(|_| ()),
            Err(StorageError::LimitExceeded)
        );
    }
    let offset = stream_bytes - 8;
    let mut stream = vec![0; usize::try_from(stream_bytes)?];
    let offset_index = usize::try_from(offset)?;
    let offset_end = offset_index
        .checked_add(4)
        .ok_or("backup frame offset overflow")?;
    stream
        .get_mut(offset_index..offset_end)
        .ok_or("missing backup frame length")?
        .copy_from_slice(&16_u32.to_be_bytes());
    let mut reader = BackupConstructionSourceReader::new(
        Cursor::new(stream),
        StorageMasterKey::from_bytes([35; 32]),
        backup_binding,
        1,
        stream_bytes,
    )?;
    let reference = frame_reference(
        TableId::Account,
        StoredKey::new(account_key_bytes(1))?,
        1,
        offset,
    )?;
    assert_eq!(
        reader.read_source(&reference).map(|_| ()),
        Err(StorageError::LimitExceeded)
    );

    let account_key = StoredKey::new(account_key_bytes(1))?;
    let plaintext = PersistentRecordValue::new(
        TableId::Account,
        1,
        1,
        1,
        None,
        Vec::new(),
        crate::domain_records::live_body(TableId::Account, 1)?,
    )?
    .encode()?;
    let sealed =
        StorageSealContext::new(&StorageMasterKey::from_bytes([35; 32]), backup_binding, 1)?
            .seal(TableId::Account, 1, [36; 24], &account_key, &plaintext)?
            .encode()?;
    let encoded = agenc_relay_storage::BackupRecord::new(
        TableId::Account,
        StoredKey::new(account_key.as_bytes().to_vec())?,
        1,
        sealed,
    )?
    .encode()?;
    let mut frame = vec![0; usize::try_from(stream_bytes)?];
    frame
        .get_mut(1..5)
        .ok_or("missing backup frame length")?
        .copy_from_slice(&u32::try_from(encoded.len())?.to_be_bytes());
    let record_end = 5_usize
        .checked_add(encoded.len())
        .ok_or("backup record length overflow")?;
    frame
        .get_mut(5..record_end)
        .ok_or("missing backup record bytes")?
        .copy_from_slice(&encoded);
    for reference in [
        frame_reference(TableId::Channel, StoredKey::new(vec![1; 16])?, 1, 1)?,
        frame_reference(
            TableId::Account,
            StoredKey::new(account_key_bytes(2))?,
            1,
            1,
        )?,
        frame_reference(
            TableId::Account,
            StoredKey::new(account_key.as_bytes().to_vec())?,
            2,
            1,
        )?,
    ] {
        let mut reader = BackupConstructionSourceReader::new(
            Cursor::new(frame.clone()),
            StorageMasterKey::from_bytes([35; 32]),
            backup_binding,
            1,
            stream_bytes,
        )?;
        assert_eq!(
            reader.read_source(&reference).map(|_| ()),
            Err(StorageError::StaleState)
        );
    }
    Ok(())
}
