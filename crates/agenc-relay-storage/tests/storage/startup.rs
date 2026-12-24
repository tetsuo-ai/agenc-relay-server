//! Startup reconstruction over every table and reference kind, and the engine limits.

use std::collections::BTreeMap;
use std::error::Error;
use std::fs::{self, OpenOptions};

use agenc_relay_crypto::{
    DatabaseBinding, Ed25519SecretKey, LoginIndexKey, RollbackGuardRootKey, StorageMasterKey,
    StorageTable, derive_login_index, derive_storage_index,
};
use agenc_relay_storage::{
    BackupDestination, BackupTrustKey, ConstructionSourceDatabase, InitialStorageRecord,
    LoginIndexKeyState, LoginIndexStoredKey, LoginIndexValue, LoginIndexValueKind,
    PersistentRecordValue, ReadPlan, RecordReference, StateDirectory, StorageEngineLimits,
    StorageError, StorageOwner, StoredKey, TableId, verify_backup,
};
use agenc_relay_types::{
    AccountRandomId, DatabaseId, NetworkId, NormalizedLogin, OpaqueCredentialId, ServerId,
    ServerIncarnation,
};

use crate::support::{
    DOMAIN_TABLES, TestDirectory, account_key_bytes, construction_limits, domain_body,
    initialized_live_fixture_from, key_for, live_open_config, scratch_admission, test_limits,
};

#[test]
fn startup_reconstructs_every_domain_table_and_reference_kind() -> Result<(), Box<dyn Error>> {
    let initial = comprehensive_initial_state()?;
    let expected_rows = initial.rows.clone();
    let fixture = initialized_live_fixture_from(initial.records)?;
    let owner = StorageOwner::start(live_open_config(StateDirectory::open(
        fixture.directory.path(),
    )?))?;
    let recovered = owner.recovered_state();
    for table in DOMAIN_TABLES {
        assert_eq!(recovered.table_record_count(table), 1, "{table:?}");
    }
    assert_eq!(recovered.table_record_count(TableId::LoginIndex), 1);
    assert_eq!(recovered.maximum_record_revision(), 21);

    let port = owner.port();
    for (table, key) in &expected_rows {
        let exact = port
            .try_read(ReadPlan::exact(
                *table,
                StoredKey::new(key.as_bytes().to_vec())?,
            ))?
            .wait()?;
        assert_eq!(exact.records.len(), 1, "exact {table:?}");
        let range = port
            .try_read(ReadPlan::range(
                *table,
                StoredKey::new(vec![0])?,
                StoredKey::new(vec![u8::MAX; agenc_relay_storage::MAX_STORED_KEY_BYTES])?,
                2,
            )?)?
            .wait()?;
        assert_eq!(range.records.len(), 1, "range {table:?}");
    }

    let backup_directory = TestDirectory::create()?;
    let backup_name = "complete-domain-state.agenc";
    let signing_key = Ed25519SecretKey::from_bytes([210; 32]);
    let public_key = signing_key.public_key();
    let receipt = port
        .try_backup(
            BackupDestination::new(backup_directory.path(), backup_name)?,
            signing_key,
            1_000,
            [211; 16],
        )?
        .wait()?;
    assert_eq!(receipt.record_count, 22);
    owner.shutdown()?;

    let backup_file = fs::File::open(backup_directory.path().join(backup_name))?;
    let verified = verify_backup(
        backup_file,
        &StorageMasterKey::from_bytes([207; 32]),
        &RollbackGuardRootKey::from_bytes([208; 32]),
        &[BackupTrustKey::new(public_key)?],
        test_limits().backup_max_bytes,
    )
    .map_err(|error| format!("complete-domain backup verification failed: {error}"))?;
    assert_eq!(verified.trailer.record_count, receipt.record_count);
    assert_eq!(verified.stream_bytes, receipt.stream_bytes);

    let source = ConstructionSourceDatabase::open(live_open_config(StateDirectory::open(
        fixture.directory.path(),
    )?))
    .map_err(|error| format!("complete-domain construction source failed: {error}"))?;
    assert_eq!(source.rekey_entry_count()?, 19);
    let plan_directory = TestDirectory::create()?;
    let plan_file = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .open(plan_directory.path().join("complete-rekey-plan.redb"))?;
    let admission = scratch_admission(&plan_file)?;
    let plan = source
        .rebuild_rekey_plan(
            plan_file,
            &StorageMasterKey::from_bytes([212; 32]),
            DatabaseBinding::new(
                NetworkId::from_bytes([201; 32]),
                ServerId::from_bytes([202; 16]),
                ServerIncarnation::from_bytes([213; 16]),
                DatabaseId::from_bytes([214; 16]),
            ),
            1,
            construction_limits(),
            admission,
        )
        .map_err(|error| format!("complete-domain rekey plan failed: {error}"))?;
    assert_eq!(plan.entry_count(), 19);
    Ok(())
}

#[test]
fn storage_engine_limits_reject_each_independent_profile_boundary() {
    let valid = test_limits();
    assert_eq!(valid.validate(), Ok(valid));
    let invalid = [
        StorageEngineLimits {
            redb_cache_bytes: 0,
            ..valid
        },
        StorageEngineLimits {
            database_max_bytes: 1_073_741_823,
            ..valid
        },
        StorageEngineLimits {
            database_max_bytes: 1_099_511_627_777,
            backup_max_bytes: 1_099_511_627_777,
            ..valid
        },
        StorageEngineLimits {
            backup_max_bytes: 1_073_741_823,
            ..valid
        },
        StorageEngineLimits {
            database_max_bytes: 1_073_741_825,
            backup_max_bytes: 1_073_741_824,
            ..valid
        },
        StorageEngineLimits {
            fixed_reserve_bytes: 67_108_863,
            ..valid
        },
        StorageEngineLimits {
            fixed_reserve_bytes: 1_099_511_627_777,
            ..valid
        },
        StorageEngineLimits {
            reserve_percent: 0,
            ..valid
        },
        StorageEngineLimits {
            reserve_percent: 26,
            ..valid
        },
        StorageEngineLimits {
            integrity_checkpoint_manifests: 9_999,
            ..valid
        },
        StorageEngineLimits {
            integrity_checkpoint_manifests: 1_000_001,
            ..valid
        },
    ];
    for limits in invalid {
        assert_eq!(limits.validate(), Err(StorageError::LimitExceeded));
    }
}

struct ComprehensiveInitialState {
    records: Vec<InitialStorageRecord>,
    rows: Vec<(TableId, StoredKey)>,
}

fn comprehensive_initial_state() -> Result<ComprehensiveInitialState, Box<dyn Error>> {
    let network = NetworkId::from_bytes([201; 32]);
    let login_key = LoginIndexKey::from_bytes([203; 32]);
    let master_key = StorageMasterKey::from_bytes([207; 32]);
    let binding = DatabaseBinding::new(
        network,
        ServerId::from_bytes([202; 16]),
        ServerIncarnation::from_bytes([204; 16]),
        DatabaseId::from_bytes([205; 16]),
    );
    let mut keys = BTreeMap::new();
    for table in DOMAIN_TABLES {
        keys.insert(table, key_for(table)?);
    }
    let account_key = StoredKey::new(account_key_bytes(1))?;
    keys.insert(
        TableId::Account,
        StoredKey::new(account_key.as_bytes().to_vec())?,
    );
    keys.insert(
        TableId::OpaqueRecord,
        StoredKey::new(account_key.as_bytes().to_vec())?,
    );
    for (table, semantic_key) in [
        (TableId::NicknameReservation, b"nickname".as_slice()),
        (TableId::ChannelName, b"#channel".as_slice()),
    ] {
        let index = derive_storage_index(
            &master_key,
            binding,
            StorageTable::new(table.as_u16())?,
            1,
            semantic_key,
        )?;
        keys.insert(
            table,
            StoredKey::new(index.expose_for_storage_key().to_vec())?,
        );
    }

    let key_state = LoginIndexKeyState::stable(1, login_key.key_id(network))?;
    let mut records = vec![InitialStorageRecord::new(
        TableId::LoginIndexKeyState,
        StoredKey::new(agenc_relay_storage::LOGIN_INDEX_KEY_STATE_KEY.to_vec())?,
        1,
        key_state.encode()?,
    )?];
    let mut rows = Vec::with_capacity(DOMAIN_TABLES.len() + 1);
    for table in DOMAIN_TABLES {
        let key = cloned_domain_key(&keys, table)?;
        let references = comprehensive_references(&keys, table)?;
        let kind = if table == TableId::History { 2 } else { 1 };
        let body = domain_body(table, kind, vec![table.as_u16() as u8, 1])?;
        let plaintext = PersistentRecordValue::new(
            table,
            kind,
            u64::from(table.as_u16()),
            1,
            if table == TableId::History {
                None
            } else {
                Some(4_000_000_000)
            },
            references,
            body,
        )?
        .encode()?;
        records.push(InitialStorageRecord::new(
            table,
            StoredKey::new(key.as_bytes().to_vec())?,
            1,
            plaintext,
        )?);
        rows.push((table, key));
    }

    let login = NormalizedLogin::prepare("complete-storage-reconstruction")?;
    let login_stored_key =
        LoginIndexStoredKey::new(1, derive_login_index(&login_key, network, &login)?)?;
    let login_key_bytes = login_stored_key.encode()?;
    let login_value = LoginIndexValue::new(
        &login_stored_key,
        LoginIndexValueKind::Live {
            account_id: AccountRandomId::from_bytes([1; 16]).to_account_id(),
            opaque_credential_id: OpaqueCredentialId::from_bytes([220; 32]),
        },
    )?;
    records.push(InitialStorageRecord::new(
        TableId::LoginIndex,
        StoredKey::new(login_key_bytes.as_bytes().to_vec())?,
        1,
        login_value.encode()?,
    )?);
    rows.push((TableId::LoginIndex, login_key_bytes));
    Ok(ComprehensiveInitialState { records, rows })
}

fn comprehensive_references(
    keys: &BTreeMap<TableId, StoredKey>,
    source: TableId,
) -> Result<Vec<RecordReference>, StorageError> {
    let targets: &[TableId] = match source {
        TableId::Account => &[TableId::OpaqueRecord],
        TableId::OpaqueRecord | TableId::NicknameReservation => &[TableId::Account],
        TableId::AuthTransaction => &[
            TableId::Account,
            TableId::OpaqueRecord,
            TableId::RegistrationInvite,
        ],
        TableId::RegistrationInvite => &[TableId::Account, TableId::AuthTransaction],
        TableId::Session => &[TableId::Account, TableId::Channel],
        TableId::Channel => &[
            TableId::Account,
            TableId::Session,
            TableId::RegistrationInvite,
        ],
        TableId::ChannelName | TableId::History => &[TableId::Channel],
        TableId::Sanction => &[TableId::Account, TableId::Session, TableId::Channel],
        TableId::FederationPeer => &[],
        TableId::FederationOrigin => &[TableId::FederationPeer],
        TableId::RequestResult => &[
            TableId::FederationPeer,
            TableId::FederationOrigin,
            TableId::EdgeOutbox,
        ],
        TableId::EdgeOutbox => &[TableId::FederationPeer, TableId::RequestResult],
        TableId::EdgeProjection => &[
            TableId::FederationPeer,
            TableId::Account,
            TableId::Session,
            TableId::Channel,
        ],
        TableId::Audit => &[
            TableId::Account,
            TableId::Session,
            TableId::Channel,
            TableId::Sanction,
            TableId::FederationPeer,
        ],
        TableId::AuditCheckpoint => &[TableId::Audit],
        _ => return Err(StorageError::InvalidEncoding),
    };
    targets
        .iter()
        .map(|target| {
            let key = cloned_domain_key(keys, *target)?;
            RecordReference::new(*target, key)
        })
        .collect()
}

fn cloned_domain_key(
    keys: &BTreeMap<TableId, StoredKey>,
    table: TableId,
) -> Result<StoredKey, StorageError> {
    let key = keys.get(&table).ok_or(StorageError::InvalidEncoding)?;
    StoredKey::new(key.as_bytes().to_vec())
}

#[test]
fn storage_engine_limits_accept_the_smallest_profile_and_reject_below_it() {
    let valid = StorageEngineLimits {
        redb_cache_bytes: 8 * 1_024 * 1_024,
        fixed_reserve_bytes: 64 * 1_024 * 1_024,
        reserve_percent: 1,
        database_max_bytes: 1_073_741_824,
        backup_max_bytes: 1_073_741_824,
        integrity_checkpoint_manifests: 10_000,
    };
    assert_eq!(valid.validate(), Ok(valid));
    assert_eq!(
        StorageEngineLimits {
            reserve_percent: 0,
            ..valid
        }
        .validate(),
        Err(StorageError::LimitExceeded)
    );
    assert_eq!(
        StorageEngineLimits {
            database_max_bytes: valid.backup_max_bytes + 1,
            ..valid
        }
        .validate(),
        Err(StorageError::LimitExceeded)
    );
    assert_eq!(
        StorageEngineLimits {
            integrity_checkpoint_manifests: 9_999,
            ..valid
        }
        .validate(),
        Err(StorageError::LimitExceeded)
    );
}
