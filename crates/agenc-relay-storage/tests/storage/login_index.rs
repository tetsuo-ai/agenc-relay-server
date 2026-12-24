//! The login index: codecs, two-generation lookup, key rotation and lazy migration.

use std::error::Error;

use agenc_relay_crypto::{LoginIndexKey, derive_login_index};
use agenc_relay_storage::{
    CommitOutcome, ExistingRecord, InitialStorageRecord, LoginIndexKeyState,
    LoginIndexLazyMigration, LoginIndexLookupSchedule, LoginIndexStoredKey,
    LoginIndexTransitionBatch, LoginIndexTransitionPreflight, LoginIndexValue, LoginIndexValueKind,
    PersistentRecordValue, ReadPlan, RecordMutation, SealedRecord, StateDirectory,
    StorageAccountingLimits, StorageError, StorageFaultBoundary, StorageFaultCase,
    StorageFaultInjector, StorageFaultSite, StorageMutationHead, StorageOwner, StoragePort,
    StoredKey, TableId,
};
use agenc_relay_types::{
    AccountRandomId, NetworkId, NormalizedLogin, OpaqueCredentialId, TransactionId,
};

use crate::support::{
    InitializedLiveFixture, digest, initialized_live_fixture, initialized_live_fixture_from,
    live_open_config, test_limits,
};

#[test]
fn login_index_codecs_reject_each_short_circuit_boundary() -> Result<(), Box<dyn Error>> {
    let network_id = NetworkId::from_bytes([31; 32]);
    let previous_key = LoginIndexKey::from_bytes([32; 32]);
    let current_key = LoginIndexKey::from_bytes([33; 32]);
    let unrelated_key = LoginIndexKey::from_bytes([34; 32]);
    let login = NormalizedLogin::prepare("coverage-login")?;
    let stored =
        LoginIndexStoredKey::new(2, derive_login_index(&current_key, network_id, &login)?)?;

    let mut zero_generation_key = stored.encode()?.as_bytes().to_vec();
    zero_generation_key
        .get_mut(..4)
        .ok_or("missing login-index generation")?
        .fill(0);
    assert_eq!(
        LoginIndexStoredKey::decode(&zero_generation_key).map(|_| ()),
        Err(StorageError::InvalidEncoding)
    );

    let account_id = AccountRandomId::from_bytes([35; 16]).to_account_id();
    let live = LoginIndexValue::new(
        &stored,
        LoginIndexValueKind::Live {
            account_id,
            opaque_credential_id: OpaqueCredentialId::from_bytes([36; 32]),
        },
    )?;
    let live_bytes = live.encode()?;
    let mut unsupported_value = live_bytes.clone();
    unsupported_value
        .get_mut(..2)
        .ok_or("missing login-index value version")?
        .copy_from_slice(&2_u16.to_be_bytes());
    assert_eq!(
        LoginIndexValue::decode(&unsupported_value, &stored).map(|_| ()),
        Err(StorageError::UnsupportedVersion)
    );
    let mut wrong_digest = live_bytes;
    *wrong_digest
        .get_mut(6)
        .ok_or("missing login-index digest")? ^= 1;
    assert_eq!(
        LoginIndexValue::decode(&wrong_digest, &stored).map(|_| ()),
        Err(StorageError::AuthenticationFailed)
    );

    for kind in [
        LoginIndexValueKind::CreationReservation {
            transaction_id: TransactionId::from_bytes([37; 16]),
            expires_at: 1,
        },
        LoginIndexValueKind::DeletionTombstone {
            deleted_account_id: account_id,
            expires_at: 1,
        },
    ] {
        let mut encoded = LoginIndexValue::new(&stored, kind)?.encode()?;
        let expiry_offset = encoded.len().checked_sub(8).ok_or("missing expiry")?;
        encoded
            .get_mut(expiry_offset..)
            .ok_or("missing login-index expiry")?
            .fill(0);
        assert_eq!(
            LoginIndexValue::decode(&encoded, &stored).map(|_| ()),
            Err(StorageError::InvalidEncoding)
        );
    }

    let stable = LoginIndexKeyState::stable(1, previous_key.key_id(network_id))?;
    let stable_bytes = stable.encode()?;
    let mut unsupported_state = stable_bytes.clone();
    unsupported_state
        .get_mut(..2)
        .ok_or("missing login-index state version")?
        .copy_from_slice(&2_u16.to_be_bytes());
    assert_eq!(
        LoginIndexKeyState::decode(&unsupported_state),
        Err(StorageError::UnsupportedVersion)
    );

    let mut previous_generation_in_stable = stable_bytes.clone();
    previous_generation_in_stable
        .get_mut(40..44)
        .ok_or("missing previous generation")?
        .copy_from_slice(&1_u32.to_be_bytes());
    assert_eq!(
        LoginIndexKeyState::decode(&previous_generation_in_stable),
        Err(StorageError::InvalidEncoding)
    );
    let mut previous_key_in_stable = stable_bytes.clone();
    previous_key_in_stable
        .get_mut(44..48)
        .ok_or("missing previous key length")?
        .copy_from_slice(&1_u32.to_be_bytes());
    previous_key_in_stable.insert(48, 1);
    assert_eq!(
        LoginIndexKeyState::decode(&previous_key_in_stable),
        Err(StorageError::InvalidEncoding)
    );
    let mut previous_count_in_stable = stable_bytes;
    previous_count_in_stable
        .get_mut(48..56)
        .ok_or("missing previous record count")?
        .copy_from_slice(&1_u64.to_be_bytes());
    assert_eq!(
        LoginIndexKeyState::decode(&previous_count_in_stable),
        Err(StorageError::InvalidEncoding)
    );

    assert_eq!(
        LoginIndexKeyState::transition(
            0,
            previous_key.key_id(network_id),
            current_key.key_id(network_id),
            1,
        ),
        Err(StorageError::InvalidEncoding)
    );
    let transition = LoginIndexKeyState::transition(
        1,
        previous_key.key_id(network_id),
        current_key.key_id(network_id),
        1,
    )?;
    let mut short_previous_key = transition.encode()?;
    short_previous_key
        .get_mut(44..48)
        .ok_or("missing previous key length")?
        .copy_from_slice(&31_u32.to_be_bytes());
    short_previous_key.remove(79);
    assert_eq!(
        LoginIndexKeyState::decode(&short_previous_key),
        Err(StorageError::InvalidEncoding)
    );
    let mut wrong_current_generation = transition.encode()?;
    wrong_current_generation
        .get_mut(4..8)
        .ok_or("missing current generation")?
        .copy_from_slice(&3_u32.to_be_bytes());
    assert_eq!(
        LoginIndexKeyState::decode(&wrong_current_generation),
        Err(StorageError::InvalidEncoding)
    );
    assert_eq!(
        transition.validate_configured_keys(network_id, &current_key, Some(&unrelated_key)),
        Err(StorageError::AuthenticationFailed)
    );
    assert_eq!(
        transition.start_rotation(unrelated_key.key_id(network_id), 1),
        Err(StorageError::StaleState)
    );
    Ok(())
}

#[test]
fn real_login_transition_commits_inject_start_and_finish_boundaries() -> Result<(), Box<dyn Error>>
{
    for boundary in [StorageFaultBoundary::Before, StorageFaultBoundary::After] {
        let fixture = initialized_live_fixture()?;
        let faults = StorageFaultInjector::new(
            StorageFaultCase {
                site: StorageFaultSite::LoginIndexRotationStart,
                boundary,
            },
            1,
        )?;
        let state_directory =
            StateDirectory::open_with_faults(fixture.directory.path(), faults.clone())?;
        let owner = StorageOwner::start(live_open_config(state_directory))?;
        let port = owner.port();
        let key_state_record = read_key_state_record(&port)?;
        let stable = LoginIndexKeyState::stable(
            1,
            LoginIndexKey::from_bytes([203; 32]).key_id(NetworkId::from_bytes([201; 32])),
        )?;
        let batch = LoginIndexTransitionBatch::start(
            transition_head(0)?,
            fixture.accounting(),
            stable,
            LoginIndexKey::from_bytes([221; 32]).key_id(NetworkId::from_bytes([201; 32])),
            0,
            key_state_record,
            transition_audit(1)?,
        )?;
        let outcome = port.try_commit(batch)?.wait().map_err(|error| {
            std::io::Error::other(format!("start completion failed at {boundary:?}: {error}"))
        })?;
        assert!(!matches!(outcome, CommitOutcome::Committed(_)));
        faults.verify_fired()?;
        owner.shutdown().map_err(|error| {
            std::io::Error::other(format!("start shutdown failed at {boundary:?}: {error}"))
        })?;
    }

    for boundary in [StorageFaultBoundary::Before, StorageFaultBoundary::After] {
        let fixture = initialized_live_fixture()?;
        let faults = StorageFaultInjector::new(
            StorageFaultCase {
                site: StorageFaultSite::LoginIndexRotationFinish,
                boundary,
            },
            1,
        )?;
        let state_directory =
            StateDirectory::open_with_faults(fixture.directory.path(), faults.clone())?;
        let owner = StorageOwner::start(live_open_config(state_directory))?;
        let port = owner.port();
        let network = NetworkId::from_bytes([201; 32]);
        let previous_key = LoginIndexKey::from_bytes([203; 32]);
        let current_key = LoginIndexKey::from_bytes([221; 32]);
        let stable = LoginIndexKeyState::stable(1, previous_key.key_id(network))?;
        let start = LoginIndexTransitionBatch::start(
            transition_head(0)?,
            fixture.accounting(),
            stable,
            current_key.key_id(network),
            0,
            read_key_state_record(&port)?,
            transition_audit(1)?,
        )?;
        let start_logical_database_bytes = start.resulting_logical_database_bytes();
        let start_backup_stream_bytes = start.resulting_backup_stream_bytes();
        let start_outcome = port.try_commit(start)?.wait().map_err(|error| {
            std::io::Error::other(format!(
                "finish setup completion failed at {boundary:?}: {error}"
            ))
        })?;
        assert!(matches!(start_outcome, CommitOutcome::Committed(_)));
        let transition = stable.start_rotation(current_key.key_id(network), 0)?;
        let finish = LoginIndexTransitionBatch::finalize(
            transition_head(1)?,
            StorageAccountingLimits {
                current_logical_database_bytes: start_logical_database_bytes,
                current_backup_stream_bytes: start_backup_stream_bytes,
                database_max_bytes: test_limits().database_max_bytes,
                backup_max_bytes: test_limits().backup_max_bytes,
            },
            transition,
            read_key_state_record(&port)?,
            transition_audit(2)?,
        )?;
        let outcome = port.try_commit(finish)?.wait().map_err(|error| {
            std::io::Error::other(format!("finish completion failed at {boundary:?}: {error}"))
        })?;
        assert!(!matches!(outcome, CommitOutcome::Committed(_)));
        faults.verify_fired()?;
        owner.shutdown().map_err(|error| {
            std::io::Error::other(format!("finish shutdown failed at {boundary:?}: {error}"))
        })?;
    }
    Ok(())
}

#[test]
fn real_successful_login_batch_injects_lazy_migration_boundaries() -> Result<(), Box<dyn Error>> {
    for boundary in [StorageFaultBoundary::Before, StorageFaultBoundary::After] {
        let setup = initialized_lazy_login_fixture()?;
        let faults = StorageFaultInjector::new(
            StorageFaultCase {
                site: StorageFaultSite::LoginIndexLazyMigration,
                boundary,
            },
            1,
        )?;
        let state_directory =
            StateDirectory::open_with_faults(setup.fixture.directory.path(), faults.clone())?;
        let owner = StorageOwner::start(live_open_config(state_directory))?;
        let port = owner.port();
        let network = NetworkId::from_bytes([201; 32]);
        let previous_key = LoginIndexKey::from_bytes([203; 32]);
        let current_key = LoginIndexKey::from_bytes([221; 32]);
        let stable = LoginIndexKeyState::stable(1, previous_key.key_id(network))?;
        let start = LoginIndexTransitionBatch::start(
            transition_head(0)?,
            setup.fixture.accounting(),
            stable,
            current_key.key_id(network),
            1,
            read_key_state_record(&port)?,
            transition_audit(1)?,
        )?;
        let start_logical_database_bytes = start.resulting_logical_database_bytes();
        let start_backup_stream_bytes = start.resulting_backup_stream_bytes();
        assert!(matches!(
            port.try_commit(start)?.wait()?,
            CommitOutcome::Committed(_)
        ));
        let transition = stable.start_rotation(current_key.key_id(network), 1)?;
        let migration = LoginIndexLazyMigration::new(
            network,
            &setup.login,
            transition,
            &current_key,
            &previous_key,
            setup.account_id,
            setup.credential_id,
            &setup.previous_value,
        )?;
        let previous_record = read_existing_record(
            &port,
            TableId::LoginIndex,
            StoredKey::new(setup.previous_key.as_bytes().to_vec())?,
        )?;
        let mutations = migration.into_mutations(previous_record, read_key_state_record(&port)?)?;
        let batch = agenc_relay_storage::StorageMutationBatch::new_login_index_lazy(
            transition_head(1)?,
            1,
            StorageAccountingLimits {
                current_logical_database_bytes: start_logical_database_bytes,
                current_backup_stream_bytes: start_backup_stream_bytes,
                database_max_bytes: test_limits().database_max_bytes,
                backup_max_bytes: test_limits().backup_max_bytes,
            },
            Vec::from(mutations),
        )?;
        let outcome = port.try_commit(batch)?.wait()?;
        assert!(!matches!(outcome, CommitOutcome::Committed(_)));
        faults.verify_fired()?;
        owner.shutdown()?;
    }
    Ok(())
}

#[test]
fn login_lookup_and_lazy_migration_are_exactly_two_generation() -> Result<(), Box<dyn Error>> {
    let network = NetworkId::from_bytes([1; 32]);
    let login = NormalizedLogin::prepare("example-login")?;
    let old_key = LoginIndexKey::from_bytes([2; 32]);
    let new_key = LoginIndexKey::from_bytes([3; 32]);
    let stable = LoginIndexKeyState::stable(7, old_key.key_id(network))?;
    let stable_schedule = LoginIndexLookupSchedule::new(network, &login, stable, &old_key, None)?;
    assert!(!stable_schedule.is_transition());
    assert_ne!(
        stable_schedule.current().encode()?.as_bytes(),
        stable_schedule.previous_or_dummy().encode()?.as_bytes()
    );
    let stable_lookup =
        LoginIndexStoredKey::decode(stable_schedule.current().encode()?.as_bytes())?;
    let account = AccountRandomId::from_bytes([4; 16]).to_account_id();
    let credential = OpaqueCredentialId::from_bytes([5; 32]);
    let stable_value = LoginIndexValue::new(
        &stable_lookup,
        LoginIndexValueKind::Live {
            account_id: account,
            opaque_credential_id: OpaqueCredentialId::from_bytes([5; 32]),
        },
    )?;
    let mut preflight = LoginIndexTransitionPreflight::new(stable, new_key.key_id(network))?;
    preflight.observe(&stable_lookup, &stable_value)?;
    assert_eq!(preflight.finish()?.previous(), Some((7, 1)));
    let reservation = LoginIndexValue::new(
        &stable_lookup,
        LoginIndexValueKind::CreationReservation {
            transaction_id: agenc_relay_types::TransactionId::from_bytes([6; 16]),
            expires_at: 1,
        },
    )?;
    let mut reservation_scan = LoginIndexTransitionPreflight::new(stable, new_key.key_id(network))?;
    assert!(
        reservation_scan
            .observe(&stable_lookup, &reservation)
            .is_err()
    );

    let transition = stable.start_rotation(new_key.key_id(network), 1)?;
    let transition_schedule =
        LoginIndexLookupSchedule::new(network, &login, transition, &new_key, Some(&old_key))?;
    assert!(transition_schedule.is_transition());
    let previous_lookup =
        LoginIndexStoredKey::decode(transition_schedule.previous_or_dummy().encode()?.as_bytes())?;
    let previous_value = LoginIndexValue::new(
        &previous_lookup,
        LoginIndexValueKind::Live {
            account_id: account,
            opaque_credential_id: OpaqueCredentialId::from_bytes([5; 32]),
        },
    )?;
    let migration = LoginIndexLazyMigration::new(
        network,
        &login,
        transition,
        &new_key,
        &old_key,
        account,
        credential,
        &previous_value,
    )?;
    assert_eq!(migration.resulting_key_state().previous(), Some((7, 0)));
    assert_eq!(migration.resulting_key_state().finish()?.previous(), None);
    Ok(())
}

#[test]
fn login_transition_start_and_finish_are_atomic_audited_batches() -> Result<(), Box<dyn Error>> {
    let network = NetworkId::from_bytes([101; 32]);
    let previous_key = LoginIndexKey::from_bytes([102; 32]);
    let current_key = LoginIndexKey::from_bytes([103; 32]);
    let stable = LoginIndexKeyState::stable(1, previous_key.key_id(network))?;
    let accounting = StorageAccountingLimits {
        current_logical_database_bytes: 10_000,
        current_backup_stream_bytes: 10_000,
        database_max_bytes: 1_073_741_824,
        backup_max_bytes: 1_073_741_824,
    };
    let start = LoginIndexTransitionBatch::start(
        transition_head(1)?,
        accounting,
        stable,
        current_key.key_id(network),
        0,
        ExistingRecord::new(1, digest(104), 100)?,
        transition_audit(1)?,
    )?;
    assert_eq!(start.plan_count(), 1);
    assert_eq!(start.state_advancing_plan_count(), 1);
    assert_eq!(start.mutations().len(), 2);

    let transition = stable.start_rotation(current_key.key_id(network), 0)?;
    let finish = LoginIndexTransitionBatch::finalize(
        transition_head(2)?,
        StorageAccountingLimits {
            current_logical_database_bytes: start.resulting_logical_database_bytes(),
            current_backup_stream_bytes: start.resulting_backup_stream_bytes(),
            ..accounting
        },
        transition,
        ExistingRecord::new(1, digest(105), 144)?,
        transition_audit(2)?,
    )?;
    assert_eq!(finish.plan_count(), 1);
    assert_eq!(finish.state_advancing_plan_count(), 1);
    assert_eq!(finish.mutations().len(), 2);
    Ok(())
}

fn transition_head(generation: u64) -> Result<StorageMutationHead, StorageError> {
    let transaction_byte = u8::try_from(generation).map_err(|_| StorageError::Overflow)?;
    Ok(StorageMutationHead {
        transaction_id: TransactionId::from_bytes([transaction_byte; 16]),
        expected_storage_commit_sequence: generation,
        expected_state_generation: generation,
        resulting_state_generation: generation + 1,
        state_advancing_plan_count: 1,
        expected_account_service_response_count: 0,
        resulting_account_service_response_count: 0,
    })
}

fn transition_audit(sequence: u64) -> Result<RecordMutation, StorageError> {
    RecordMutation::put(
        TableId::Audit,
        StoredKey::new(sequence.to_be_bytes().to_vec())?,
        1,
        None,
        PersistentRecordValue::new(
            TableId::Audit,
            1,
            sequence,
            0,
            None,
            Vec::new(),
            b"login-index-transition".to_vec(),
        )?
        .encode()?,
    )
}

struct LazyLoginFixture {
    fixture: InitializedLiveFixture,
    login: NormalizedLogin,
    previous_key: StoredKey,
    previous_value: LoginIndexValue,
    account_id: agenc_relay_types::AccountId,
    credential_id: OpaqueCredentialId,
}

fn initialized_lazy_login_fixture() -> Result<LazyLoginFixture, Box<dyn Error>> {
    let network = NetworkId::from_bytes([201; 32]);
    let previous_login_key = LoginIndexKey::from_bytes([203; 32]);
    let key_state = LoginIndexKeyState::stable(1, previous_login_key.key_id(network))?;
    let login = NormalizedLogin::prepare("lazy-fault-login")?;
    let previous_lookup =
        LoginIndexStoredKey::new(1, derive_login_index(&previous_login_key, network, &login)?)?;
    let previous_key = previous_lookup.encode()?;
    let account_id = AccountRandomId::from_bytes([222; 16]).to_account_id();
    let credential_id = OpaqueCredentialId::from_bytes([223; 32]);
    let previous_value = LoginIndexValue::new(
        &previous_lookup,
        LoginIndexValueKind::Live {
            account_id,
            opaque_credential_id: OpaqueCredentialId::from_bytes([223; 32]),
        },
    )?;
    let account_key = StoredKey::new(account_id.to_text().as_bytes().to_vec())?;
    let fixture = initialized_live_fixture_from(vec![
        InitialStorageRecord::new(
            TableId::LoginIndexKeyState,
            StoredKey::new(agenc_relay_storage::LOGIN_INDEX_KEY_STATE_KEY.to_vec())?,
            1,
            key_state.encode()?,
        )?,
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
            TableId::OpaqueRecord,
            account_key,
            1,
            PersistentRecordValue::new(TableId::OpaqueRecord, 1, 1, 0, None, Vec::new(), vec![2])?
                .encode()?,
        )?,
        InitialStorageRecord::new(
            TableId::LoginIndex,
            StoredKey::new(previous_key.as_bytes().to_vec())?,
            1,
            previous_value.encode()?,
        )?,
    ])?;
    Ok(LazyLoginFixture {
        fixture,
        login,
        previous_key,
        previous_value,
        account_id,
        credential_id,
    })
}

fn read_key_state_record(port: &StoragePort) -> Result<ExistingRecord, Box<dyn Error>> {
    let key = StoredKey::new(agenc_relay_storage::LOGIN_INDEX_KEY_STATE_KEY.to_vec())?;
    let mut result = port
        .try_read(ReadPlan::exact(TableId::LoginIndexKeyState, key))?
        .wait()?;
    if result.records.len() != 1 {
        return Err("login-index key-state singleton is missing".into());
    }
    let record = result
        .records
        .pop()
        .ok_or("login-index key-state singleton is missing")?;
    let sealed = SealedRecord::decode(&record.sealed_record)?;
    Ok(ExistingRecord::new(
        sealed.record_schema(),
        sealed.record_id()?,
        record.sealed_record.len(),
    )?)
}

fn read_existing_record(
    port: &StoragePort,
    table: TableId,
    key: StoredKey,
) -> Result<ExistingRecord, Box<dyn Error>> {
    let mut result = port.try_read(ReadPlan::exact(table, key))?.wait()?;
    if result.records.len() != 1 {
        return Err("expected storage record is missing".into());
    }
    let record = result
        .records
        .pop()
        .ok_or("expected storage record is missing")?;
    let sealed = SealedRecord::decode(&record.sealed_record)?;
    Ok(ExistingRecord::new(
        sealed.record_schema(),
        sealed.record_id()?,
        record.sealed_record.len(),
    )?)
}

#[test]
fn login_index_transition_is_exactly_two_generations() -> Result<(), Box<dyn Error>> {
    let network = NetworkId::from_bytes([7; 32]);
    let previous = LoginIndexKey::from_bytes([8; 32]);
    let current = LoginIndexKey::from_bytes([9; 32]);
    let state =
        LoginIndexKeyState::transition(1, previous.key_id(network), current.key_id(network), 2)?;
    let decoded = LoginIndexKeyState::decode(&state.encode()?)?;
    decoded.validate_configured_keys(network, &current, Some(&previous))?;
    let decoded = decoded.decrement_previous()?.decrement_previous()?;
    assert!(decoded.finish().is_ok());
    assert!(
        LoginIndexKeyState::transition(
            u32::MAX,
            LoginIndexKey::from_bytes([10; 32]).key_id(network),
            LoginIndexKey::from_bytes([11; 32]).key_id(network),
            1,
        )
        .is_err()
    );
    Ok(())
}
