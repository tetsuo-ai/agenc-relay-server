//! The rows of the login index, and the change of its key.

use std::error::Error;

use agenc_relay_crypto::{LoginIndexKey, derive_login_index};
use agenc_relay_storage::{
    CommitOutcome, ExistingRecord, LoginIndexKeyState, LoginIndexStoredKey,
    LoginIndexTransitionBatch, LoginIndexValue, LoginIndexValueKind, PersistentRecordValue,
    ReadPlan, RecordMutation, SealedRecord, StateDirectory, StorageAccountingLimits, StorageError,
    StorageFaultBoundary, StorageFaultCase, StorageFaultInjector, StorageFaultSite,
    StorageMutationHead, StorageOwner, StoragePort, StoredKey, TableId,
};
use agenc_relay_types::{
    AccountRandomId, NetworkId, NormalizedLogin, OpaqueCredentialId, TransactionId,
};

use crate::support::{digest, initialized_live_fixture, live_open_config, test_limits};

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

    let deleted = LoginIndexValueKind::Deleted { expires_at: 1 };
    let mut encoded = LoginIndexValue::new(&stored, deleted)?.encode()?;
    let expiry_offset = encoded.len().checked_sub(8).ok_or("missing expiry")?;
    encoded
        .get_mut(expiry_offset..)
        .ok_or("missing login-index expiry")?
        .fill(0);
    assert_eq!(
        LoginIndexValue::decode(&encoded, &stored).map(|_| ()),
        Err(StorageError::InvalidEncoding)
    );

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
                current_bulk_database_bytes: 0,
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
fn login_transition_start_and_finish_are_atomic_audited_batches() -> Result<(), Box<dyn Error>> {
    let network = NetworkId::from_bytes([101; 32]);
    let previous_key = LoginIndexKey::from_bytes([102; 32]);
    let current_key = LoginIndexKey::from_bytes([103; 32]);
    let stable = LoginIndexKeyState::stable(1, previous_key.key_id(network))?;
    let accounting = StorageAccountingLimits {
        current_logical_database_bytes: 10_000,
        current_bulk_database_bytes: 0,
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
    assert_eq!(start.resulting_state_generation(), 2);
    assert_eq!(start.mutations().len(), 2);
    let without_change = LoginIndexTransitionBatch::start(
        StorageMutationHead {
            advances_state: false,
            ..transition_head(1)?
        },
        accounting,
        stable,
        current_key.key_id(network),
        0,
        ExistingRecord::new(1, digest(104), 100)?,
        transition_audit(1)?,
    );
    assert_eq!(without_change.err(), Some(StorageError::InvalidEncoding));

    let transition = stable.start_rotation(current_key.key_id(network), 0)?;
    let finish = LoginIndexTransitionBatch::finalize(
        transition_head(2)?,
        StorageAccountingLimits {
            current_logical_database_bytes: start.resulting_logical_database_bytes(),
            current_bulk_database_bytes: 0,
            current_backup_stream_bytes: start.resulting_backup_stream_bytes(),
            ..accounting
        },
        transition,
        ExistingRecord::new(1, digest(105), 144)?,
        transition_audit(2)?,
    )?;
    assert_eq!(finish.resulting_state_generation(), 3);
    assert_eq!(finish.mutations().len(), 2);
    Ok(())
}

fn transition_head(generation: u64) -> Result<StorageMutationHead, StorageError> {
    let transaction_byte = u8::try_from(generation).map_err(|_| StorageError::Overflow)?;
    Ok(StorageMutationHead {
        transaction_id: TransactionId::from_bytes([transaction_byte; 16]),
        expected_storage_commit_sequence: generation,
        expected_state_generation: generation,
        advances_state: true,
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

#[test]
fn a_change_of_the_key_ends_when_no_row_needs_the_old_one() -> Result<(), Box<dyn Error>> {
    let network = NetworkId::from_bytes([7; 32]);
    let old = LoginIndexKey::from_bytes([8; 32]);
    let new = LoginIndexKey::from_bytes([9; 32]);
    let stable = LoginIndexKeyState::stable(7, old.key_id(network))?;
    stable.validate_configured_keys(network, &old, None)?;
    assert_eq!(
        stable.start_rotation(old.key_id(network), 1),
        Err(StorageError::InvalidEncoding)
    );
    let changing = stable.start_rotation(new.key_id(network), 1)?;
    let changing = LoginIndexKeyState::decode(&changing.encode()?)?;
    changing.validate_configured_keys(network, &new, Some(&old))?;
    assert_eq!(changing.current_generation(), 8);
    assert_eq!(changing.previous(), Some((7, 1)));
    assert_eq!(changing.finish(), Err(StorageError::StaleState));
    let finished = changing.decrement_previous()?.finish()?;
    assert_eq!(
        finished,
        LoginIndexKeyState::stable(8, new.key_id(network))?
    );

    let last = LoginIndexKeyState::stable(u32::MAX, old.key_id(network))?;
    assert_eq!(
        last.start_rotation(new.key_id(network), 1),
        Err(StorageError::Overflow)
    );
    Ok(())
}
