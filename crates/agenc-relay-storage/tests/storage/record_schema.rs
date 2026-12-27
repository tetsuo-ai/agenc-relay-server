//! What a row of each table looks like: its key, and its content before it is sealed.

use std::error::Error;
use std::ops::RangeInclusive;

use agenc_relay_crypto::{DatabaseBinding, StorageMasterKey};
use agenc_relay_storage::{
    MAX_STORED_KEY_BYTES, PersistentRecordValue, RecordCodecKind, RecordMutation, RecordReference,
    StorageAccountingLimits, StorageError, StorageMutationBatch, StorageMutationHead,
    StorageSealContext, StoredKey, TableId, federation_body, federation_object, table_schema,
    validate_record_plaintext,
};
use agenc_relay_types::{DatabaseId, NetworkId, ServerId, ServerIncarnation, TransactionId};

use crate::support::{DOMAIN_TABLES, account_key_bytes, domain_body, key_for};

/// The lengths that the keys of a table can have.
fn key_lengths(table: TableId) -> RangeInclusive<usize> {
    match table {
        TableId::Audit
        | TableId::AuditCheckpoint
        | TableId::IntegrityManifest
        | TableId::IntegrityCheckpoint => 8..=8,
        TableId::SpentInvite | TableId::Session | TableId::Channel | TableId::FederationPeer => {
            16..=16
        }
        TableId::KeyCheck => 23..=23,
        TableId::StateMeta | TableId::Account | TableId::OpaqueRecord | TableId::History => 24..=24,
        TableId::NicknameReservation
        | TableId::ChannelName
        | TableId::EdgeOutbox
        | TableId::StorageOperation => 32..=32,
        TableId::StorageConstruction => 34..=34,
        TableId::LoginIndexKeyState => 35..=35,
        TableId::LoginIndex => 36..=36,
        TableId::FederationOrigin => 48..=48,
        TableId::RequestResult => 64..=64,
        TableId::EdgeProjection => 26..=58,
        TableId::Roster
        | TableId::Conversation
        | TableId::KeyPackage
        | TableId::ConversationState
        | TableId::ConversationData
        | TableId::OneTimeKeyPackage => 1..=64,
    }
}

/// The key of the only row of a table, or an account ID where the keys are IDs of accounts.
fn special_key(table: TableId) -> Option<Vec<u8>> {
    match table {
        TableId::KeyCheck => Some(b"agenc-chat/key-check/v1".to_vec()),
        TableId::StateMeta => Some(b"agenc-chat/state-meta/v1".to_vec()),
        TableId::StorageConstruction => Some(b"agenc-chat/storage-construction/v1".to_vec()),
        TableId::LoginIndexKeyState => Some(b"agenc-chat/login-index-key-state/v1".to_vec()),
        TableId::Account | TableId::OpaqueRecord => Some(account_key_bytes(1)),
        _ => None,
    }
}

#[test]
fn a_table_takes_no_other_keys_than_its_own() {
    for table in TableId::ALL {
        let schema = table_schema(table);
        for length in 0..=MAX_STORED_KEY_BYTES + 1 {
            let any_key = vec![b'A'; length];
            let expected = key_lengths(table).contains(&length) && special_key(table).is_none();
            let taken = schema.validate_key(&any_key).is_ok();
            assert_eq!(taken, expected, "{table:?} {length}");
        }
        if let Some(mut key) = special_key(table) {
            assert!(key_lengths(table).contains(&key.len()));
            assert_eq!(schema.validate_key(&key), Ok(()));
            key.push(b'1');
            assert!(schema.validate_key(&key).is_err());
        }
    }
}

#[test]
fn the_content_of_a_row_is_read_whole_or_not_at_all() -> Result<(), Box<dyn Error>> {
    for table in DOMAIN_TABLES {
        assert_eq!(table_schema(table).codec(), RecordCodecKind::Domain);
        let key = key_for(table)?;
        let reference =
            RecordReference::new(TableId::Account, StoredKey::new(account_key_bytes(1))?)?;
        let kind = if table == TableId::History { 2 } else { 1 };
        let body = domain_body(table, kind, vec![7, 8, 9])?;
        let value = PersistentRecordValue::new(table, kind, 1, 1, None, vec![reference], body)?;
        let encoded = value.encode()?;
        validate_record_plaintext(table, &key, 1, &encoded)?;
        let mut trailing = encoded.clone();
        trailing.push(0);
        assert!(validate_record_plaintext(table, &key, 1, &trailing).is_err());
        for length in 0..encoded.len() {
            let prefix = encoded.get(..length).ok_or("missing record prefix")?;
            assert!(validate_record_plaintext(table, &key, 1, prefix).is_err());
        }
    }
    Ok(())
}

#[test]
fn a_row_that_only_the_runtime_understands_can_hold_anything() -> Result<(), Box<dyn Error>> {
    for table in [
        TableId::Roster,
        TableId::Conversation,
        TableId::KeyPackage,
        TableId::ConversationState,
        TableId::ConversationData,
        TableId::OneTimeKeyPackage,
    ] {
        assert_eq!(table_schema(table).codec(), RecordCodecKind::Opaque);
        let key = StoredKey::new(vec![0xFF; 20])?;
        for body in [&[][..], &[0], &[0xFF; 1_000]] {
            validate_record_plaintext(table, &key, 1, body)?;
            assert_eq!(
                validate_record_plaintext(table, &key, 2, body),
                Err(StorageError::UnsupportedVersion)
            );
        }
    }
    Ok(())
}

#[test]
fn the_body_of_a_federation_row_names_its_table_and_kind() -> Result<(), Box<dyn Error>> {
    let table = TableId::FederationPeer;
    let body = federation_body(table, 1, &[7, 8, 9])?;
    assert_eq!(body, [0, 1, 0, 9, 0, 1, 0, 1, 0, 0, 0, 3, 7, 8, 9]);
    assert_eq!(federation_object(table, 1, &body)?, [7, 8, 9]);
    assert!(federation_object(TableId::FederationOrigin, 1, &body).is_err());
    assert!(federation_object(table, 2, &body).is_err());
    assert!(federation_body(TableId::Account, 1, &[1]).is_err());
    assert!(federation_body(table, 1, &[]).is_err());

    let without_object = [0, 1, 0, 9, 0, 1, 0, 1, 0, 0, 0, 0];
    assert!(federation_object(table, 1, &without_object).is_err());
    let mut longer = body.clone();
    longer.push(0);
    assert!(federation_object(table, 1, &longer).is_err());
    for offset in 0..12 {
        let mut changed = body.clone();
        *changed.get_mut(offset).ok_or("short body")? ^= 1;
        assert!(federation_object(table, 1, &changed).is_err(), "{offset}");
    }
    Ok(())
}

#[test]
fn a_row_has_a_known_kind_a_revision_and_the_generation_of_its_table() -> Result<(), Box<dyn Error>>
{
    assert!(
        RecordReference::new(
            TableId::IntegrityManifest,
            StoredKey::new(1_u64.to_be_bytes().to_vec())?,
        )
        .is_err()
    );
    let account_reference =
        RecordReference::new(TableId::Account, StoredKey::new(account_key_bytes(1))?)?;
    assert!(
        PersistentRecordValue::new(
            TableId::Account,
            1,
            1,
            1,
            None,
            vec![account_reference.clone(), account_reference],
            crate::domain_records::live_body(TableId::Account, 1)?
        )
        .is_err()
    );

    for table in DOMAIN_TABLES {
        let has_generation = matches!(table, TableId::Account | TableId::EdgeProjection);
        let generation = u64::from(has_generation);
        let body = domain_body(table, 1, vec![1])?;
        PersistentRecordValue::new(table, 1, 1, generation, None, Vec::new(), body.clone())?;
        assert!(
            PersistentRecordValue::new(table, 0, 1, generation, None, Vec::new(), body.clone())
                .is_err()
        );
        assert!(
            PersistentRecordValue::new(
                table,
                u16::MAX,
                1,
                generation,
                None,
                Vec::new(),
                body.clone(),
            )
            .is_err()
        );
        assert!(
            PersistentRecordValue::new(table, 1, 1, generation, Some(0), Vec::new(), body.clone(),)
                .is_err()
        );
        assert!(
            PersistentRecordValue::new(table, 1, 0, generation, None, Vec::new(), body.clone())
                .is_err()
        );
        if has_generation {
            assert!(
                PersistentRecordValue::new(table, 1, 1, 0, None, Vec::new(), body.clone()).is_err()
            );
        }
        assert!(
            validate_record_plaintext(table, &key_for(table)?, 2, &body).is_err(),
            "table {table:?} accepted schema two"
        );
    }

    // Nothing stands for a deleted account or for a channel that has ended.
    for table in [TableId::Account, TableId::Channel] {
        assert!(PersistentRecordValue::new(table, 2, 1, 1, None, Vec::new(), Vec::new()).is_err());
    }

    Ok(())
}

#[test]
fn a_sealed_row_opens_only_under_its_own_key() -> Result<(), Box<dyn Error>> {
    let binding = DatabaseBinding::new(
        NetworkId::from_bytes([1; 32]),
        ServerId::from_bytes([2; 16]),
        ServerIncarnation::from_bytes([3; 16]),
        DatabaseId::from_bytes([4; 16]),
    );
    let master = StorageMasterKey::from_bytes([5; 32]);
    let context = StorageSealContext::new(&master, binding, 1)?;
    let key = StoredKey::new(b"account-key".to_vec())?;
    let sealed = context.seal(TableId::Account, 1, [6; 24], &key, b"record")?;
    let encoded = sealed.encode()?;
    let decoded = agenc_relay_storage::SealedRecord::decode(&encoded)?;
    let wrong_key = StoredKey::new(b"other-key".to_vec())?;
    assert_eq!(
        decoded
            .open(&master, binding, TableId::Account, 1, 1, &wrong_key)
            .err(),
        Some(StorageError::AuthenticationFailed)
    );
    let opened = decoded.open(&master, binding, TableId::Account, 1, 1, &key)?;
    assert_eq!(opened.expose_for_storage_codec(), b"record");
    Ok(())
}

#[test]
fn a_batch_cannot_change_what_the_storage_keeps_for_itself() -> Result<(), Box<dyn Error>> {
    let accounting = StorageAccountingLimits {
        current_logical_database_bytes: 10_000,
        current_bulk_database_bytes: 0,
        current_backup_stream_bytes: 20_000,
        database_max_bytes: 1_073_741_824,
        backup_max_bytes: 2_147_483_648,
    };
    let head = StorageMutationHead {
        transaction_id: TransactionId::from_bytes([31; 16]),
        expected_storage_commit_sequence: 7,
        expected_state_generation: 9,
        advances_state: true,
    };
    let control = RecordMutation::put(
        TableId::StateMeta,
        StoredKey::new(b"control".to_vec())?,
        1,
        None,
        b"value".to_vec(),
    )?;
    assert_eq!(
        StorageMutationBatch::new(head, accounting, vec![control], Vec::new()).err(),
        Some(StorageError::InvalidEncoding)
    );
    Ok(())
}
