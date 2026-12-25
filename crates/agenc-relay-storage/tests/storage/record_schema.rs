//! The closed table schemas, the domain-record envelope, and the mutation batch grammar.

use std::error::Error;

use agenc_relay_crypto::{DatabaseBinding, StorageMasterKey};
use agenc_relay_storage::{
    MAX_OPAQUE_KEY_BYTES, PersistentRecordValue, ProtocolRecordBody, RecordCodecKind,
    RecordMutation, RecordReference, StorageAccountingLimits, StorageError, StorageMutationBatch,
    StorageMutationHead, StorageSealContext, StoredKey, StoredKeyShape, TableId, table_schema,
    table_schemas, validate_record_plaintext,
};
use agenc_relay_types::{DatabaseId, NetworkId, ServerId, ServerIncarnation, TransactionId};

use crate::support::{DOMAIN_TABLES, account_key_bytes, domain_body, key_for};

#[test]
fn every_table_has_one_closed_schema_and_domain_codec_consumes_fully() -> Result<(), Box<dyn Error>>
{
    for (number, schema) in (0_u16..).zip(table_schemas()) {
        assert_eq!(schema.table().as_u16(), number);
        assert_eq!(
            schema.is_integrity_tracked(),
            schema.table().is_integrity_tracked()
        );
    }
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

/// The runtime defines what the rows of these tables hold.
#[test]
fn opaque_tables_take_any_body_under_any_short_key() -> Result<(), Box<dyn Error>> {
    for table in [
        TableId::Roster,
        TableId::Conversation,
        TableId::KeyPackage,
        TableId::ConversationState,
        TableId::ConversationData,
        TableId::OneTimeKeyPackage,
    ] {
        assert_eq!(table_schema(table).codec(), RecordCodecKind::Opaque);
        let shape = StoredKeyShape::Range {
            minimum: 1,
            maximum: MAX_OPAQUE_KEY_BYTES,
        };
        assert_eq!(table_schema(table).key_shape(), shape);
        let key = StoredKey::new(vec![0xFF; MAX_OPAQUE_KEY_BYTES])?;
        for body in [&[][..], &[0], &[0xFF; 1_000]] {
            validate_record_plaintext(table, &key, 1, body)?;
            assert_eq!(
                validate_record_plaintext(table, &key, 2, body),
                Err(StorageError::UnsupportedVersion)
            );
        }
        let longer = StoredKey::new(vec![0xFF; MAX_OPAQUE_KEY_BYTES + 1])?;
        assert_eq!(
            validate_record_plaintext(table, &longer, 1, &[]),
            Err(StorageError::InvalidEncoding)
        );
    }
    Ok(())
}

#[test]
fn protocol_bodies_are_profile_table_and_arm_bound() -> Result<(), Box<dyn Error>> {
    let body = ProtocolRecordBody::new(TableId::FederationPeer, 1, 1, vec![7, 8, 9])?;
    let encoded = body.encode()?;
    let decoded = ProtocolRecordBody::decode(TableId::FederationPeer, 1, &encoded)?;
    assert_eq!(decoded.table(), TableId::FederationPeer);
    assert_eq!(decoded.record_kind(), 1);
    assert_eq!(decoded.profile_version(), 1);
    assert_eq!(decoded.canonical_object(), [7, 8, 9]);

    assert!(ProtocolRecordBody::new(TableId::Account, 1, 1, vec![1]).is_err());
    assert!(ProtocolRecordBody::new(TableId::FederationPeer, 1, 2, vec![1]).is_err());
    assert!(ProtocolRecordBody::new(TableId::FederationPeer, 1, 1, Vec::new()).is_err());
    assert!(ProtocolRecordBody::decode(TableId::FederationOrigin, 1, &encoded).is_err());
    assert!(ProtocolRecordBody::decode(TableId::FederationPeer, 2, &encoded).is_err());

    let mut unsupported_version = encoded.clone();
    unsupported_version
        .get_mut(..2)
        .ok_or("missing protocol body version")?
        .copy_from_slice(&2_u16.to_be_bytes());
    assert!(ProtocolRecordBody::decode(TableId::FederationPeer, 1, &unsupported_version).is_err());
    let mut trailing = encoded;
    trailing.push(0);
    assert!(ProtocolRecordBody::decode(TableId::FederationPeer, 1, &trailing).is_err());

    Ok(())
}

#[test]
fn persistent_record_schema_rejects_every_key_kind_and_counter_mismatch()
-> Result<(), Box<dyn Error>> {
    for schema in table_schemas() {
        match schema.key_shape() {
            StoredKeyShape::Fixed(expected) => {
                schema.validate_key(expected)?;
                let mut changed = expected.to_vec();
                changed.push(0);
                assert!(schema.validate_key(&changed).is_err());
            }
            StoredKeyShape::Exact(length) => {
                let valid = if matches!(schema.table(), TableId::Account | TableId::OpaqueRecord) {
                    account_key_bytes(1)
                } else {
                    vec![1; length]
                };
                schema.validate_key(&valid)?;
                assert!(
                    schema
                        .validate_key(&vec![1; length.saturating_sub(1)])
                        .is_err()
                );
                assert!(schema.validate_key(&vec![1; length + 1]).is_err());
            }
            StoredKeyShape::Range { minimum, maximum } => {
                schema.validate_key(&vec![1; minimum])?;
                schema.validate_key(&vec![1; maximum])?;
                assert!(schema.validate_key(&vec![1; minimum - 1]).is_err());
                if maximum < agenc_relay_storage::MAX_STORED_KEY_BYTES {
                    assert!(schema.validate_key(&vec![1; maximum + 1]).is_err());
                }
            }
        }
    }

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
fn sealed_record_rejects_wrong_stored_key() -> Result<(), Box<dyn Error>> {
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
fn mutation_batch_rejects_control_rows() -> Result<(), Box<dyn Error>> {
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
