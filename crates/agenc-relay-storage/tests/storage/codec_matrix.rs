//! Exhaustive closed-union and hostile-input coverage for the storage codecs.

use std::error::Error;

use agenc_relay_crypto::{
    DatabaseBinding, LoginIndexKey, RollbackGuardRootKey, SigningKey, StorageDigest,
    StorageIntegrityContext, StorageMasterKey, derive_login_index, derive_storage_integrity_keys,
};
use agenc_relay_storage::history_records::HISTORY_COORDINATOR_RESULT_KIND;
use agenc_relay_storage::{
    BACKUP_FIXED_STREAM_BYTES, BackupHeader, BackupRecord, BackupStreamWriter, BackupTrustKey,
    DatabaseHeader, DatabaseHeaderTbs, ExistingRecord, INTEGRITY_CHECKPOINT_BYTES,
    IntegrityCheckpoint, IntegrityCheckpointTbs, IntegrityManifest, IntegrityManifestTbs,
    IntegrityRecordMutation, IntegrityRecordVersion, LoginIndexKeyState, LoginIndexStoredKey,
    LoginIndexValue, LoginIndexValueKind, MAX_NONCE_DRAWS, MAX_RANGE_READ_BYTES,
    MAX_SEALED_RECORD_BYTES, MIN_SEALED_RECORD_BYTES, NonceReservationState, NonceReservationTbs,
    ProtocolRecordBody, ReadPlan, RecordMutation, RecordReference, RollbackGuard, RollbackGuardTbs,
    SCHEMA_GENERATION, SealedRecord, StateMeta, StateMetaTbs, StorageAccountingLimits,
    StorageError, StorageMutationBatch, StorageMutationHead, StorageSealContext, StoredKey,
    TableId, backup_stream_bytes, logical_meta_charge, logical_record_charge,
    validate_record_plaintext, verify_backup,
};
use agenc_relay_types::{
    AccountRandomId, DatabaseId, NetworkId, NormalizedLogin, OpaqueCredentialId, RecoveryEpoch,
    ServerId, ServerIncarnation, TransactionId,
};

use crate::support::trusted_signer;

fn digest(byte: u8) -> StorageDigest {
    StorageDigest::from_bytes([byte; 32])
}

fn stored_key(text: &[u8]) -> Result<StoredKey, StorageError> {
    StoredKey::new(text.to_vec())
}

fn account_key(seed: u8) -> Vec<u8> {
    AccountRandomId::from_bytes([seed; 16])
        .to_text()
        .into_bytes()
}

fn domain_body(table: TableId, kind: u16, byte: u8) -> Result<Vec<u8>, StorageError> {
    if table == TableId::History {
        return crate::history_records::body(kind);
    }
    if table == TableId::RequestResult && kind == HISTORY_COORDINATOR_RESULT_KIND {
        return crate::history_records::result_body();
    }
    if kind == 1
        && matches!(
            table,
            TableId::Account | TableId::Session | TableId::Channel
        )
    {
        return crate::domain_records::live_body(table, byte);
    }
    if table == TableId::NicknameReservation && kind == 1 {
        return Ok(b"nickname".to_vec());
    }
    if table == TableId::ChannelName && kind == 1 {
        return crate::domain_records::channel_name_body(byte, "#channel");
    }
    if matches!(
        table,
        TableId::FederationPeer
            | TableId::FederationOrigin
            | TableId::RequestResult
            | TableId::EdgeOutbox
            | TableId::EdgeProjection
    ) {
        ProtocolRecordBody::new(table, kind, 1, vec![byte])?.encode()
    } else {
        Ok(vec![byte])
    }
}

fn assert_all_truncations_fail(
    bytes: &[u8],
    mut decode: impl FnMut(&[u8]) -> Result<(), StorageError>,
) {
    let mut prefix = Vec::with_capacity(bytes.len());
    for (length, byte) in bytes.iter().copied().enumerate() {
        assert!(decode(&prefix).is_err(), "accepted length {length}");
        prefix.push(byte);
    }
}

fn backup_boundary() -> Result<
    (
        BackupHeader,
        StorageMasterKey,
        RollbackGuardRootKey,
        SigningKey,
        DatabaseBinding,
    ),
    StorageError,
> {
    let network = NetworkId::from_bytes([201; 32]);
    let server = ServerId::from_bytes([202; 16]);
    let database = DatabaseId::from_bytes([203; 16]);
    let header = DatabaseHeader::new(
        DatabaseHeaderTbs::new(
            network,
            server,
            ServerIncarnation::from_bytes([204; 16]),
            database,
            1,
            SCHEMA_GENERATION,
            RecoveryEpoch::from_bytes([205; 16]),
        )?,
        digest(206),
    );
    let guard_root = RollbackGuardRootKey::from_bytes([207; 32]);
    let integrity_keys = derive_storage_integrity_keys(
        &guard_root,
        StorageIntegrityContext::new(network, server, database),
    )?;
    let state_meta_record_id = digest(208);
    let reservation_tbs = NonceReservationTbs {
        database_instance_id: database,
        nonces_reserved: 3,
        storage_commit_sequence: 0,
        database_header_hash: header.complete_hash()?,
        state_meta_record_id,
        previous_guard_hash: digest(0),
    };
    let reservation = NonceReservationState::authenticate(reservation_tbs, &integrity_keys)?;
    let guard = RollbackGuard::authenticate(
        RollbackGuardTbs::new(&header, &reservation)?,
        &integrity_keys,
    )?;
    let signing_key = SigningKey::from_seed(&[209; 64]);
    let backup_header = BackupHeader::new(
        header,
        reservation,
        guard,
        123,
        [210; 16],
        signing_key.public_key().fingerprint(),
    )?;
    let binding = DatabaseBinding::new(
        network,
        server,
        ServerIncarnation::from_bytes([204; 16]),
        database,
    );
    Ok((
        backup_header,
        StorageMasterKey::from_bytes([211; 32]),
        guard_root,
        signing_key,
        binding,
    ))
}

#[test]
fn backup_components_reject_each_envelope_order_trust_and_size_boundary()
-> Result<(), Box<dyn Error>> {
    let (header, master_key, guard_root, signing_key, binding) = backup_boundary()?;
    assert_eq!(
        header.source_header().tbs().database_instance_id,
        DatabaseId::from_bytes([203; 16])
    );
    assert_eq!(header.source_nonce_reservation().tbs().nonces_reserved, 3);
    assert_eq!(
        header
            .source_rollback_guard()
            .tbs()
            .nonce_reservation_state_hash,
        header.source_nonce_reservation().complete_hash()?
    );
    assert_eq!(header.signing_key(), signing_key.public_key().fingerprint());

    let stored_key = StoredKey::new(account_key(1))?;
    let sealed = StorageSealContext::new(&master_key, binding, 1)?.seal(
        TableId::Account,
        1,
        [212; 24],
        &stored_key,
        b"backup-record",
    )?;
    let sealed_bytes = sealed.encode()?;
    assert!(
        BackupRecord::new(
            TableId::Account,
            StoredKey::new(stored_key.as_bytes().to_vec())?,
            0,
            sealed_bytes.clone(),
        )
        .is_err()
    );
    assert!(
        BackupRecord::new(
            TableId::Channel,
            StoredKey::new(stored_key.as_bytes().to_vec())?,
            1,
            sealed_bytes.clone(),
        )
        .is_err()
    );
    assert!(
        BackupRecord::new(
            TableId::Account,
            StoredKey::new(stored_key.as_bytes().to_vec())?,
            2,
            sealed_bytes.clone(),
        )
        .is_err()
    );
    let record = BackupRecord::new(
        TableId::Account,
        StoredKey::new(stored_key.as_bytes().to_vec())?,
        1,
        sealed_bytes,
    )?;
    assert_eq!(record.table(), TableId::Account);
    assert_eq!(record.stored_key().as_bytes(), stored_key.as_bytes());
    assert_eq!(record.record_schema(), 1);
    assert_eq!(
        SealedRecord::decode(record.sealed_record())?.encode()?,
        sealed.encode()?
    );
    let encoded_record = record.encode()?;
    let decoded_record = BackupRecord::decode(&encoded_record)?;
    assert_eq!(decoded_record.encode()?, encoded_record);
    let mut trailing = encoded_record.clone();
    trailing.push(0);
    assert!(BackupRecord::decode(&trailing).is_err());

    assert!(BackupStreamWriter::start(Vec::new(), &header, BACKUP_FIXED_STREAM_BYTES - 1).is_err());
    let mut ordered = BackupStreamWriter::start(Vec::new(), &header, 1_073_741_824)?;
    ordered.write_record(&record)?;
    assert!(ordered.write_record(&record).is_err());

    let wrong_signing_key = SigningKey::from_seed(&[213; 64]);
    assert!(
        BackupStreamWriter::start(Vec::new(), &header, 1_073_741_824)?
            .finish(&wrong_signing_key)
            .is_err()
    );
    let mut too_small = BackupStreamWriter::start(Vec::new(), &header, BACKUP_FIXED_STREAM_BYTES)?;
    assert!(too_small.write_record(&record).is_err());

    let (stream, receipt) =
        BackupStreamWriter::start(Vec::new(), &header, 1_073_741_824)?.finish(&signing_key)?;
    assert_eq!(receipt.record_count, 0);
    assert_eq!(receipt.stream_bytes, BACKUP_FIXED_STREAM_BYTES);
    let trust = trusted_signer(&signing_key)?;
    assert!(BackupTrustKey::new(header.signing_key(), 5, 5).is_err());
    assert!(verify_backup(stream.as_slice(), &master_key, &guard_root, &[], u64::MAX).is_err());
    assert!(
        verify_backup(
            stream.as_slice(),
            &master_key,
            &guard_root,
            &[trust, trust],
            u64::MAX,
        )
        .is_err()
    );
    let excessive_trust = vec![trust; 1_025];
    assert!(
        verify_backup(
            stream.as_slice(),
            &master_key,
            &guard_root,
            &excessive_trust,
            u64::MAX,
        )
        .is_err()
    );
    assert!(
        verify_backup(
            [0_u8; 21].as_slice(),
            &master_key,
            &guard_root,
            &[trust],
            u64::MAX
        )
        .is_err()
    );
    assert!(
        verify_backup(
            stream.as_slice(),
            &master_key,
            &guard_root,
            &[trusted_signer(&wrong_signing_key)?],
            u64::MAX,
        )
        .is_err()
    );

    assert!(backup_stream_bytes([(&stored_key, MIN_SEALED_RECORD_BYTES - 1)]).is_err());
    assert!(backup_stream_bytes([(&stored_key, MAX_SEALED_RECORD_BYTES)]).is_ok());
    Ok(())
}

#[test]
fn schema_registry_and_charge_boundaries_are_closed() -> Result<(), Box<dyn Error>> {
    for (number, table) in (0_u16..).zip(TableId::ALL) {
        assert_eq!(TableId::from_u16(number)?, table);
        assert_eq!(table.as_u16(), number);
        assert_eq!(
            table.is_integrity_tracked(),
            matches!(number, 1..=11 | 15..=25)
        );
        assert_eq!(table.is_bulk(), matches!(number, 26..=28));
    }
    assert_eq!(TableId::ALL.len(), 29);
    assert_eq!(TableId::from_u16(29), Err(StorageError::UnsupportedVersion));
    assert!(StoredKey::new(Vec::new()).is_err());
    assert!(StoredKey::new(vec![0; 4_097]).is_err());
    assert!(StoredKey::new(vec![0; 4_096]).is_ok());

    assert!(logical_record_charge(0, MIN_SEALED_RECORD_BYTES).is_err());
    assert!(logical_record_charge(4_097, MIN_SEALED_RECORD_BYTES).is_err());
    assert!(logical_record_charge(1, MIN_SEALED_RECORD_BYTES - 1).is_err());
    assert!(logical_record_charge(1, MAX_SEALED_RECORD_BYTES + 1).is_err());
    assert!(logical_record_charge(4_096, MAX_SEALED_RECORD_BYTES).is_ok());
    assert!(logical_meta_charge(0, 1).is_err());
    assert!(logical_meta_charge(1, 0).is_err());
    assert_eq!(logical_meta_charge(1, 1)?, 10);
    Ok(())
}

#[test]
fn sealed_record_codec_rejects_every_binding_and_envelope_mismatch() -> Result<(), Box<dyn Error>> {
    let network = NetworkId::from_bytes([1; 32]);
    let binding = DatabaseBinding::new(
        network,
        agenc_relay_types::ServerId::from_bytes([2; 16]),
        agenc_relay_types::ServerIncarnation::from_bytes([3; 16]),
        DatabaseId::from_bytes([4; 16]),
    );
    let master = StorageMasterKey::from_bytes([5; 32]);
    let context = StorageSealContext::new(&master, binding, 1)?;
    let key = stored_key(b"account")?;
    let sealed = context.seal(TableId::Account, 1, [6; 24], &key, b"logical-value")?;
    let encoded = sealed.encode()?;
    assert_all_truncations_fail(&encoded, |candidate| {
        SealedRecord::decode(candidate).map(|_| ())
    });
    assert_eq!(SealedRecord::decode(&encoded)?.encode()?, encoded);

    assert!(
        sealed
            .open(&master, binding, TableId::Channel, 1, 1, &key)
            .is_err()
    );
    assert!(
        sealed
            .open(&master, binding, TableId::Account, 2, 1, &key)
            .is_err()
    );
    assert!(
        sealed
            .open(&master, binding, TableId::Account, 1, 2, &key)
            .is_err()
    );
    assert!(
        sealed
            .open(
                &StorageMasterKey::from_bytes([9; 32]),
                binding,
                TableId::Account,
                1,
                1,
                &key,
            )
            .is_err()
    );
    assert!(
        sealed
            .open(
                &master,
                DatabaseBinding::new(
                    network,
                    agenc_relay_types::ServerId::from_bytes([2; 16]),
                    agenc_relay_types::ServerIncarnation::from_bytes([3; 16]),
                    DatabaseId::from_bytes([99; 16]),
                ),
                TableId::Account,
                1,
                1,
                &key,
            )
            .is_err()
    );
    assert!(
        sealed
            .open(
                &master,
                binding,
                TableId::Account,
                1,
                1,
                &stored_key(b"other")?,
            )
            .is_err()
    );

    for offset in [0, 2, 4, 8, 31, encoded.len() - 1] {
        let mut corrupted = encoded.clone();
        let byte = corrupted
            .get_mut(offset)
            .ok_or(StorageError::InvalidEncoding)?;
        *byte ^= 0x80;
        if let Ok(candidate) = SealedRecord::decode(&corrupted) {
            assert!(
                candidate
                    .open(&master, binding, TableId::Account, 1, 1, &key)
                    .is_err()
            );
        }
    }
    Ok(())
}

#[test]
fn login_index_codecs_cover_all_arms_and_transition_failures() -> Result<(), Box<dyn Error>> {
    let network = NetworkId::from_bytes([10; 32]);
    let previous_key = LoginIndexKey::from_bytes([11; 32]);
    let current_key = LoginIndexKey::from_bytes([12; 32]);
    let login = NormalizedLogin::prepare("matrix-user")?;
    let digest = derive_login_index(&current_key, network, &login)?;
    let stored = LoginIndexStoredKey::new(2, digest)?;
    let encoded_key = stored.encode()?;
    assert_eq!(
        LoginIndexStoredKey::decode(encoded_key.as_bytes())?.generation(),
        2
    );
    let short_key = encoded_key
        .as_bytes()
        .get(..35)
        .ok_or(StorageError::InvalidEncoding)?;
    assert!(LoginIndexStoredKey::decode(short_key).is_err());
    assert!(
        LoginIndexStoredKey::new(0, derive_login_index(&current_key, network, &login)?).is_err()
    );

    let account = AccountRandomId::from_bytes([13; 16]).to_account_id();
    let values = [
        LoginIndexValue::new(
            &stored,
            LoginIndexValueKind::Live {
                account_id: account,
                opaque_credential_id: OpaqueCredentialId::from_bytes([14; 32]),
            },
        )?,
        LoginIndexValue::new(
            &stored,
            LoginIndexValueKind::Deleted {
                expires_at: u64::MAX,
            },
        )?,
    ];
    for value in values {
        let encoded = value.encode()?;
        assert_eq!(LoginIndexValue::decode(&encoded, &stored)?.generation(), 2);
        assert_all_truncations_fail(&encoded, |candidate| {
            LoginIndexValue::decode(candidate, &stored).map(|_| ())
        });
        let wrong =
            LoginIndexStoredKey::new(1, derive_login_index(&previous_key, network, &login)?)?;
        assert!(LoginIndexValue::decode(&encoded, &wrong).is_err());
    }
    assert!(LoginIndexValue::new(&stored, LoginIndexValueKind::Deleted { expires_at: 0 }).is_err());

    let stable = LoginIndexKeyState::stable(1, previous_key.key_id(network))?;
    assert_eq!(stable.previous(), None);
    assert!(stable.decrement_previous().is_err());
    assert!(stable.finish().is_err());
    assert!(
        stable
            .validate_configured_keys(network, &previous_key, None)
            .is_ok()
    );
    assert!(
        stable
            .validate_configured_keys(network, &current_key, None)
            .is_err()
    );
    let stable_bytes = stable.encode()?;
    assert_all_truncations_fail(&stable_bytes, |candidate| {
        LoginIndexKeyState::decode(candidate).map(|_| ())
    });

    let transition = LoginIndexKeyState::transition(
        1,
        previous_key.key_id(network),
        current_key.key_id(network),
        1,
    )?;
    assert_eq!(transition.previous(), Some((1, 1)));
    assert!(
        transition
            .validate_configured_keys(network, &current_key, Some(&previous_key))
            .is_ok()
    );
    assert!(
        transition
            .validate_configured_keys(network, &current_key, None)
            .is_err()
    );
    assert!(transition.finish().is_err());
    assert!(transition.decrement_previous()?.finish().is_ok());
    assert!(LoginIndexKeyState::stable(0, previous_key.key_id(network)).is_err());
    assert!(
        LoginIndexKeyState::transition(
            1,
            previous_key.key_id(network),
            previous_key.key_id(network),
            1,
        )
        .is_err()
    );
    Ok(())
}

#[test]
fn integrity_codecs_cover_insert_delete_replace_and_checkpoint_failures()
-> Result<(), Box<dyn Error>> {
    let key_a = stored_key(b"a")?;
    let key_b = stored_key(b"b")?;
    let insert = IntegrityRecordMutation::new(
        TableId::Account,
        stored_key(key_a.as_bytes())?,
        IntegrityRecordVersion::Absent,
        IntegrityRecordVersion::Present {
            record_schema: 1,
            sealed_record_id: digest(20),
        },
    )?;
    let delete = IntegrityRecordMutation::new(
        TableId::Channel,
        stored_key(key_b.as_bytes())?,
        IntegrityRecordVersion::Present {
            record_schema: 1,
            sealed_record_id: digest(21),
        },
        IntegrityRecordVersion::Absent,
    )?;
    assert!(
        IntegrityRecordMutation::new(
            TableId::StateMeta,
            stored_key(b"control")?,
            IntegrityRecordVersion::Absent,
            IntegrityRecordVersion::Present {
                record_schema: 1,
                sealed_record_id: digest(22),
            },
        )
        .is_err()
    );
    assert!(
        IntegrityRecordMutation::new(
            TableId::Account,
            stored_key(b"same")?,
            IntegrityRecordVersion::Absent,
            IntegrityRecordVersion::Absent,
        )
        .is_err()
    );
    let manifest = IntegrityManifest::new(IntegrityManifestTbs::new(
        DatabaseId::from_bytes([23; 16]),
        1,
        1,
        0,
        1,
        digest(24),
        vec![delete, insert],
    )?)?;
    let encoded = manifest.encode()?;
    assert_eq!(
        IntegrityManifest::decode(&encoded)?.manifest_hash(),
        manifest.manifest_hash()
    );
    assert_all_truncations_fail(&encoded, |candidate| {
        IntegrityManifest::decode(candidate).map(|_| ())
    });
    for offset in [0, 2, 20, encoded.len() - 1] {
        let mut corrupted = encoded.clone();
        let byte = corrupted
            .get_mut(offset)
            .ok_or(StorageError::InvalidEncoding)?;
        *byte ^= 1;
        assert!(IntegrityManifest::decode(&corrupted).is_err());
    }
    assert!(
        IntegrityManifestTbs::new(
            DatabaseId::from_bytes([23; 16]),
            0,
            1,
            0,
            0,
            digest(0),
            vec![IntegrityRecordMutation::new(
                TableId::Account,
                stored_key(b"x")?,
                IntegrityRecordVersion::Absent,
                IntegrityRecordVersion::Present {
                    record_schema: 1,
                    sealed_record_id: digest(1),
                },
            )?],
        )
        .is_err()
    );

    let checkpoint = IntegrityCheckpoint::new(IntegrityCheckpointTbs {
        database_instance_id: DatabaseId::from_bytes([25; 16]),
        cut_storage_commit_sequence: 2,
        cut_manifest_sequence: 2,
        cut_state_generation: 2,
        cut_manifest_hash: digest(26),
        tracked_record_count: 2,
        tracked_state_digest: digest(27),
        previous_checkpoint_hash: digest(28),
        installation_storage_commit_sequence: 3,
        installation_manifest_sequence: 2,
    })?;
    let checkpoint_bytes = checkpoint.encode()?;
    assert_eq!(checkpoint_bytes.len(), INTEGRITY_CHECKPOINT_BYTES);
    assert_eq!(
        IntegrityCheckpoint::decode(&checkpoint_bytes)?.checkpoint_hash(),
        checkpoint.checkpoint_hash()
    );
    assert_all_truncations_fail(&checkpoint_bytes, |candidate| {
        IntegrityCheckpoint::decode(candidate).map(|_| ())
    });
    let mut corrupted = checkpoint_bytes;
    let last = corrupted.len() - 1;
    let byte = corrupted
        .get_mut(last)
        .ok_or(StorageError::InvalidEncoding)?;
    *byte ^= 1;
    assert!(IntegrityCheckpoint::decode(&corrupted).is_err());

    Ok(())
}

#[test]
fn state_meta_rejects_a_later_checkpoint_and_authenticator_corruption() -> Result<(), Box<dyn Error>>
{
    let network = NetworkId::from_bytes([60; 32]);
    let database = DatabaseId::from_bytes([61; 16]);
    let keys = derive_storage_integrity_keys(
        &RollbackGuardRootKey::from_bytes([62; 32]),
        StorageIntegrityContext::new(
            network,
            agenc_relay_types::ServerId::from_bytes([63; 16]),
            database,
        ),
    )?;
    let header_hash = digest(64);
    let state = StateMeta::authenticate(
        StateMetaTbs {
            storage_commit_sequence: 1,
            manifest_sequence: 1,
            state_generation: 1,
            logical_database_bytes: 1_024,
            bulk_database_bytes: 512,
            backup_stream_bytes: 2_048,
            checkpoint_manifest_sequence: 0,
            latest_manifest_hash: digest(65),
            checkpoint_hash: digest(66),
        },
        header_hash,
        &keys,
    )?;
    let encoded = state.encode()?;
    assert!(StateMeta::decode_and_verify(&encoded, header_hash, &keys).is_ok());
    assert_all_truncations_fail(&encoded, |candidate| {
        StateMeta::decode_and_verify(candidate, header_hash, &keys).map(|_| ())
    });
    let mut wrong_version = encoded.clone();
    wrong_version
        .get_mut(..2)
        .ok_or(StorageError::InvalidEncoding)?
        .copy_from_slice(&2_u16.to_be_bytes());
    assert_eq!(
        StateMeta::decode_and_verify(&wrong_version, header_hash, &keys).map(|_| ()),
        Err(StorageError::UnsupportedVersion),
    );
    let mut corrupted = encoded;
    let last = corrupted.len() - 1;
    let byte = corrupted
        .get_mut(last)
        .ok_or(StorageError::InvalidEncoding)?;
    *byte ^= 1;
    assert!(StateMeta::decode_and_verify(&corrupted, header_hash, &keys).is_err());
    assert!(
        StateMeta::authenticate(
            StateMetaTbs {
                checkpoint_manifest_sequence: 2,
                ..*state.tbs()
            },
            header_hash,
            &keys,
        )
        .is_err()
    );
    Ok(())
}

#[test]
fn the_header_the_control_record_and_the_guard_refuse_foreign_bytes() -> Result<(), Box<dyn Error>>
{
    let network = NetworkId::from_bytes([80; 32]);
    let server = ServerId::from_bytes([81; 16]);
    let database = DatabaseId::from_bytes([82; 16]);
    let header_tbs = DatabaseHeaderTbs::new(
        network,
        server,
        ServerIncarnation::from_bytes([83; 16]),
        database,
        1,
        SCHEMA_GENERATION,
        RecoveryEpoch::from_bytes([84; 16]),
    )?;
    assert!(
        DatabaseHeaderTbs::new(
            network,
            server,
            ServerIncarnation::from_bytes([83; 16]),
            database,
            0,
            SCHEMA_GENERATION,
            RecoveryEpoch::from_bytes([84; 16]),
        )
        .is_err()
    );
    assert!(
        DatabaseHeaderTbs::new(
            network,
            server,
            ServerIncarnation::from_bytes([83; 16]),
            database,
            1,
            SCHEMA_GENERATION + 1,
            RecoveryEpoch::from_bytes([84; 16]),
        )
        .is_err()
    );
    let header = DatabaseHeader::new(header_tbs, digest(85));
    let header_bytes = header.encode()?;
    assert_eq!(DatabaseHeader::decode(&header_bytes)?, header);
    assert_all_truncations_fail(&header_bytes, |candidate| {
        DatabaseHeader::decode(candidate).map(|_| ())
    });
    for offset in [0, 15, 16, 17] {
        let mut corrupted = header_bytes.clone();
        let byte = corrupted
            .get_mut(offset)
            .ok_or(StorageError::InvalidEncoding)?;
        *byte ^= 1;
        assert!(DatabaseHeader::decode(&corrupted).is_err());
    }

    let root = RollbackGuardRootKey::from_bytes([86; 32]);
    let keys = derive_storage_integrity_keys(
        &root,
        StorageIntegrityContext::new(network, server, database),
    )?;
    let reservation_tbs = NonceReservationTbs {
        database_instance_id: database,
        nonces_reserved: MAX_NONCE_DRAWS,
        storage_commit_sequence: 0,
        database_header_hash: header.complete_hash()?,
        state_meta_record_id: digest(87),
        previous_guard_hash: digest(0),
    };
    let too_many = NonceReservationTbs {
        nonces_reserved: MAX_NONCE_DRAWS + 1,
        ..reservation_tbs
    };
    assert_eq!(
        NonceReservationState::authenticate(too_many, &keys).map(|_| ()),
        Err(StorageError::LimitExceeded)
    );
    let reservation = NonceReservationState::authenticate(reservation_tbs, &keys)?;
    let reservation_bytes = reservation.encode()?;
    assert!(NonceReservationState::decode_and_verify(&reservation_bytes, &keys).is_ok());
    assert_all_truncations_fail(&reservation_bytes, |candidate| {
        NonceReservationState::decode_and_verify(candidate, &keys).map(|_| ())
    });
    let mut bad_reservation = reservation_bytes;
    let last = bad_reservation.len() - 1;
    let byte = bad_reservation
        .get_mut(last)
        .ok_or(StorageError::InvalidEncoding)?;
    *byte ^= 1;
    assert!(NonceReservationState::decode_and_verify(&bad_reservation, &keys).is_err());

    let guard_tbs = RollbackGuardTbs::new(&header, &reservation)?;
    let guard = RollbackGuard::authenticate(guard_tbs, &keys)?;
    let guard_bytes = guard.encode()?;
    assert!(RollbackGuard::decode_and_verify(&guard_bytes, &keys).is_ok());
    assert_all_truncations_fail(&guard_bytes, |candidate| {
        RollbackGuard::decode_and_verify(candidate, &keys).map(|_| ())
    });
    let mut bad_guard = guard_bytes;
    let last = bad_guard.len() - 1;
    let byte = bad_guard
        .get_mut(last)
        .ok_or(StorageError::InvalidEncoding)?;
    *byte ^= 1;
    assert!(RollbackGuard::decode_and_verify(&bad_guard, &keys).is_err());
    for unusable in [
        RollbackGuardTbs {
            storage_key_generation: 0,
            ..guard_tbs
        },
        RollbackGuardTbs {
            schema_generation: SCHEMA_GENERATION + 1,
            ..guard_tbs
        },
    ] {
        assert!(RollbackGuard::authenticate(unusable, &keys).is_err());
    }
    Ok(())
}

#[test]
fn mutation_batches_recompute_every_bound_and_read_range() -> Result<(), Box<dyn Error>> {
    let existing = ExistingRecord::new(1, digest(70), MIN_SEALED_RECORD_BYTES)?;
    assert!(ExistingRecord::new(0, digest(70), MIN_SEALED_RECORD_BYTES).is_err());
    assert!(ExistingRecord::new(1, digest(70), MIN_SEALED_RECORD_BYTES - 1).is_err());
    let head = StorageMutationHead {
        transaction_id: TransactionId::from_bytes([71; 16]),
        expected_storage_commit_sequence: 3,
        expected_state_generation: 4,
        advances_state: true,
    };
    let accounting = StorageAccountingLimits {
        current_logical_database_bytes: 1_000_000,
        current_bulk_database_bytes: 0,
        current_backup_stream_bytes: 2_000_000,
        database_max_bytes: 10_000_000,
        backup_max_bytes: 20_000_000,
    };
    let insert = || {
        RecordMutation::put(
            TableId::Account,
            stored_key(b"insert")?,
            1,
            None,
            b"value".to_vec(),
        )
    };
    let replacement = || {
        RecordMutation::put(
            TableId::Channel,
            stored_key(b"replace")?,
            1,
            Some(existing),
            b"replacement".to_vec(),
        )
    };
    let deletion = || -> Result<RecordMutation, StorageError> {
        Ok(RecordMutation::delete(
            TableId::History,
            stored_key(b"delete")?,
            existing,
        ))
    };
    let accepted = StorageMutationBatch::new(
        head,
        accounting,
        vec![deletion()?, replacement()?, insert()?],
        Vec::new(),
    )?;
    assert_eq!(accepted.seal_count(), 4);
    assert_eq!(accepted.mutations().len(), 3);
    assert_eq!(accepted.resulting_state_generation(), 5);

    assert!(StorageMutationBatch::new(head, accounting, Vec::new(), Vec::new()).is_err());
    assert!(
        StorageMutationBatch::new(
            StorageMutationHead {
                expected_state_generation: u64::MAX,
                ..head
            },
            accounting,
            vec![insert()?],
            Vec::new(),
        )
        .is_err()
    );
    assert!(
        StorageMutationBatch::new(head, accounting, vec![insert()?, insert()?], Vec::new(),)
            .is_err()
    );
    assert!(
        StorageMutationBatch::new(
            head,
            accounting,
            vec![RecordMutation::put(
                TableId::StateMeta,
                stored_key(b"control")?,
                1,
                None,
                vec![1],
            )?],
            Vec::new(),
        )
        .is_err()
    );
    assert!(
        StorageMutationBatch::new(
            head,
            accounting,
            vec![RecordMutation::put(
                TableId::StorageConstruction,
                stored_key(b"construction")?,
                1,
                None,
                vec![1],
            )?],
            Vec::new(),
        )
        .is_err()
    );
    assert!(
        StorageMutationBatch::new(
            head,
            StorageAccountingLimits {
                current_logical_database_bytes: 0,
                current_bulk_database_bytes: 0,
                current_backup_stream_bytes: 0,
                ..accounting
            },
            vec![deletion()?],
            Vec::new(),
        )
        .is_err()
    );
    assert!(
        StorageMutationBatch::new(
            head,
            StorageAccountingLimits {
                database_max_bytes: 1,
                ..accounting
            },
            vec![insert()?],
            Vec::new(),
        )
        .is_err()
    );
    assert!(RecordMutation::put(TableId::Account, stored_key(b"zero")?, 0, None, vec![]).is_err());
    assert!(
        RecordMutation::put(
            TableId::Account,
            stored_key(b"schema")?,
            2,
            Some(existing),
            vec![],
        )
        .is_err()
    );

    let range = |start: &[u8], end: &[u8], limit, byte_limit| {
        ReadPlan::range(
            TableId::Account,
            stored_key(start)?,
            stored_key(end)?,
            limit,
            byte_limit,
        )
        .map(|_| ())
    };
    range(b"a", b"b", 1, 1)?;
    range(b"a", b"b", 4_096, MAX_RANGE_READ_BYTES)?;
    for refused in [
        range(b"b", b"a", 1, 1),
        range(b"a", b"a", 1, 1),
        range(b"a", b"b", 0, 1),
        range(b"a", b"b", 4_097, 1),
        range(b"a", b"b", 1, 0),
        range(b"a", b"b", 1, MAX_RANGE_READ_BYTES + 1),
    ] {
        assert_eq!(refused, Err(StorageError::LimitExceeded));
    }
    Ok(())
}

#[test]
fn mutation_batches_reject_each_independent_admission_boundary() -> Result<(), Box<dyn Error>> {
    let existing = ExistingRecord::new(1, digest(80), MIN_SEALED_RECORD_BYTES)?;
    assert_eq!(existing.record_schema(), 1);
    assert_eq!(existing.sealed_record_id(), digest(80));
    assert_eq!(
        usize::try_from(existing.sealed_record_bytes())?,
        MIN_SEALED_RECORD_BYTES
    );
    assert!(ExistingRecord::new(1, digest(80), MAX_SEALED_RECORD_BYTES + 1).is_err());

    let head = StorageMutationHead {
        transaction_id: TransactionId::from_bytes([81; 16]),
        expected_storage_commit_sequence: 3,
        expected_state_generation: 4,
        advances_state: true,
    };
    let accounting = StorageAccountingLimits {
        current_logical_database_bytes: 100_000_000,
        current_bulk_database_bytes: 0,
        current_backup_stream_bytes: 100_000_000,
        database_max_bytes: 1_000_000_000,
        backup_max_bytes: 1_000_000_000,
    };
    let insert = |table: TableId, key: Vec<u8>| {
        RecordMutation::put(table, StoredKey::new(key)?, 1, None, vec![1])
    };

    let excessive_mutations = (0..=agenc_relay_storage::MAX_TRACKED_MUTATIONS)
        .map(|index| insert(TableId::Account, index.to_be_bytes().to_vec()))
        .collect::<Result<Vec<_>, _>>()?;
    assert!(StorageMutationBatch::new(head, accounting, excessive_mutations, Vec::new()).is_err());
    assert!(
        StorageMutationBatch::new(
            head,
            accounting,
            vec![insert(TableId::KeyCheck, b"untracked".to_vec())?],
            Vec::new(),
        )
        .is_err()
    );
    assert!(
        StorageMutationBatch::new(
            head,
            StorageAccountingLimits {
                backup_max_bytes: 1,
                ..accounting
            },
            vec![insert(TableId::Account, b"backup-limit".to_vec())?],
            Vec::new(),
        )
        .is_err()
    );
    let maximum_plaintext = vec![0_u8; agenc_relay_crypto::MAX_STORAGE_PLAINTEXT_BYTES];
    assert!(
        StorageMutationBatch::new(
            head,
            accounting,
            vec![RecordMutation::put(
                TableId::Channel,
                stored_key(b"tracked-byte-limit")?,
                1,
                None,
                maximum_plaintext,
            )?],
            Vec::new(),
        )
        .is_err()
    );
    assert!(
        RecordMutation::put(
            TableId::Account,
            stored_key(b"plaintext-overflow")?,
            1,
            None,
            vec![0; agenc_relay_crypto::MAX_STORAGE_PLAINTEXT_BYTES + 1],
        )
        .is_err()
    );

    Ok(())
}

#[test]
fn domain_record_envelope_covers_every_union_and_length_boundary() -> Result<(), Box<dyn Error>> {
    let kinds = [
        (TableId::Account, 1),
        (TableId::OpaqueRecord, 1),
        (TableId::NicknameReservation, 1),
        (TableId::SpentInvite, 1),
        (TableId::Session, 1),
        (TableId::Channel, 1),
        (TableId::ChannelName, 1),
        (TableId::FederationPeer, 1),
        (TableId::FederationOrigin, 1),
        (TableId::RequestResult, 2),
        (TableId::EdgeOutbox, 1),
        (TableId::EdgeProjection, 2),
        (TableId::History, 2),
        (TableId::Audit, 2),
        (TableId::AuditCheckpoint, 1),
    ];
    for (table, maximum_kind) in kinds {
        for unknown in [0, maximum_kind + 1] {
            assert_eq!(
                agenc_relay_storage::PersistentRecordValue::new(
                    table,
                    unknown,
                    1,
                    1,
                    None,
                    Vec::new(),
                    vec![1],
                )
                .err(),
                Some(StorageError::InvalidEncoding),
                "{table:?} kind {unknown}"
            );
        }
        for kind in 1..=maximum_kind {
            let body = domain_body(table, kind, u8::try_from(kind)?)?;
            let value = agenc_relay_storage::PersistentRecordValue::new(
                table,
                kind,
                1,
                1,
                Some(100),
                Vec::new(),
                body,
            )?;
            let encoded = value.encode()?;
            let decoded = agenc_relay_storage::PersistentRecordValue::decode(table, &encoded)?;
            assert_eq!(decoded.table(), table);
            assert_eq!(decoded.record_kind(), kind);
            assert_eq!(decoded.revision(), 1);
            assert_eq!(decoded.generation(), 1);
            assert_eq!(decoded.expires_at(), Some(100));
            assert!(!decoded.body().is_empty());
        }
    }

    let canonical_account_key = account_key(1);
    let account = RecordReference::new(TableId::Account, stored_key(&canonical_account_key)?)?;
    let session = RecordReference::new(TableId::Session, stored_key(&[b's'; 16])?)?;
    assert_eq!(account.table(), TableId::Account);
    assert_eq!(account.key().as_bytes(), canonical_account_key);
    let ordered = agenc_relay_storage::PersistentRecordValue::new(
        TableId::Channel,
        1,
        1,
        0,
        None,
        vec![session, account],
        crate::domain_records::live_body(TableId::Channel, 1)?,
    )?;
    let ordered =
        agenc_relay_storage::PersistentRecordValue::decode(TableId::Channel, &ordered.encode()?)?;
    assert_eq!(
        ordered.references().first().map(RecordReference::table),
        Some(TableId::Account)
    );

    let base = agenc_relay_storage::PersistentRecordValue::new(
        TableId::Audit,
        1,
        1,
        0,
        None,
        Vec::new(),
        vec![1],
    )?
    .encode()?;
    let mut noncanonical_absent_expiry = base.clone();
    noncanonical_absent_expiry
        .get_mut(22..30)
        .ok_or("missing expiry bytes")?
        .copy_from_slice(&1_u64.to_be_bytes());
    assert!(
        agenc_relay_storage::PersistentRecordValue::decode(
            TableId::Audit,
            &noncanonical_absent_expiry,
        )
        .is_err()
    );
    let mut unknown_expiry_arm = base.clone();
    unknown_expiry_arm
        .get_mut(20..22)
        .ok_or("missing expiry discriminator")?
        .copy_from_slice(&2_u16.to_be_bytes());
    assert!(
        agenc_relay_storage::PersistentRecordValue::decode(TableId::Audit, &unknown_expiry_arm,)
            .is_err()
    );
    let mut excessive_reference_count = base;
    excessive_reference_count
        .get_mut(30..34)
        .ok_or("missing reference count")?
        .copy_from_slice(
            &u32::try_from(agenc_relay_storage::MAX_RECORD_REFERENCES + 1)?.to_be_bytes(),
        );
    assert!(
        agenc_relay_storage::PersistentRecordValue::decode(
            TableId::Audit,
            &excessive_reference_count,
        )
        .is_err()
    );
    let too_many_references = (0..=agenc_relay_storage::MAX_RECORD_REFERENCES)
        .map(|_| {
            let key = account_key(1);
            RecordReference::new(TableId::Account, stored_key(&key)?)
        })
        .collect::<Result<Vec<_>, StorageError>>()?;
    assert!(
        agenc_relay_storage::PersistentRecordValue::new(
            TableId::Audit,
            1,
            1,
            0,
            None,
            too_many_references,
            vec![1],
        )
        .is_err()
    );
    assert!(
        agenc_relay_storage::PersistentRecordValue::new(
            TableId::Audit,
            1,
            1,
            0,
            None,
            Vec::new(),
            vec![0; agenc_relay_storage::MAX_DOMAIN_RECORD_BODY_BYTES + 1],
        )
        .is_err()
    );
    assert!(
        agenc_relay_storage::PersistentRecordValue::new(
            TableId::FederationPeer,
            1,
            1,
            0,
            None,
            Vec::new(),
            vec![1],
        )
        .is_err()
    );
    assert_eq!(
        validate_record_plaintext(
            TableId::KeyCheck,
            &stored_key(agenc_relay_storage::KEY_CHECK_STORED_KEY)?,
            1,
            &[0; 32],
        ),
        Ok(())
    );
    assert!(
        validate_record_plaintext(
            TableId::KeyCheck,
            &stored_key(agenc_relay_storage::KEY_CHECK_STORED_KEY)?,
            1,
            &[0; 31],
        )
        .is_err()
    );
    assert!(
        validate_record_plaintext(
            TableId::StateMeta,
            &stored_key(agenc_relay_storage::STATE_META_STORED_KEY)?,
            1,
            &[0; agenc_relay_storage::STATE_META_BYTES - 1],
        )
        .is_err()
    );
    Ok(())
}
