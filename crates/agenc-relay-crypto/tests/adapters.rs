#![forbid(unsafe_code)]

//! What opens a sealed row, and which hashes differ.

use std::collections::BTreeSet;

use agenc_relay_crypto::{
    BackupStreamHasher, CryptoError, DatabaseBinding, LoginIndexKey, MAX_STORAGE_CIPHERTEXT_BYTES,
    MAX_STORAGE_PLAINTEXT_BYTES, OpaqueFakeCredentialKey, RollbackGuardRootKey,
    SealedStorageRecord, StorageDigest, StorageIntegrityContext, StorageMasterKey, StorageNonce,
    StorageTable, TrackedStateHasher, authenticate_nonce_reservation, authenticate_rollback_guard,
    authenticate_state_meta, database_header_hash, database_key_check, derive_fake_credential_id,
    derive_login_index, derive_storage_index, derive_storage_integrity_keys,
    derive_storage_record_key, integrity_checkpoint_hash, integrity_manifest_hash,
    nonce_reservation_hash, open_storage_record, seal_storage_record, sealed_record_id,
    storage_operation_id, tracked_record_commitment,
};
use agenc_relay_types::{DatabaseId, NetworkId, NormalizedLogin, ServerId, ServerIncarnation};
use sha2::{Digest as _, Sha256};

fn database_binding(seed: u8) -> DatabaseBinding {
    DatabaseBinding::new(
        NetworkId::from_bytes([seed; 32]),
        ServerId::from_bytes([seed.wrapping_add(1); 16]),
        ServerIncarnation::from_bytes([seed.wrapping_add(2); 16]),
        DatabaseId::from_bytes([seed.wrapping_add(3); 16]),
    )
}

#[test]
fn a_row_opens_only_as_it_was_sealed() -> Result<(), Box<dyn core::error::Error>> {
    assert_eq!(StorageTable::new(29), Err(CryptoError::InvalidEncoding));
    let table = StorageTable::new(3)?;
    let master = StorageMasterKey::from_bytes([7_u8; 32]);
    let binding = database_binding(1);
    assert_eq!(
        derive_storage_record_key(&master, binding, table, 0).err(),
        Some(CryptoError::InvalidEncoding)
    );
    assert_eq!(
        derive_storage_index(&master, binding, table, 0, b"key").err(),
        Some(CryptoError::InvalidEncoding)
    );
    assert_eq!(
        derive_storage_index(&master, binding, table, 1, &vec![0_u8; 4_097]).err(),
        Some(CryptoError::LimitExceeded)
    );
    assert_eq!(
        SealedStorageRecord::from_bytes(vec![0_u8; 15]).err(),
        Some(CryptoError::InvalidEncoding)
    );
    let index = derive_storage_index(&master, binding, table, 1, b"semantic")?;
    let changed_index = derive_storage_index(&master, binding, table, 1, b"semantic-2")?;
    assert_ne!(
        index.expose_for_storage_key(),
        changed_index.expose_for_storage_key()
    );
    let key = derive_storage_record_key(&master, binding, table, 1)?;
    let nonce_bytes = [9_u8; 24];
    let sealed = seal_storage_record(
        &key,
        StorageNonce::from_reserved_bytes(nonce_bytes),
        1,
        b"record-key",
        b"secret value",
    )?;
    assert_eq!(
        seal_storage_record(
            &key,
            StorageNonce::from_reserved_bytes(nonce_bytes),
            0,
            b"record-key",
            b"secret value",
        )
        .err(),
        Some(CryptoError::InvalidEncoding)
    );
    assert_eq!(
        seal_storage_record(
            &key,
            StorageNonce::from_reserved_bytes(nonce_bytes),
            1,
            &vec![0_u8; 4_097],
            b"secret value",
        )
        .err(),
        Some(CryptoError::InvalidEncoding)
    );
    let nonce = StorageNonce::from_reserved_bytes(nonce_bytes);
    let opened = open_storage_record(&key, &nonce, 1, b"record-key", &sealed)?;
    assert_eq!(opened.expose_for_storage_codec(), b"secret value");
    assert_eq!(
        open_storage_record(&key, &nonce, 2, b"record-key", &sealed).err(),
        Some(CryptoError::AuthenticationFailed)
    );
    assert_eq!(
        open_storage_record(&key, &nonce, 1, b"different-key", &sealed).err(),
        Some(CryptoError::AuthenticationFailed)
    );
    assert_eq!(
        open_storage_record(
            &key,
            &StorageNonce::from_reserved_bytes([8_u8; 24]),
            1,
            b"record-key",
            &sealed,
        )
        .err(),
        Some(CryptoError::AuthenticationFailed)
    );
    let other_master = StorageMasterKey::from_bytes([6_u8; 32]);
    for other_key in [
        derive_storage_record_key(&other_master, binding, table, 1)?,
        derive_storage_record_key(&master, database_binding(2), table, 1)?,
        derive_storage_record_key(&master, binding, StorageTable::new(4)?, 1)?,
        derive_storage_record_key(&master, binding, table, 2)?,
    ] {
        assert_eq!(
            open_storage_record(&other_key, &nonce, 1, b"record-key", &sealed).err(),
            Some(CryptoError::AuthenticationFailed)
        );
    }
    let mut tampered = sealed.as_bytes().to_vec();
    let tag_byte = tampered.last_mut().ok_or("storage ciphertext is empty")?;
    *tag_byte ^= 1;
    let tampered = SealedStorageRecord::from_bytes(tampered)?;
    assert_eq!(
        open_storage_record(&key, &nonce, 1, b"record-key", &tampered).err(),
        Some(CryptoError::AuthenticationFailed)
    );
    let truncated_bytes = sealed
        .as_bytes()
        .get(..16)
        .ok_or("storage ciphertext is shorter than its tag")?;
    let truncated = SealedStorageRecord::from_bytes(truncated_bytes.to_vec())?;
    assert_eq!(
        open_storage_record(&key, &nonce, 1, b"record-key", &truncated).err(),
        Some(CryptoError::AuthenticationFailed)
    );
    Ok(())
}

#[test]
fn a_row_may_have_the_longest_content_but_no_longer_one() -> Result<(), Box<dyn core::error::Error>>
{
    assert_eq!(
        SealedStorageRecord::from_bytes(vec![0_u8; MAX_STORAGE_CIPHERTEXT_BYTES + 1]).err(),
        Some(CryptoError::InvalidEncoding)
    );
    let table = StorageTable::new(3)?;
    let master = StorageMasterKey::from_bytes([7_u8; 32]);
    let key = derive_storage_record_key(&master, database_binding(1), table, 1)?;
    let plaintext = vec![0x5a_u8; MAX_STORAGE_PLAINTEXT_BYTES];
    let sealed = seal_storage_record(
        &key,
        StorageNonce::from_reserved_bytes([9_u8; 24]),
        1,
        b"record-key",
        &plaintext,
    )?;
    assert_eq!(sealed.as_bytes().len(), MAX_STORAGE_CIPHERTEXT_BYTES);
    let opened = open_storage_record(
        &key,
        &StorageNonce::from_reserved_bytes([9_u8; 24]),
        1,
        b"record-key",
        &sealed,
    )?;
    assert_eq!(opened.expose_for_storage_codec(), plaintext.as_slice());
    Ok(())
}

#[test]
fn a_login_has_another_index_in_another_network_and_another_credential_id()
-> Result<(), Box<dyn core::error::Error>> {
    let login = NormalizedLogin::prepare("alice")?;
    let login_digest = derive_login_index(
        &LoginIndexKey::from_bytes([1_u8; 32]),
        NetworkId::from_bytes([2_u8; 32]),
        &login,
    )?;
    let other_network = derive_login_index(
        &LoginIndexKey::from_bytes([1_u8; 32]),
        NetworkId::from_bytes([3_u8; 32]),
        &login,
    )?;
    let fake = derive_fake_credential_id(
        &OpaqueFakeCredentialKey::from_bytes([1_u8; 32]),
        NetworkId::from_bytes([2_u8; 32]),
        &login,
    )?;
    assert_ne!(
        login_digest.expose_for_storage_key(),
        other_network.expose_for_storage_key()
    );
    assert_ne!(
        login_digest.expose_for_storage_key(),
        fake.expose_for_account_service()
    );
    Ok(())
}

/// So nothing that the relay stores can stand in for something of another kind.
#[test]
fn the_same_bytes_have_another_hash_as_each_kind_of_object() -> Result<(), CryptoError> {
    let bytes = b"the same bytes";
    let keys = derive_storage_integrity_keys(
        &RollbackGuardRootKey::from_bytes([1; 32]),
        StorageIntegrityContext::new(
            NetworkId::from_bytes([2; 32]),
            ServerId::from_bytes([3; 16]),
            DatabaseId::from_bytes([4; 16]),
        ),
    )?;
    let hashes = [
        database_header_hash(bytes)?,
        database_key_check(bytes)?,
        nonce_reservation_hash(bytes)?,
        sealed_record_id(bytes)?,
        integrity_manifest_hash(bytes)?,
        integrity_checkpoint_hash(bytes)?,
        tracked_record_commitment(bytes)?,
        storage_operation_id(bytes)?,
    ];
    let codes = [
        authenticate_state_meta(&keys, StorageDigest::from_bytes([5; 32]), bytes)?,
        authenticate_nonce_reservation(&keys, bytes)?,
        authenticate_rollback_guard(&keys, bytes)?,
    ];
    let values: BTreeSet<_> = hashes
        .iter()
        .map(|hash| *hash.as_bytes())
        .chain(codes.iter().map(|code| *code.expose_for_storage()))
        .collect();
    assert_eq!(values.len(), hashes.len() + codes.len());
    Ok(())
}

#[test]
fn the_digest_of_the_tracked_rows_ends_with_their_number() -> Result<(), CryptoError> {
    let commitments = [1_u8, 2].map(|byte| StorageDigest::from_bytes([byte; 32]));
    for count in 0..=commitments.len() {
        let mut expected = Sha256::new();
        expected.update(b"agenc-chat tracked state digest v1");
        let mut hasher = TrackedStateHasher::default();
        for commitment in &commitments[..count] {
            expected.update(commitment.as_bytes());
            hasher.update(*commitment)?;
        }
        let record_count = u64::try_from(count).map_err(|_| CryptoError::Overflow)?;
        expected.update(record_count.to_be_bytes());
        let expected = StorageDigest::from_bytes(expected.finalize().into());
        assert_eq!(hasher.finalize(), (record_count, expected));
    }
    Ok(())
}

#[test]
fn a_backup_is_hashed_up_to_its_limit_and_no_further() -> Result<(), CryptoError> {
    assert_eq!(
        BackupStreamHasher::new(0).err(),
        Some(CryptoError::LimitExceeded)
    );
    let mut hasher = BackupStreamHasher::new(3)?;
    hasher.update(b"ab")?;
    assert_eq!(hasher.update(b"cd"), Err(CryptoError::LimitExceeded));
    hasher.update(b"c")?;
    assert_eq!(hasher.update(b"d"), Err(CryptoError::LimitExceeded));
    assert_eq!(hasher.bytes_seen(), 3);
    let expected = StorageDigest::from_bytes(Sha256::digest(b"abc").into());
    assert_eq!(hasher.finalize(), expected);
    Ok(())
}
