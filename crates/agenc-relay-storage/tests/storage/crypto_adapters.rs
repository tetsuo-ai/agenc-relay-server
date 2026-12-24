//! The storage-facing crypto adapters: record sealing, index derivation, integrity
//! authentication, and the hashes every storage object is bound with.

use std::error::Error;

use agenc_relay_crypto::{
    BackupStreamHasher, ConstructionPlanHasher, DatabaseBinding, RollbackGuardRootKey,
    StorageAuthenticator, StorageIntegrityContext, StorageMasterKey, StorageNonce, StorageTable,
    TrackedStateHasher, authenticate_nonce_reservation, authenticate_rollback_guard,
    authenticate_state_meta, backup_signing_key_id, database_header_hash, database_key_check,
    derive_storage_index, derive_storage_integrity_keys, derive_storage_record_key,
    integrity_checkpoint_hash, integrity_manifest_hash, nonce_reservation_hash,
    open_storage_record, rekey_transform_profile_hash, restore_transform_profile_hash,
    rollback_guard_hash, seal_storage_record, sealed_record_id, storage_operation_id,
    storage_operation_key_id, storage_output_path_hash, tracked_record_commitment,
    tracked_state_digest,
};
use agenc_relay_storage::TableId;
use agenc_relay_types::{DatabaseId, NetworkId, ServerId, ServerIncarnation};

use crate::support::digest;

#[test]
fn storage_crypto_adapters_cover_every_public_boundary() -> Result<(), Box<dyn Error>> {
    let binding = DatabaseBinding::new(
        NetworkId::from_bytes([1; 32]),
        ServerId::from_bytes([2; 16]),
        ServerIncarnation::from_bytes([3; 16]),
        DatabaseId::from_bytes([4; 16]),
    );
    assert_eq!(binding.encode()?.len(), 98);
    assert_eq!(StorageTable::new(0)?.value(), 0);
    for table in TableId::ALL {
        assert_eq!(StorageTable::new(table.as_u16())?.value(), table.as_u16());
    }
    assert!(StorageTable::new(u16::MAX).is_err());

    let master = StorageMasterKey::from_bytes([5; 32]);
    assert!(master.matches(&StorageMasterKey::from_bytes([5; 32])));
    assert!(!master.matches(&StorageMasterKey::from_bytes([6; 32])));
    assert_ne!(
        master.source_operation_key_id()?,
        master.target_operation_key_id()?
    );
    let table = StorageTable::new(1)?;
    assert!(derive_storage_record_key(&master, binding, table, 0).is_err());
    let record_key = derive_storage_record_key(&master, binding, table, 1)?;
    assert!(derive_storage_index(&master, binding, table, 0, b"key").is_err());
    assert!(derive_storage_index(&master, binding, table, 1, &vec![0; 4_097]).is_err());
    let first_index = derive_storage_index(&master, binding, table, 1, b"key")?;
    let same_index = derive_storage_index(&master, binding, table, 1, b"key")?;
    let other_index = derive_storage_index(&master, binding, table, 1, b"other")?;
    assert!(first_index.matches(&same_index));
    assert!(first_index == same_index);
    assert!(!first_index.matches(&other_index));
    assert_eq!(first_index.expose_for_storage_key().len(), 32);

    let nonce_bytes = [7; 24];
    let sealed = seal_storage_record(
        &record_key,
        StorageNonce::from_reserved_bytes(nonce_bytes),
        1,
        b"stored-key",
        b"plaintext",
    )?;
    assert_eq!(sealed.as_bytes().len(), b"plaintext".len() + 16);
    let opened = open_storage_record(
        &record_key,
        &StorageNonce::from_reserved_bytes(nonce_bytes),
        1,
        b"stored-key",
        &sealed,
    )?;
    assert_eq!(opened.expose_for_storage_codec(), b"plaintext");
    assert!(
        open_storage_record(
            &record_key,
            &StorageNonce::from_reserved_bytes([8; 24]),
            1,
            b"stored-key",
            &sealed,
        )
        .is_err()
    );
    assert!(
        open_storage_record(
            &record_key,
            &StorageNonce::from_reserved_bytes(nonce_bytes),
            2,
            b"stored-key",
            &sealed,
        )
        .is_err()
    );
    assert!(
        seal_storage_record(
            &record_key,
            StorageNonce::from_reserved_bytes(nonce_bytes),
            0,
            b"stored-key",
            b"plaintext",
        )
        .is_err()
    );
    assert!(
        seal_storage_record(
            &record_key,
            StorageNonce::from_reserved_bytes(nonce_bytes),
            1,
            &vec![0; 4_097],
            b"plaintext",
        )
        .is_err()
    );

    let root = RollbackGuardRootKey::from_bytes([9; 32]);
    assert!(root.matches(&RollbackGuardRootKey::from_bytes([9; 32])));
    assert!(!root.matches(&RollbackGuardRootKey::from_bytes([10; 32])));
    assert_ne!(
        root.source_operation_key_id()?,
        root.target_operation_key_id()?
    );
    let keys = derive_storage_integrity_keys(
        &root,
        StorageIntegrityContext::new(
            NetworkId::from_bytes([1; 32]),
            ServerId::from_bytes([2; 16]),
            DatabaseId::from_bytes([4; 16]),
        ),
    )?;
    let auth = authenticate_state_meta(&keys, digest(11), b"state")?;
    assert!(auth.matches(&StorageAuthenticator::from_bytes(
        *auth.expose_for_storage()
    )));
    assert!(!auth.matches(&StorageAuthenticator::from_bytes([0; 32])));
    assert_ne!(
        authenticate_nonce_reservation(&keys, b"control")?.expose_for_storage(),
        authenticate_rollback_guard(&keys, b"control")?.expose_for_storage()
    );

    let small = b"canonical";
    let hashes = [
        database_header_hash(small)?,
        database_key_check(small)?,
        nonce_reservation_hash(small)?,
        rollback_guard_hash(small)?,
        sealed_record_id(small)?,
        integrity_manifest_hash(small)?,
        integrity_checkpoint_hash(small)?,
        tracked_record_commitment(small)?,
        backup_signing_key_id(&[12; 32])?,
        storage_operation_id(small)?,
        restore_transform_profile_hash()?,
        rekey_transform_profile_hash()?,
    ];
    assert!(hashes.windows(2).all(|pair| {
        let [left, right] = pair else {
            return false;
        };
        left != right
    }));

    assert!(tracked_state_digest(1, &[]).is_err());
    let commitments = [digest(13), digest(14)];
    assert_eq!(tracked_state_digest(2, &commitments)?, {
        let mut hasher = TrackedStateHasher::new(2);
        hasher.update(commitments[0])?;
        hasher.update(commitments[1])?;
        hasher.finalize()?
    });
    assert!(TrackedStateHasher::new(1).finalize().is_err());
    let mut full_state = TrackedStateHasher::new(0);
    assert!(full_state.update(digest(15)).is_err());

    assert!(ConstructionPlanHasher::new(1, 0).is_err());
    let mut too_small = ConstructionPlanHasher::new(1, 1)?;
    assert!(too_small.update_entry(b"two").is_err());
    let mut complete = ConstructionPlanHasher::new(1, 3)?;
    complete.update_entry(b"one")?;
    assert!(complete.update_entry(b"extra").is_err());
    complete.finalize()?;
    assert!(ConstructionPlanHasher::new(1, 3)?.finalize().is_err());

    assert!(storage_operation_key_id(b"", &[16; 32]).is_err());
    assert!(storage_operation_key_id(&[b'x'; 33], &[16; 32]).is_err());
    storage_operation_key_id(b"purpose", &[16; 32])?;
    assert!(storage_output_path_hash("").is_err());
    assert!(storage_output_path_hash(&"x".repeat(4_097)).is_err());
    storage_output_path_hash("/absolute/output")?;

    assert!(BackupStreamHasher::new(0).is_err());
    let mut stream = BackupStreamHasher::new(3)?;
    stream.update(b"abc")?;
    assert_eq!(stream.bytes_seen(), 3);
    assert!(stream.update(b"d").is_err());
    let _ = stream.finalize();
    Ok(())
}
