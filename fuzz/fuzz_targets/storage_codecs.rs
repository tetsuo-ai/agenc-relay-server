#![no_main]
#![forbid(unsafe_code)]

//! What the storage writes beside its rows, and the parts of a backup. The first byte selects the
//! kind. The keys are fixed, so that a seed can be genuine. Each kind has one encoding, so what is
//! accepted is written again byte for byte.

use agenc_relay_crypto::RollbackGuardRootKey;
use agenc_relay_storage::{
    BackupRecord, DatabaseHeader, IntegrityCheckpoint, IntegrityManifest, LoginIndexKeyState,
    LoginIndexStoredKey, NonceReservationState, RollbackGuard, SealedRecord, StateMeta,
    StorageError,
};
use libfuzzer_sys::fuzz_target;

fn assert_canonical(reencoded: Result<Vec<u8>, StorageError>, encoded: &[u8]) {
    assert_eq!(
        reencoded.ok().as_deref(),
        Some(encoded),
        "accepted bytes did not re-encode canonically"
    );
}

fuzz_target!(|data: &[u8]| {
    let Some((&selector, encoded)) = data.split_first() else {
        return;
    };
    let guard_root = RollbackGuardRootKey::from_bytes([0x51; 32]);
    let Ok(integrity_keys) = agenc_relay_crypto::derive_storage_integrity_keys(
        &guard_root,
        agenc_relay_crypto::StorageIntegrityContext::new(
            agenc_relay_types::NetworkId::from_bytes([0x53; 32]),
            agenc_relay_types::ServerId::from_bytes([0x54; 16]),
            agenc_relay_types::DatabaseId::from_bytes([0x55; 16]),
        ),
    ) else {
        return;
    };
    match selector % 10 {
        0 => {
            if let Ok(header) = DatabaseHeader::decode(encoded) {
                assert_canonical(header.encode(), encoded);
            }
        }
        1 => {
            if let Ok(state) = NonceReservationState::decode_and_verify(encoded, &integrity_keys) {
                assert_canonical(state.encode(), encoded);
            }
        }
        2 => {
            if let Ok(guard) = RollbackGuard::decode_and_verify(encoded, &integrity_keys) {
                assert_canonical(guard.encode(), encoded);
            }
        }
        3 => {
            if let Ok(meta) = StateMeta::decode_and_verify(
                encoded,
                agenc_relay_crypto::StorageDigest::from_bytes([0x52; 32]),
                &integrity_keys,
            ) {
                assert_canonical(meta.encode(), encoded);
            }
        }
        4 => {
            if let Ok(manifest) = IntegrityManifest::decode(encoded) {
                assert_canonical(manifest.encode(), encoded);
            }
        }
        5 => {
            if let Ok(checkpoint) = IntegrityCheckpoint::decode(encoded) {
                assert_canonical(checkpoint.encode(), encoded);
            }
        }
        6 => {
            if let Ok(record) = SealedRecord::decode(encoded) {
                assert_canonical(record.encode(), encoded);
            }
        }
        7 => {
            if let Ok(record) = BackupRecord::decode(encoded) {
                assert_canonical(record.encode(), encoded);
            }
        }
        8 => {
            if let Ok(key) = LoginIndexStoredKey::decode(encoded) {
                assert_canonical(key.encode().map(|key| key.as_bytes().to_vec()), encoded);
            }
        }
        _ => {
            if let Ok(state) = LoginIndexKeyState::decode(encoded) {
                assert_canonical(state.encode(), encoded);
            }
        }
    }
});
