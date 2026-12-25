#![forbid(unsafe_code)]
#![no_main]

//! A backup as a restore reads it. The first 32 bytes are the fingerprint of the key that the
//! restore trusts, so that a seed can hold a genuine backup. The rest is the file.

use std::io::Cursor;

use agenc_relay_crypto::{RollbackGuardRootKey, StorageMasterKey};
use agenc_relay_storage::{BackupTrustKey, VerifiedBackup, verify_backup};
use libfuzzer_sys::fuzz_target;

const MAX_BACKUP_BYTES: u64 = 1_048_576;

fuzz_target!(|data: &[u8]| {
    let Some((fingerprint, file)) = data.split_first_chunk() else {
        return;
    };
    let Ok(trusted) = BackupTrustKey::new(*fingerprint, 0, u64::MAX) else {
        return;
    };
    if let Some(verified) = verify(file, &trusted) {
        assert_eq!(verified.receipt.stream_bytes, file.len() as u64);
        // Nothing may follow a genuine backup.
        assert!(verify(&[file, &[0]].concat(), &trusted).is_none());
    }
});

fn verify(file: &[u8], trusted: &BackupTrustKey) -> Option<VerifiedBackup> {
    verify_backup(
        Cursor::new(file),
        &StorageMasterKey::from_bytes([0x61; 32]),
        &RollbackGuardRootKey::from_bytes([0x62; 32]),
        std::slice::from_ref(trusted),
        MAX_BACKUP_BYTES,
    )
    .ok()
}
