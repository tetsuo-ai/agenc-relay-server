//! The backups of the fixture's relay.
#![forbid(unsafe_code)]

use agenc_relay_crypto::SigningKey;
use agenc_relay_storage::BackupTrustKey;

use super::*;
use crate::admin::AdminBackups;

/// The key that signs the backups.
fn backup_key() -> SigningKey {
    SigningKey::from_seed(&[25; 64])
}

impl StateCoreFixture {
    /// What makes backups of this relay in a directory, with a key that counts up to `key_end`.
    pub(crate) fn admin_backups(
        &self,
        directory: PathBuf,
        key_end: u64,
    ) -> TestResult<AdminBackups> {
        let owner = self.owner.as_ref().ok_or("storage owner was taken")?;
        let key = backup_key();
        let trusted = BackupTrustKey::new(key.public_key().fingerprint(), 0, key_end)?;
        Ok(AdminBackups::new(
            owner.port(),
            directory,
            key,
            StorageMasterKey::from_bytes(STORAGE_MASTER),
            RollbackGuardRootKey::from_bytes(ROLLBACK_GUARD),
            vec![trusted],
            TEST_STORAGE_LIMITS.backup_max_bytes,
        ))
    }
}
