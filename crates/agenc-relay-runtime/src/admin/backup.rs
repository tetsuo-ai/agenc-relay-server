//! The backups that operators make with `BACKUP CREATE`.

use std::path::PathBuf;

use agenc_relay_admin::{AdminAuditEvent, encode_base64url};
use agenc_relay_crypto::{RollbackGuardRootKey, SigningKey, StorageMasterKey};
use agenc_relay_storage::{
    BackupDestination, BackupDirectoryReader, BackupTrustKey, StorageError, StoragePort,
    verify_backup,
};

use super::blocking;
use crate::RuntimeError;
use crate::sync::Arc;

/// More files than anybody keeps in the backup directory. Old backups stay there until somebody
/// deletes them.
const MAX_DIRECTORY_ENTRIES: usize = 1_000_000;
const FILE_NAME_END: &str = ".agenc-backup";

/// Makes backups and finds them again.
pub(crate) struct AdminBackups {
    storage: StoragePort,
    signing_key: SigningKey,
    files: Arc<BackupFiles>,
}

/// The backup directory and what is needed to check a file in it.
struct BackupFiles {
    directory: PathBuf,
    master_key: StorageMasterKey,
    guard_root_key: RollbackGuardRootKey,
    trusted: Vec<BackupTrustKey>,
    maximum_bytes: u64,
}

impl AdminBackups {
    pub(crate) fn new(
        storage: StoragePort,
        directory: PathBuf,
        signing_key: SigningKey,
        master_key: StorageMasterKey,
        guard_root_key: RollbackGuardRootKey,
        trusted: Vec<BackupTrustKey>,
        maximum_bytes: u64,
    ) -> Self {
        Self {
            storage,
            signing_key,
            files: Arc::new(BackupFiles {
                directory,
                master_key,
                guard_root_key,
                trusted,
                maximum_bytes,
            }),
        }
    }

    /// Whether a restore accepts what the backup key signs at this second.
    pub(crate) fn may_be_signed_at(&self, second: u64) -> bool {
        let signer = self.signing_key.public_key().fingerprint();
        let trusted = &self.files.trusted;
        trusted.iter().any(|key| key.accepts(&signer, second))
    }

    /// Makes the backup that this event announces and returns the name of the file. It appears
    /// under its name when it is complete and checked.
    pub(crate) async fn create(
        &self,
        intent: &AdminAuditEvent,
        backup_id: [u8; 16],
    ) -> Result<String, RuntimeError> {
        let name = format!(
            "{}{}{FILE_NAME_END}",
            file_name_start(intent),
            encode_base64url(&backup_id)
        );
        let backup = self.storage.try_backup(
            BackupDestination::new(&self.files.directory, &name)?,
            SigningKey::from_seed(&self.signing_key.expose_seed()),
            intent.tbs().created_at,
            backup_id,
        )?;
        blocking(move || Ok(backup.wait()?)).await?;
        Ok(name)
    }

    /// Whether the backup that this event announces is there.
    pub(crate) async fn is_there(&self, intent: &AdminAuditEvent) -> Result<bool, RuntimeError> {
        let files = Arc::clone(&self.files);
        let (start, created_at) = (file_name_start(intent), intent.tbs().created_at);
        blocking(move || Ok(files.contain(&start, created_at).unwrap_or(false))).await
    }
}

/// The name of a backup starts with the number of the event that announces it. After a restore the
/// same number can come again, so a random part follows.
fn file_name_start(intent: &AdminAuditEvent) -> String {
    format!("admin-{:020}-", intent.tbs().audit_sequence)
}

impl BackupFiles {
    fn contain(&self, name_start: &str, created_at: u64) -> Result<bool, StorageError> {
        let mut directory = BackupDirectoryReader::open(&self.directory, MAX_DIRECTORY_ENTRIES)?;
        while let Some(name) = directory.next_name()? {
            if name.starts_with(name_start)
                && name.ends_with(FILE_NAME_END)
                && self.is_valid(&directory, &name, created_at)
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn is_valid(&self, directory: &BackupDirectoryReader, name: &str, created_at: u64) -> bool {
        directory
            .open_candidate(name)
            .and_then(|file| {
                verify_backup(
                    file,
                    &self.master_key,
                    &self.guard_root_key,
                    &self.trusted,
                    self.maximum_bytes,
                )
            })
            .is_ok_and(|backup| backup.header.created_at() == created_at)
    }
}
