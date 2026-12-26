//! The database of a stopped relay.

use std::fs::{File, TryLockError};
use std::path::Path;

use agenc_relay_config::{Config, SecretSet};
use agenc_relay_crypto::{LoginIndexKey, RollbackGuardRootKey, StorageMasterKey};
use agenc_relay_storage::{
    DatabaseHeaderTbs, FilesystemCause, InitialStorageRecord, InspectedStorage,
    InspectionStateDirectory, LOGIN_INDEX_KEY_STATE_KEY, LoginIndexKeyState, SCHEMA_GENERATION,
    StateDirectory, StorageError, StorageInitializationConfig, StorageInitializationOutcome,
    StorageInspectionConfig, StoredKey, TableId, initialize_storage, inspect_storage,
};

use super::OfflineError;
use super::init::NewIdentity;
use super::keys::NewKeys;
use crate::daemon::storage_engine_limits;

/// Creates the database of a new relay in an empty directory.
pub(super) fn create_database(
    state_directory: StateDirectory,
    config: &Config,
    identity: &NewIdentity,
    keys: &NewKeys,
) -> Result<StorageInitializationOutcome, StorageError> {
    let login_index = LoginIndexKey::from_bytes(*keys.login_index);
    let key_state = LoginIndexKeyState::stable(1, login_index.key_id(identity.network_id))?;
    initialize_storage(StorageInitializationConfig {
        state_directory,
        header_tbs: DatabaseHeaderTbs::new(
            identity.network_id,
            identity.server_id,
            identity.server_incarnation,
            identity.database_id,
            1,
            SCHEMA_GENERATION,
            identity.recovery_epoch,
        )?,
        storage_master_key: StorageMasterKey::from_bytes(*keys.storage_master),
        rollback_guard_root_key: RollbackGuardRootKey::from_bytes(*keys.rollback_guard),
        initial_records: vec![InitialStorageRecord::new(
            TableId::LoginIndexKeyState,
            StoredKey::new(LOGIN_INDEX_KEY_STATE_KEY.to_vec())?,
            1,
            key_state.encode()?,
        )?],
        state_generation: 1,
        limits: storage_engine_limits(config),
    })
}

/// Reads and checks the whole database of a stopped relay without changing it. `None` means that it
/// was not closed: the next start repairs it before it reads it, and here only what lies outside of
/// it was checked.
pub(super) fn inspect_database(
    config: &Config,
    secrets: &SecretSet,
) -> Result<Option<InspectedStorage>, OfflineError> {
    let state = &config.storage.state_dir;
    let inspect = || {
        inspect_storage(StorageInspectionConfig {
            expected_network_id: config.network.network_id,
            expected_server_id: config.server.server_id,
            state_directory: InspectionStateDirectory::open(state)?,
            storage_master_key: secrets.storage_master(),
            rollback_guard_root_key: secrets.rollback_guard_root(),
            login_index_key: secrets.login_index(),
            previous_login_index_key: secrets.login_index_previous(),
            limits: storage_engine_limits(config),
        })
    };
    match inspect() {
        Ok(database) => Ok(Some(database)),
        Err(_) if is_in_use(state) => Err(OfflineError::refused(format!(
            "the relay is running and uses the database in {}; stop it first",
            state.display()
        ))),
        Err(StorageError::DatabaseNotClosed) => Ok(None),
        Err(error) => Err(OfflineError::refused(format!(
            "cannot use the database in {}: {}",
            state.display(),
            describe_storage_error(error)
        ))),
    }
}

/// Whether a relay holds the lock of the database.
pub(super) fn is_in_use(state: &Path) -> bool {
    File::open(state.join("writer.lock"))
        .is_ok_and(|lock| matches!(lock.try_lock_shared(), Err(TryLockError::WouldBlock)))
}

/// Says what a refusal of the storage means for an operator.
pub(crate) fn describe_storage_error(error: StorageError) -> String {
    let text = match error {
        StorageError::InvalidEncoding | StorageError::UnboundedRegion(_) => "it is damaged",
        StorageError::AuthenticationFailed => {
            "it belongs to another relay or to other keys; check network_id, server_id and the \
             key files of [storage] in the configuration, and while the login index key is \
             rotated both of its files"
        }
        StorageError::StaleState => {
            "it is not in the state that its rollback guard names; an older copy of a database \
             cannot be used, restore a backup instead"
        }
        StorageError::WriterLocked => "a relay is using it; stop the relay first",
        StorageError::FilesystemRejected(cause) => match cause {
            FilesystemCause::MissingState => "a file of it is missing",
            FilesystemCause::PermissionRejected => {
                "owner or permissions do not fit; directories need mode 0700 and files 0600, and \
                 the file system must not be read-only"
            }
            FilesystemCause::InsufficientCapacity => {
                "too little space is free; the relay never uses the reserve that \
                 disk_reserve_bytes and disk_reserve_percent set"
            }
            FilesystemCause::Unsupported => {
                "this file system is not supported; use ext4 or XFS, or tmpfs for a test"
            }
            FilesystemCause::IoFailure => "the disk reported an error",
            FilesystemCause::UnsafePath => "a path is a symbolic link or not of the expected kind",
            FilesystemCause::Unknown => "the operating system refused an access",
        },
        other => return other.to_string(),
    };
    text.to_owned()
}

#[cfg(test)]
mod tests {
    use agenc_relay_storage::{FilesystemCause, StorageError};

    use super::describe_storage_error;

    #[test]
    fn the_guide_says_what_to_do_about_every_text() {
        let guide = include_str!("../../../../docs/operator-guide.md");
        let causes = [
            FilesystemCause::MissingState,
            FilesystemCause::PermissionRejected,
            FilesystemCause::InsufficientCapacity,
            FilesystemCause::Unsupported,
            FilesystemCause::IoFailure,
            FilesystemCause::UnsafePath,
            FilesystemCause::Unknown,
        ];
        let errors = [
            StorageError::InvalidEncoding,
            StorageError::AuthenticationFailed,
            StorageError::StaleState,
            StorageError::DatabaseRejected,
        ];
        let causes = causes.map(StorageError::FilesystemRejected);
        for error in errors.into_iter().chain(causes) {
            let text = describe_storage_error(error);
            let problem = text.split(';').next().unwrap_or(&text);
            assert!(guide.contains(&format!("\n| {problem} | ")), "{problem}");
        }
    }
}
