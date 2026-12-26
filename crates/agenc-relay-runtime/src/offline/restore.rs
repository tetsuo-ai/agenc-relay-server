//! `arcd storage restore`: makes a new database from a backup.

use std::fs;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};

use agenc_relay_config::{
    Config, SecretLength, ValidationDepth, load_backup_trust_manifest, open_secret_file,
};
use agenc_relay_storage::{
    BackupTrustKey, FilesystemCause, RestoreCommandReceipt, RestoreCommandRequest, StorageError,
    execute_restore_command, is_restore_unfinished,
};
use zeroize::Zeroizing;

use super::check::load;
use super::database::describe_storage_error;
use super::directory::SafeDirectory;
use super::files::SECRET_MODE;
use super::{OfflineError, Outcome};
use crate::daemon::storage_engine_limits;

const BACKUP: &str = "--backup";
const SOURCE_MASTER_KEY: &str = "--source-master-key-file";
const SOURCE_GUARD_KEY: &str = "--source-rollback-guard-key-file";
const TARGET_MASTER_KEY: &str = "--target-master-key-file";
const TARGET_GUARD_KEY: &str = "--target-rollback-guard-key-file";
const OUTPUT: &str = "--output-state-directory";

/// What to restore, and where.
#[derive(Clone, Debug)]
pub struct RestoreRequest {
    /// The configuration of the relay to which the backup belongs.
    pub config_file: PathBuf,
    /// The backup.
    pub backup: PathBuf,
    /// The storage master key with which the backup was made.
    pub source_master_key_file: PathBuf,
    /// The rollback guard key with which the backup was made.
    pub source_guard_key_file: PathBuf,
    /// The directory for the new database. It must not exist yet.
    pub output_state_dir: PathBuf,
    /// The rollback guard key of the new database, which must be a new one.
    pub target_guard_key_file: PathBuf,
    /// The storage master key of the new database. Without it the old one stays in use.
    pub target_master_key_file: Option<PathBuf>,
    /// Whether to go on with a restore that was interrupted.
    pub resume: bool,
}

/// Restores a backup into a new state directory. The new database gets a new recovery epoch.
pub fn restore_backup(request: &RestoreRequest) -> Result<RestoreCommandReceipt, OfflineError> {
    let config = load(&request.config_file, ValidationDepth::Document)?;
    check_files(request, &config)?;
    check_output(request)?;
    let storage = &config.storage;
    execute_restore_command(RestoreCommandRequest {
        network_id: config.network.network_id,
        server_id: config.server.server_id,
        current_state_directory: storage.state_dir.clone(),
        current_master_key_file: storage.master_key_file.clone(),
        current_rollback_guard_key_file: storage.rollback_guard_key_file.clone(),
        backup_path: request.backup.clone(),
        source_master_key_file: request.source_master_key_file.clone(),
        source_rollback_guard_key_file: request.source_guard_key_file.clone(),
        login_index_key_file: storage.login_index_key_file.clone(),
        login_index_previous_key_file: storage.login_index_previous_key_file.clone(),
        output_state_directory: request.output_state_dir.clone(),
        target_rollback_guard_key_file: request.target_guard_key_file.clone(),
        target_master_key_file: request.target_master_key_file.clone(),
        resume: request.resume,
        trusted_backup_keys: trusted_keys(&storage.backup_trust_manifest_file)?,
        limits: storage_engine_limits(&config),
    })
    .map_err(|error| describe_failure(request, &config, error))
}

fn trusted_keys(manifest: &Path) -> Result<Vec<BackupTrustKey>, OfflineError> {
    let refused = |reason: String| {
        OfflineError::refused(format!(
            "storage.backup_trust_manifest_file: {}: {reason}",
            manifest.display()
        ))
    };
    load_backup_trust_manifest(manifest)
        .map_err(|error| refused(error.to_string()))?
        .iter()
        .map(|key| {
            BackupTrustKey::new(key.public_key.fingerprint(), key.not_before, key.not_after)
                .map_err(|error| refused(error.to_string()))
        })
        .collect()
}

/// Looks at every file on its own, because the storage would only say that one of them is wrong.
fn check_files(request: &RestoreRequest, config: &Config) -> Result<(), OfflineError> {
    let source_guard = read_key(SOURCE_GUARD_KEY, &request.source_guard_key_file)?;
    let target_guard = read_key(TARGET_GUARD_KEY, &request.target_guard_key_file)?;
    if source_guard == target_guard {
        return Err(OfflineError::refused(format!(
            "{TARGET_GUARD_KEY} holds the same key as {SOURCE_GUARD_KEY}; a restored database \
             needs a new one: 32 random bytes in a file with mode 0600"
        )));
    }
    read_key(SOURCE_MASTER_KEY, &request.source_master_key_file)?;
    if let Some(path) = &request.target_master_key_file {
        read_key(TARGET_MASTER_KEY, path)?;
    }
    read_key(
        "storage.login_index_key_file",
        &config.storage.login_index_key_file,
    )?;
    if let Some(path) = &config.storage.login_index_previous_key_file {
        read_key("storage.login_index_previous_key_file", path)?;
    }
    let refused = |reason: String| {
        Err(OfflineError::refused(format!(
            "{BACKUP}: {}: {reason}",
            request.backup.display()
        )))
    };
    match fs::symlink_metadata(&request.backup) {
        Err(error) => refused(error.to_string()),
        Ok(metadata) if !metadata.is_file() => refused("this is not a file".to_owned()),
        Ok(metadata) if metadata.mode() & 0o7777 != SECRET_MODE => refused(format!(
            "the mode of a backup has to be {SECRET_MODE:04o} (chmod 600)"
        )),
        Ok(_) => Ok(()),
    }
}

fn read_key(option: &str, path: &Path) -> Result<Zeroizing<Vec<u8>>, OfflineError> {
    open_secret_file(path, SecretLength::Exact(32))
        .map_err(|error| OfflineError::refused(format!("{option}: {}: {error}", path.display())))
}

/// The storage builds the new database next to its place, in a directory that is as private.
fn check_output(request: &RestoreRequest) -> Result<(), OfflineError> {
    let output = &request.output_state_dir;
    let refused = |reason: &str| {
        Err(OfflineError::refused(format!(
            "{OUTPUT}: {} {reason}",
            output.display()
        )))
    };
    let Some(parent) = output.parent().filter(|_| output.is_absolute()) else {
        return refused("is not an absolute path of a new directory");
    };
    if SafeDirectory::open(OUTPUT, parent)?.mode & 0o077 != 0 {
        return refused("lies in a directory that others can open; it needs mode 0700 (chmod 700)");
    }
    if !request.resume && fs::symlink_metadata(output).is_ok() {
        return refused("exists already; name a new directory");
    }
    Ok(())
}

fn describe_failure(
    request: &RestoreRequest,
    config: &Config,
    error: StorageError,
) -> OfflineError {
    let is_there = |directory: &Path| fs::symlink_metadata(directory).is_ok();
    let output = request.output_state_dir.display();
    let has_output = is_there(&request.output_state_dir);
    let is_unfinished = is_restore_unfinished(&request.output_state_dir);
    let resumes = request.resume && is_unfinished;
    let current = &config.storage.state_dir;
    let has_current = is_there(current);
    let current = current.display();
    let text = match error {
        StorageError::FilesystemRejected(FilesystemCause::InsufficientCapacity) => {
            describe_storage_error(error)
        }
        StorageError::ResumeMismatch if resumes => format!(
            "--resume: the interrupted restore into {output} is one of another backup; name \
             another directory"
        ),
        StorageError::ResumeMismatch if request.resume => format!(
            "--resume: there is no interrupted restore of this backup into {output}; leave the \
             option out to start one"
        ),
        StorageError::ResumeMismatch => format!(
            "an earlier restore into {output} was interrupted; add --resume to go on with it, or \
             name another directory"
        ),
        StorageError::StaleState if has_current => format!(
            "the database in {current} is not in the state of the backup, and the restored relay \
             would not have what changed in between; if you want that, move this directory away \
             first"
        ),
        StorageError::AuthenticationFailed if resumes => format!(
            "the backup and the keys do not fit what is restored so far in {output}; name the \
             same files as the first time"
        ),
        StorageError::AuthenticationFailed if has_output => format!(
            "the backup and the keys do not fit the database in {output}; if that is the old one, \
             move its directory away first, and otherwise name the same files as the first time"
        ),
        StorageError::AuthenticationFailed => {
            let database = if has_current {
                format!(" or the database in {current}")
            } else {
                String::new()
            };
            format!(
                "the backup{database} does not fit; check {SOURCE_MASTER_KEY} and \
                 {SOURCE_GUARD_KEY}, whether the backup is one of this relay, and whether \
                 storage.backup_trust_manifest_file has the key that signed it"
            )
        }
        other if has_current => format!(
            "the backup or the database in {current} cannot be used: {}; if it is the database, \
             move this directory away first",
            describe_storage_error(other)
        ),
        other => format!(
            "the backup cannot be used: {}",
            describe_storage_error(other)
        ),
    };
    let text = format!("cannot restore {}: {text}", request.backup.display());
    let is_another = resumes && error == StorageError::ResumeMismatch;
    if !is_unfinished || is_another {
        return OfflineError::refused(text);
    }
    let advice = match error {
        StorageError::ResumeMismatch => "",
        _ => {
            "\nwhat is restored so far is kept: when the cause is gone, run the same command with \
             --resume"
        }
    };
    OfflineError::new(Outcome::Incomplete, text + advice)
}
