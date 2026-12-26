//! Restore of a signed backup into a new state directory, while no server runs on it.
//!
//! A restore reads the backup in stream order and copies what a restored server may keep into a
//! new database, sealed under new keys and with a new identity. It works in a hidden staging
//! directory and renames that to the output directory when everything in it is verified. A marker
//! in the unfinished database holds the position in the backup, so a stopped restore continues
//! where it stopped.

mod directory;
mod rows;
mod source;
mod target;

use std::fs::File;
use std::path::{Path, PathBuf};

use agenc_relay_crypto::{
    LoginIndexKey, OsEntropy, RollbackGuardRootKey, StorageDigest, StorageMasterKey,
};
use agenc_relay_types::{DatabaseId, NetworkId, RecoveryEpoch, ServerId, ServerIncarnation};
use rustix::fs::{CWD, FileType, Mode, OFlags, fstat, openat};
use subtle::ConstantTimeEq as _;
use zeroize::Zeroizing;

pub(crate) use directory::STAGING_SUFFIX;
pub use directory::is_restore_unfinished;
pub use rows::restored_record;

use self::directory::{RestoreDirectory, RestorePhase};
use self::source::RestoreSource;
use crate::backup::BACKUP_RECORDS_OFFSET;
use crate::construction::StorageConstruction;
use crate::engine::{DatabaseBoundary, StorageEngine};
use crate::scratch::ScratchAdmission;
use crate::{
    BackupTrustKey, DatabaseHeaderTbs, StateDirectory, StorageEngineLimits, StorageError,
    StorageFaultInjector, StorageOpenConfig, TableId,
};

const MAX_RANDOM_ATTEMPTS: usize = 8;

/// Paths, keys and limits of one restore.
pub struct RestoreCommandRequest {
    /// Validated permanent network identity.
    pub network_id: NetworkId,
    /// Validated permanent server identity.
    pub server_id: ServerId,
    /// Configured current state directory. When it exists, its database must open and must be in
    /// exactly the state that the backup holds, so that a restore cannot throw away newer state
    /// by accident. When it is absent the receipt reports the current generation as unknown.
    pub current_state_directory: PathBuf,
    /// Configured current storage master-key file.
    pub current_master_key_file: PathBuf,
    /// Configured current rollback-guard root-key file.
    pub current_rollback_guard_key_file: PathBuf,
    /// Signed backup input.
    pub backup_path: PathBuf,
    /// Source storage master-key file.
    pub source_master_key_file: PathBuf,
    /// Source rollback-guard root-key file.
    pub source_rollback_guard_key_file: PathBuf,
    /// Configured current login-index key file.
    pub login_index_key_file: PathBuf,
    /// Configured previous login-index key file during a transition.
    pub login_index_previous_key_file: Option<PathBuf>,
    /// New output state directory.
    pub output_state_directory: PathBuf,
    /// Target rollback-guard root-key file.
    pub target_rollback_guard_key_file: PathBuf,
    /// Optional new target storage master-key file.
    pub target_master_key_file: Option<PathBuf>,
    /// Continue the stopped restore into the same output directory, or verify a finished one.
    pub resume: bool,
    /// Signing keys that the operator's trust manifest allows.
    pub trusted_backup_keys: Vec<BackupTrustKey>,
    /// Limits of the restored database.
    pub limits: StorageEngineLimits,
}

/// Result of a finished or verified restore.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RestoreCommandReceipt {
    /// Storage format generation.
    pub schema_generation: u64,
    /// Installed output directory.
    pub output_state_directory: PathBuf,
    /// Names this restore: the backup it read and the database it built.
    pub storage_operation_id: StorageDigest,
    /// Recovery epoch authenticated by the source backup.
    pub source_recovery_epoch: RecoveryEpoch,
    /// Fresh recovery epoch installed in the target.
    pub target_recovery_epoch: RecoveryEpoch,
    /// Server incarnation authenticated by the source backup.
    pub source_server_incarnation: ServerIncarnation,
    /// Fresh server incarnation installed in the target.
    pub target_server_incarnation: ServerIncarnation,
    /// State generation authenticated by the source backup.
    pub source_state_generation: u64,
    /// State generation of the readable configured database, when one was available.
    pub current_state_generation: Option<u64>,
    /// State generation of the restored database, which goes on where the backup stopped.
    pub target_state_generation: u64,
}

/// Restores a backup and installs the output directory only after a complete verification.
///
/// Every transaction needs free space above the configured reserve. A refusal for want of space
/// writes nothing, and the restore continues with `resume` when there is room again.
pub fn execute_restore_command(
    request: RestoreCommandRequest,
) -> Result<RestoreCommandReceipt, StorageError> {
    run_restore(
        &request,
        &StorageFaultInjector::disabled(),
        target::BATCH_ROWS,
    )
}

fn run_restore(
    request: &RestoreCommandRequest,
    faults: &StorageFaultInjector,
    batch_rows: usize,
) -> Result<RestoreCommandReceipt, StorageError> {
    validate_restore_request(request)?;
    let limits = request.limits.validate()?;
    let secrets = RestoreSecrets::load(request)?;
    let mut source = secrets.open_source(request, limits)?;
    let source_boundary = source.boundary()?;
    let source_header = source_boundary.header.tbs();
    if (source_header.network_id, source_header.server_id)
        != (request.network_id, request.server_id)
    {
        return Err(StorageError::AuthenticationFailed);
    }
    let current = read_current_boundary(request, &secrets, limits)?;
    if current.is_some_and(|current| current != source_boundary) {
        return Err(StorageError::StaleState);
    }
    let directory = RestoreDirectory::open(
        &request.output_state_directory,
        request.resume,
        faults.clone(),
    )?;
    let restore = Restore {
        request,
        secrets,
        limits,
        directory,
        source_header: *source_header,
    };
    if restore.directory.phase() == RestorePhase::Staging {
        restore.build(&mut source, batch_rows)?;
    }
    let (target, storage_operation_id) = restore.verify(&source)?;
    let target_header = target.header.tbs();
    Ok(RestoreCommandReceipt {
        schema_generation: target_header.schema_generation,
        output_state_directory: restore.directory.install()?,
        storage_operation_id,
        source_recovery_epoch: source_header.recovery_epoch,
        target_recovery_epoch: target_header.recovery_epoch,
        source_server_incarnation: source_header.server_incarnation,
        target_server_incarnation: target_header.server_incarnation,
        source_state_generation: source_boundary.state_generation,
        current_state_generation: current.map(|boundary| boundary.state_generation),
        target_state_generation: target.state_generation,
    })
}

/// One restore after its request, its backup and its output directory were accepted.
struct Restore<'a> {
    request: &'a RestoreCommandRequest,
    secrets: RestoreSecrets,
    limits: StorageEngineLimits,
    directory: RestoreDirectory,
    source_header: DatabaseHeaderTbs,
}

impl Restore<'_> {
    /// Brings the database in the staging directory to its end, from wherever it stands.
    fn build(
        &self,
        source: &mut RestoreSource<File>,
        batch_rows: usize,
    ) -> Result<(), StorageError> {
        let state_directory = self.directory.open_state_directory()?;
        if state_directory.has_guard()? {
            drop(state_directory);
        } else {
            state_directory.remove_incomplete_database()?;
            self.initialize(state_directory, source)?;
        }
        with_engine(self.target_config()?, |engine| {
            let header = *engine.boundary()?.header.tbs();
            self.validate_target_header(&header)?;
            let operation = source.operation(header.database_instance_id);
            target::complete(engine, source, operation, batch_rows)
        })
    }

    /// Creates the target with a fresh identity once the rows of the backup are proven.
    fn initialize(
        &self,
        state_directory: StateDirectory,
        source: &mut RestoreSource<File>,
    ) -> Result<(), StorageError> {
        source.verify_rows(
            state_directory.create_recovery_scratch()?,
            &StagingGate {
                directory: &state_directory,
                limits: self.limits,
            },
            &self.secrets.login_index_key(),
            self.secrets.previous_login_index_key().as_ref(),
        )?;
        let header = DatabaseHeaderTbs {
            server_incarnation: ServerIncarnation::from_bytes(fresh_distinct_16(
                self.source_header.server_incarnation.as_bytes(),
            )?),
            database_instance_id: DatabaseId::from_bytes(fresh_distinct_16(
                self.source_header.database_instance_id.as_bytes(),
            )?),
            storage_key_generation: self.target_key_generation()?,
            recovery_epoch: RecoveryEpoch::from_bytes(fresh_distinct_16(
                self.source_header.recovery_epoch.as_bytes(),
            )?),
            ..self.source_header
        };
        let marker = StorageConstruction {
            operation: source.operation(header.database_instance_id),
            next_stream_offset: BACKUP_RECORDS_OFFSET,
        };
        crate::initialize::initialize_restore_target(
            state_directory,
            header,
            StorageMasterKey::from_bytes(*self.secrets.target_master),
            RollbackGuardRootKey::from_bytes(*self.secrets.target_guard),
            &marker,
            source.boundary()?.state_generation,
            self.limits,
        )
    }

    /// Opens the finished database as a server would, verifies all of it, and proves that this
    /// backup was restored into it. Returns its state and the ID of the restore.
    fn verify(
        &self,
        source: &RestoreSource<File>,
    ) -> Result<(DatabaseBoundary, StorageDigest), StorageError> {
        with_engine(self.target_config()?, |engine| {
            let boundary = engine.boundary()?;
            let header = boundary.header.tbs();
            self.validate_target_header(header)?;
            engine.verify_completely()?;
            let operation = source.operation(header.database_instance_id);
            engine
                .open_row(TableId::StorageOperation, &operation.stored_key()?)?
                .ok_or(StorageError::ResumeMismatch)?;
            Ok((boundary, operation.id()?))
        })
    }

    fn target_config(&self) -> Result<StorageOpenConfig, StorageError> {
        Ok(StorageOpenConfig {
            expected_network_id: self.request.network_id,
            expected_server_id: self.request.server_id,
            state_directory: self.directory.open_state_directory()?,
            storage_master_key: StorageMasterKey::from_bytes(*self.secrets.target_master),
            rollback_guard_root_key: RollbackGuardRootKey::from_bytes(*self.secrets.target_guard),
            login_index_key: self.secrets.login_index_key(),
            previous_login_index_key: self.secrets.previous_login_index_key(),
            limits: self.limits,
        })
    }

    /// Record keys are derived from the master key and this number, so the target counts on
    /// under the same master key and starts again under a new one.
    fn target_key_generation(&self) -> Result<u32, StorageError> {
        if bool::from(
            self.secrets
                .source_master
                .as_ref()
                .ct_eq(self.secrets.target_master.as_ref()),
        ) {
            self.source_header
                .storage_key_generation
                .checked_add(1)
                .ok_or(StorageError::LimitExceeded)
        } else {
            Ok(1)
        }
    }

    /// Requires that a database found in the output or staging directory is a restore of the
    /// same server with an identity of its own.
    fn validate_target_header(&self, target: &DatabaseHeaderTbs) -> Result<(), StorageError> {
        let source = &self.source_header;
        let expected = DatabaseHeaderTbs {
            server_incarnation: target.server_incarnation,
            database_instance_id: target.database_instance_id,
            recovery_epoch: target.recovery_epoch,
            storage_key_generation: self.target_key_generation()?,
            ..*source
        };
        if target != &expected
            || target.server_incarnation == source.server_incarnation
            || target.database_instance_id == source.database_instance_id
            || target.recovery_epoch == source.recovery_epoch
        {
            return Err(StorageError::ResumeMismatch);
        }
        Ok(())
    }
}

/// Admits the transactions of a scratch database in the staging directory.
struct StagingGate<'a> {
    directory: &'a StateDirectory,
    limits: StorageEngineLimits,
}

impl ScratchAdmission for StagingGate<'_> {
    fn admit_scratch(&self, _allowance: redb::AllocationAllowance) -> Result<(), StorageError> {
        self.directory
            .admit_transaction(self.limits.fixed_reserve_bytes, self.limits.reserve_percent)
            .map(|_capacity| ())
    }
}

/// Opens a database, runs `work` on it and closes it within the allowance of one operation.
fn with_engine<T>(
    config: StorageOpenConfig,
    work: impl FnOnce(&mut StorageEngine) -> Result<T, StorageError>,
) -> Result<T, StorageError> {
    let mut engine = StorageEngine::open(config)?;
    let result = work(&mut engine);
    engine.close_bounded(result.is_ok());
    result
}

fn validate_restore_request(request: &RestoreCommandRequest) -> Result<(), StorageError> {
    if request.trusted_backup_keys.is_empty()
        || request.trusted_backup_keys.len() > crate::MAX_BACKUP_TRUST_KEYS
    {
        return Err(StorageError::LimitExceeded);
    }
    Ok(())
}

struct RestoreSecrets {
    source_master: Zeroizing<[u8; 32]>,
    source_guard: Zeroizing<[u8; 32]>,
    login_index: Zeroizing<[u8; 32]>,
    previous_login_index: Option<Zeroizing<[u8; 32]>>,
    target_master: Zeroizing<[u8; 32]>,
    target_guard: Zeroizing<[u8; 32]>,
}

impl RestoreSecrets {
    fn load(request: &RestoreCommandRequest) -> Result<Self, StorageError> {
        let source_master = read_secret_key(&request.source_master_key_file)?;
        let source_guard = read_secret_key(&request.source_rollback_guard_key_file)?;
        let login_index = read_secret_key(&request.login_index_key_file)?;
        let previous_login_index = request
            .login_index_previous_key_file
            .as_deref()
            .map(read_secret_key)
            .transpose()?;
        let target_master = request
            .target_master_key_file
            .as_deref()
            .map(read_secret_key)
            .transpose()?
            .unwrap_or_else(|| Zeroizing::new(*source_master));
        let target_guard = read_secret_key(&request.target_rollback_guard_key_file)?;
        if bool::from(source_guard.as_ref().ct_eq(target_guard.as_ref())) {
            return Err(StorageError::AuthenticationFailed);
        }
        Ok(Self {
            source_master,
            source_guard,
            login_index,
            previous_login_index,
            target_master,
            target_guard,
        })
    }

    fn login_index_key(&self) -> LoginIndexKey {
        LoginIndexKey::from_bytes(*self.login_index)
    }

    fn previous_login_index_key(&self) -> Option<LoginIndexKey> {
        self.previous_login_index
            .as_ref()
            .map(|bytes| LoginIndexKey::from_bytes(**bytes))
    }

    fn open_source(
        &self,
        request: &RestoreCommandRequest,
        limits: StorageEngineLimits,
    ) -> Result<RestoreSource<File>, StorageError> {
        RestoreSource::open(
            open_private_regular(&request.backup_path, Mode::RUSR | Mode::WUSR)?,
            StorageMasterKey::from_bytes(*self.source_master),
            &RollbackGuardRootKey::from_bytes(*self.source_guard),
            &request.trusted_backup_keys,
            limits.backup_max_bytes,
        )
    }
}

/// The state of the current database, if there is one. In the place of the output there can only be
/// what an earlier run of the same restore has finished.
fn read_current_boundary(
    request: &RestoreCommandRequest,
    secrets: &RestoreSecrets,
    limits: StorageEngineLimits,
) -> Result<Option<DatabaseBoundary>, StorageError> {
    let current = &request.current_state_directory;
    if *current == request.output_state_directory || !current_state_directory_exists(current)? {
        return Ok(None);
    }
    let master = read_secret_key(&request.current_master_key_file)?;
    let guard = read_secret_key(&request.current_rollback_guard_key_file)?;
    let config = StorageOpenConfig {
        expected_network_id: request.network_id,
        expected_server_id: request.server_id,
        state_directory: StateDirectory::open(current)?,
        storage_master_key: StorageMasterKey::from_bytes(*master),
        rollback_guard_root_key: RollbackGuardRootKey::from_bytes(*guard),
        login_index_key: secrets.login_index_key(),
        previous_login_index_key: secrets.previous_login_index_key(),
        limits,
    };
    with_engine(config, |engine| engine.boundary()).map(Some)
}

/// Distinguishes an absent configured database from one that exists but cannot be read.
fn current_state_directory_exists(path: &Path) -> Result<bool, StorageError> {
    match std::fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(crate::filesystem_rejected(error)),
    }
}

fn fresh_distinct_16(source: &[u8; 16]) -> Result<[u8; 16], StorageError> {
    for _attempt in 0..MAX_RANDOM_ATTEMPTS {
        let mut bytes = [0_u8; 16];
        OsEntropy::fill(&mut bytes)?;
        if &bytes != source {
            return Ok(bytes);
        }
    }
    Err(StorageError::Unavailable)
}

fn read_secret_key(path: &Path) -> Result<Zeroizing<[u8; 32]>, StorageError> {
    let file = open_private_regular(path, Mode::RUSR | Mode::WUSR)?;
    let metadata = file.metadata().map_err(crate::filesystem_rejected)?;
    if metadata.len() != 32 {
        return Err(StorageError::InvalidEncoding);
    }
    let mut bytes = Zeroizing::new([0_u8; 32]);
    use std::io::Read as _;
    (&file)
        .read_exact(bytes.as_mut())
        .map_err(crate::filesystem_rejected)?;
    Ok(bytes)
}

fn open_private_regular(path: &Path, mode: Mode) -> Result<File, StorageError> {
    if !path.is_absolute() {
        return Err(StorageError::FilesystemRejected(
            crate::FilesystemCause::UnsafePath,
        ));
    }
    let fd = openat(
        CWD,
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(crate::filesystem_rejected)?;
    let metadata = fstat(&fd).map_err(crate::filesystem_rejected)?;
    if FileType::from_raw_mode(metadata.st_mode) != FileType::RegularFile {
        return Err(StorageError::FilesystemRejected(
            crate::FilesystemCause::UnsafePath,
        ));
    }
    if Mode::from_raw_mode(metadata.st_mode) != mode {
        return Err(StorageError::FilesystemRejected(
            crate::FilesystemCause::PermissionRejected,
        ));
    }
    Ok(File::from(fd))
}

#[cfg(test)]
mod tests;
