#![forbid(unsafe_code)]

//! What a relay keeps on the disk: its database, the guard beside it, and backups.
//!
//! A [`StorageOwner`] is the only one that uses the database of a running relay. It takes batches
//! of changes through a [`StoragePort`] and says when they are stored.

mod backup;
mod bounded;
mod bulk;
mod codec;
mod construction;
mod control;
#[cfg(test)]
mod disk_log;
mod domain_records;
mod engine;
mod error;
mod fault;
pub mod federation_records;
pub mod history_records;
mod initialize;
mod integrity;
mod login_index;
mod mutation;
mod owner;
mod platform;
mod records;
mod recovery;
mod redb_store;
mod restore;
mod schema;
mod scratch;
mod sealed;

pub use backup::{
    BACKUP_FIXED_STREAM_BYTES, BackupHeader, BackupReceipt, BackupRecord, BackupStreamWriter,
    BackupTrustKey, VerifiedBackup, verify_backup,
};
pub use bulk::{BULK_RECORD_SCHEMA, BulkWrite};
pub use control::{
    DatabaseHeader, DatabaseHeaderTbs, NonceReservationState, NonceReservationTbs, RollbackGuard,
    RollbackGuardTbs, STATE_META_BYTES, StateMeta, StateMetaTbs,
};
pub use domain_records::{
    AccountRecordBody, ChannelNameRecordBody, ChannelRecordBody, DecodedChannelNameRecord,
    LIVE_RECORD_KIND, MAX_ACCOUNT_RECORD_BODY_BYTES, MAX_CHANNEL_NAME_RECORD_BODY_BYTES,
    MAX_CHANNEL_RECORD_BODY_BYTES, MAX_SESSION_RECORD_BODY_BYTES, SessionRecordBody,
};
pub use engine::{
    CheckpointOutcome, CheckpointReceipt, InspectedStorage, RecoveredStorageState,
    StorageEngineLimits, StorageInspectionConfig, StorageOpenConfig, StorageRuntimeLimits,
    StorageStatistics, inspect_storage,
};
pub use error::{FilesystemCause, StorageError};
pub use fault::{StorageFaultBoundary, StorageFaultCase, StorageFaultInjector, StorageFaultSite};
pub use initialize::{InitialStorageRecord, StorageInitializationConfig, initialize_storage};
pub use integrity::{
    INTEGRITY_CHECKPOINT_BYTES, IntegrityCheckpoint, IntegrityCheckpointTbs, IntegrityManifest,
    IntegrityManifestTbs, IntegrityRecordMutation, IntegrityRecordVersion, logical_record_charge,
};
pub use login_index::{
    LOGIN_INDEX_KEY_STATE_KEY, LoginIndexKeyState, LoginIndexStoredKey, LoginIndexTransitionBatch,
    LoginIndexValue, LoginIndexValueKind,
};
pub use mutation::{
    CommitOutcome, CommitReceipt, CommittedRecord, ExistingRecord, MAX_RANGE_READ_BYTES, ReadPlan,
    ReadRecord, ReadResult, RecordMutation, StorageAccountingLimits, StorageMutationBatch,
    StorageMutationHead,
};
pub use owner::{StorageCompletion, StorageControl, StorageOwner, StoragePort, StorageShutdown};
pub use platform::{
    BackupDestination, BackupDirectoryReader, InspectionStateDirectory, StateDirectory,
    rename_path_no_replace,
};
pub use records::{
    KEY_CHECK_STORED_KEY, MAX_RECORD_REFERENCES, PersistentRecordValue, RecordCodecKind,
    RecordReference, STATE_META_STORED_KEY, TableSchema, federation_body, federation_object,
    table_schema, validate_record_plaintext,
};
pub(crate) use recovery::{RecoveryDisposition, classify_recovery_state};
pub use restore::{
    RestoreCommandReceipt, RestoreCommandRequest, execute_restore_command, restored_record,
    unfinished_restore,
};
pub use schema::{
    MAX_BULK_ROWS, MAX_NONCE_DRAWS, MAX_STORAGE_TRANSACTION_PHYSICAL_GROWTH, MAX_STORED_KEY_BYTES,
    MAX_TRACKED_MUTATIONS, SCHEMA_GENERATION, StoredKey, TableId,
};
pub use sealed::{
    MAX_SEALED_RECORD_BYTES, MIN_SEALED_RECORD_BYTES, SealedRecord, StorageSealContext,
};

pub(crate) use backup::MAX_BACKUP_TRUST_KEYS;
pub(crate) use bulk::BulkWriteKind;
pub(crate) use control::{DATABASE_HEADER_BYTES, NONCE_RESERVATION_BYTES, ROLLBACK_GUARD_BYTES};
pub(crate) use error::filesystem_rejected;
pub(crate) use integrity::ROW_OVERHEAD_BYTES;
pub(crate) use platform::{BackupOutput, FilesystemCapacity};
pub(crate) use records::validate_sealed_record;
pub(crate) use schema::DATABASE_FORMAT;
