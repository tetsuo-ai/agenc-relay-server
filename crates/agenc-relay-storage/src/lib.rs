#![forbid(unsafe_code)]

//! Durable record codecs, bounded transaction ownership, backup, and recovery.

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
    BackupTrustKey, MAX_BACKUP_TRUST_KEYS, VerifiedBackup, backup_stream_bytes, verify_backup,
};
pub use bounded::{LIVE_DATABASE_REGION_BYTES, guard_replacement_charge};
pub use bulk::{BULK_RECORD_SCHEMA, BulkWrite};
pub use control::{
    DatabaseHeader, DatabaseHeaderTbs, NonceReservationState, NonceReservationTbs,
    ROLLBACK_GUARD_BYTES, RollbackGuard, RollbackGuardTbs, STATE_META_BYTES, StateMeta,
    StateMetaTbs,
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
pub use error::{
    AllowancePhase, FilesystemCause, FilesystemFailure, StorageError, filesystem_rejected,
};
pub use fault::{StorageFaultBoundary, StorageFaultCase, StorageFaultInjector, StorageFaultSite};
pub use federation_records::{
    COORDINATOR_RESULT_KIND, CoordinatorResultRecord, DeliveryCursorRecord, FederationOriginRecord,
    FederationPeerRecord, ORIGIN_RECORD_KIND, OUTBOX_EVENT_KIND, OriginKeyParts, OriginRowStatus,
    OutboxEventRecord, OutboxKeyParts, PEER_RECORD_KIND, PROJECTION_ENTRY_KIND,
    PROJECTION_MARKER_KIND, PeerPhase, ProjectionEntryRecord, ProjectionGenerationState,
    ProjectionKeyParts, ProjectionMarkerRecord, origin_key, outbox_key, outbox_range,
    parse_origin_key, parse_outbox_key, parse_projection_key, peer_key, projection_entry_key,
    projection_marker_key, projection_range, request_result_key,
};
pub use initialize::{
    InitialStorageRecord, StorageInitializationConfig, StorageInitializationOutcome,
    initialize_storage,
};
pub use integrity::{
    INTEGRITY_CHECKPOINT_BYTES, IntegrityCheckpoint, IntegrityCheckpointTbs, IntegrityManifest,
    IntegrityManifestTbs, IntegrityRecordMutation, IntegrityRecordVersion, logical_meta_charge,
    logical_record_charge,
};
pub use login_index::{
    LOGIN_INDEX_KEY_STATE_KEY, LoginIndexKeyState, LoginIndexLookupSchedule, LoginIndexStoredKey,
    LoginIndexTransitionBatch, LoginIndexValue, LoginIndexValueKind,
};
pub use mutation::{
    CommitOutcome, CommitReceipt, CommittedRecord, ExistingRecord, MAX_RANGE_READ_BYTES, ReadPlan,
    ReadRecord, ReadResult, RecordMutation, StorageAccountingLimits, StorageMutationBatch,
    StorageMutationHead,
};
pub use owner::{StorageCompletion, StorageControl, StorageOwner, StoragePort, StorageShutdown};
pub use platform::{
    BackupDestination, BackupDirectoryReader, FilesystemCapacity, InspectionStateDirectory,
    StateDirectory, rename_path_no_replace,
};
pub use records::{
    KEY_CHECK_STORED_KEY, MAX_DOMAIN_RECORD_BODY_BYTES, MAX_RECORD_REFERENCES,
    PersistentRecordValue, ProtocolRecordBody, RecordCodecKind, RecordReference,
    STATE_META_STORED_KEY, StoredKeyShape, TableSchema, table_schema, table_schemas,
    validate_record_plaintext,
};
pub(crate) use recovery::{RecoveryDisposition, classify_recovery_state};
pub use restore::{
    RestoreCommandReceipt, RestoreCommandRequest, execute_restore_command, is_restore_unfinished,
    restored_record,
};
pub use schema::{
    MAX_BULK_ROWS, MAX_NONCE_DRAWS, MAX_OPAQUE_KEY_BYTES, MAX_STORAGE_TRANSACTION_PHYSICAL_GROWTH,
    MAX_STORED_KEY_BYTES, MAX_TRACKED_MUTATIONS, SCHEMA_GENERATION, StoredKey, TableId,
};
pub use scratch::{SCRATCH_SLICE_BYTES, SCRATCH_SLICE_ROWS, ScratchUsage};
pub use sealed::{
    MAX_SEALED_RECORD_BYTES, MIN_SEALED_RECORD_BYTES, SealedRecord, StorageSealContext,
};

pub(crate) use bulk::BulkWriteKind;
pub(crate) use control::{DATABASE_HEADER_BYTES, NONCE_RESERVATION_BYTES};
pub(crate) use integrity::{
    MAX_INTEGRITY_PLAINTEXT_BYTES, ROW_OVERHEAD_BYTES, compute_tracked_state_digest,
};
pub(crate) use platform::BackupOutput;
pub(crate) use records::{MAX_PROTOCOL_BODY_BYTES, validate_sealed_record};
pub(crate) use schema::DATABASE_FORMAT;
