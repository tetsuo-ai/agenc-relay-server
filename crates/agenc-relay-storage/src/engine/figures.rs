//! What the engine tells others about the database.

use agenc_relay_crypto::DatabaseBinding;
use agenc_relay_types::RecoveryEpoch;

use crate::scratch::ScratchUsage;
use crate::{FilesystemCapacity, StorageError, TableId};

/// One coherent, input-free storage-owner sample for authenticated
/// administrative statistics.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StorageStatistics {
    pub(super) logical_database_bytes: u64,
    pub(super) bulk_database_bytes: u64,
    pub(super) database_file_bytes: u64,
    pub(super) database_max_bytes: u64,
    pub(super) backup_stream_bytes: u64,
    pub(super) backup_max_bytes: u64,
    pub(super) state_generation: u64,
    pub(super) manifest_sequence: u64,
    pub(super) storage_commit_sequence: u64,
    pub(super) nonces_reserved: u64,
    pub(super) checkpoint_manifest_sequence: u64,
    pub(super) filesystem_available_bytes: u64,
    pub(super) filesystem_reserve_bytes: u64,
    pub(super) pending_storage_constructions: u64,
    pub(super) last_operation_charged_bytes: u64,
    pub(super) deferred_cleanup_pending: bool,
    pub(super) reclaimed_pages_since_open: u64,
}

impl StorageStatistics {
    /// Returns the exact committed logical database charge.
    #[must_use]
    pub const fn logical_database_bytes(self) -> u64 {
        self.logical_database_bytes
    }

    /// Returns the bytes of all bulk rows, which share the database limit with the logical
    /// charge.
    #[must_use]
    pub const fn bulk_database_bytes(self) -> u64 {
        self.bulk_database_bytes
    }

    /// Returns the exact encoded backup-stream length.
    #[must_use]
    pub const fn backup_stream_bytes(self) -> u64 {
        self.backup_stream_bytes
    }

    /// Returns the fresh filesystem-availability sample.
    #[must_use]
    pub const fn filesystem_available_bytes(self) -> u64 {
        self.filesystem_available_bytes
    }

    /// Returns the effective filesystem reserve.
    #[must_use]
    pub const fn filesystem_reserve_bytes(self) -> u64 {
        self.filesystem_reserve_bytes
    }

    /// Returns the bytes the last completed durable operation charged against its physical
    /// growth allowance `G`: its guard headroom and every redb allocation of its transactions.
    #[must_use]
    pub const fn last_operation_charged_bytes(self) -> u64 {
        self.last_operation_charged_bytes
    }

    /// Reports whether the next durable operation ends with a deferred cleanup: always at the
    /// open, when the last cleanup is long enough ago, and when it was refused or has left
    /// freed-page records eligible for reclaiming. Records a live reader still needs are not
    /// eligible; they are reclaimed by the first cleanup after the reader releases.
    #[must_use]
    pub const fn deferred_cleanup_pending(self) -> bool {
        self.deferred_cleanup_pending
    }

    /// Returns the pages the deferred cleanups of this open returned to the allocator.
    #[must_use]
    pub const fn reclaimed_pages_since_open(self) -> u64 {
        self.reclaimed_pages_since_open
    }

    /// Returns values in the normative `STATS STORAGE` field order.
    #[must_use]
    pub const fn values(self) -> [u64; 14] {
        [
            self.logical_database_bytes,
            self.bulk_database_bytes,
            self.database_file_bytes,
            self.database_max_bytes,
            self.backup_stream_bytes,
            self.backup_max_bytes,
            self.state_generation,
            self.manifest_sequence,
            self.storage_commit_sequence,
            self.nonces_reserved,
            self.checkpoint_manifest_sequence,
            self.filesystem_available_bytes,
            self.filesystem_reserve_bytes,
            self.pending_storage_constructions,
        ]
    }
}

/// Exact counters committed by one installed integrity checkpoint.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CheckpointReceipt {
    /// Manifest sequence covered by the immutable checkpoint cut.
    pub cut_manifest_sequence: u64,
    /// Manifest sequence present when the checkpoint was installed.
    pub installation_manifest_sequence: u64,
    /// Resulting authenticated storage commit sequence.
    pub storage_commit_sequence: u64,
    /// Unchanged logical state generation at installation.
    pub state_generation: u64,
    /// Resulting exact logical database charge.
    pub logical_database_bytes: u64,
    /// Resulting exact encoded backup-stream length.
    pub backup_stream_bytes: u64,
}

/// Closed result of one explicit integrity-checkpoint request.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CheckpointOutcome {
    /// The active checkpoint already covers the current manifest head.
    NotNeeded,
    /// The checkpoint is on the disk.
    Installed(CheckpointReceipt),
    /// The irreversible checkpoint transaction was proven not to have begun.
    Rejected(StorageError),
    /// Persistence may have occurred and startup reconciliation is required.
    Indeterminate,
}

/// Bounded state reconstructed before the storage owner accepts requests.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RecoveredStorageState {
    pub(super) table_record_counts: [u64; TableId::ALL.len()],
    pub(super) state_generation: u64,
    pub(super) storage_commit_sequence: u64,
    pub(super) manifest_sequence: u64,
    pub(super) logical_database_bytes: u64,
    pub(super) bulk_database_bytes: u64,
    pub(super) backup_stream_bytes: u64,
    pub(super) database_binding: DatabaseBinding,
    pub(super) storage_key_generation: u32,
    pub(super) recovery_epoch: RecoveryEpoch,
    pub(super) restored_backup_time: Option<u64>,
    pub(super) capacity: FilesystemCapacity,
    pub(super) database_repaired: bool,
    pub(super) verification_scratch: ScratchUsage,
    pub(super) reference_scratch: ScratchUsage,
}

impl RecoveredStorageState {
    /// Returns the exact committed logical database charge.
    #[must_use]
    pub const fn logical_database_bytes(&self) -> u64 {
        self.logical_database_bytes
    }

    /// Returns the bytes of all bulk rows.
    #[must_use]
    pub const fn bulk_database_bytes(&self) -> u64 {
        self.bulk_database_bytes
    }

    /// Returns the exact committed backup stream length.
    #[must_use]
    pub const fn backup_stream_bytes(&self) -> u64 {
        self.backup_stream_bytes
    }

    /// Returns the immutable record-encryption binding of the open database.
    #[must_use]
    pub const fn database_binding(&self) -> DatabaseBinding {
        self.database_binding
    }

    /// Returns the current record-key generation of the open database.
    #[must_use]
    pub const fn storage_key_generation(&self) -> u32 {
        self.storage_key_generation
    }

    /// Returns the authenticated recovery epoch advertised during onboarding.
    #[must_use]
    pub const fn recovery_epoch(&self) -> RecoveryEpoch {
        self.recovery_epoch
    }

    /// Returns when the backup was made from which this database was restored, in Unix seconds.
    #[must_use]
    pub const fn restored_backup_time(&self) -> Option<u64> {
        self.restored_backup_time
    }

    /// Reports whether this open had to repair the database's allocator state, which a close
    /// that persisted it within its allowance makes unnecessary and a refused or interrupted
    /// close leaves to the open, exactly as a crash does.
    #[must_use]
    pub const fn database_repaired(&self) -> bool {
        self.database_repaired
    }

    /// Returns the exact row count reconstructed for one numbered table. The rows of bulk tables
    /// are not counted.
    #[must_use]
    pub fn table_record_count(&self, table: TableId) -> u64 {
        self.table_record_counts
            .get(usize::from(table.as_u16()))
            .copied()
            .unwrap_or(0)
    }

    /// Returns the durable logical state generation.
    #[must_use]
    pub const fn state_generation(&self) -> u64 {
        self.state_generation
    }

    /// Returns the durable storage commit sequence.
    #[must_use]
    pub const fn storage_commit_sequence(&self) -> u64 {
        self.storage_commit_sequence
    }

    /// Returns the durable integrity-manifest sequence.
    #[must_use]
    pub const fn manifest_sequence(&self) -> u64 {
        self.manifest_sequence
    }

    /// Returns the startup filesystem capacity sample.
    #[must_use]
    pub const fn capacity(&self) -> FilesystemCapacity {
        self.capacity
    }

    /// Returns the metered scratch of the startup integrity reconstruction.
    #[must_use]
    pub const fn verification_scratch(&self) -> ScratchUsage {
        self.verification_scratch
    }

    /// Returns the metered scratch of the startup reference validation.
    #[must_use]
    pub const fn reference_scratch(&self) -> ScratchUsage {
        self.reference_scratch
    }
}
