//! What the engine tells others about the database.

use agenc_relay_crypto::DatabaseBinding;
use agenc_relay_types::RecoveryEpoch;

use crate::{StorageError, TableId};

/// The figures of the storage at one moment, for operators.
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
}

impl StorageStatistics {
    /// Returns the bytes of all records.
    #[must_use]
    pub const fn logical_database_bytes(self) -> u64 {
        self.logical_database_bytes
    }

    /// Returns the bytes of all bulk rows. The limit of the database counts them too.
    #[must_use]
    pub const fn bulk_database_bytes(self) -> u64 {
        self.bulk_database_bytes
    }

    /// Returns the length of a backup.
    #[must_use]
    pub const fn backup_stream_bytes(self) -> u64 {
        self.backup_stream_bytes
    }

    /// Returns all figures in the order in which `STATS STORAGE` shows them.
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

/// The counters of the database after the installation of a checkpoint.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CheckpointReceipt {
    /// The number of the last manifest that the checkpoint covers.
    pub cut_manifest_sequence: u64,
    /// The number of the last manifest at the installation.
    pub installation_manifest_sequence: u64,
    /// The storage commit sequence after the installation.
    pub storage_commit_sequence: u64,
    /// The state generation. A checkpoint does not change it.
    pub state_generation: u64,
    /// Bytes of all records after the installation.
    pub logical_database_bytes: u64,
    /// Length of a backup after the installation.
    pub backup_stream_bytes: u64,
}

/// What has become of a checkpoint.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CheckpointOutcome {
    /// Nothing has changed since the last one.
    NotNeeded,
    /// The checkpoint is on the disk.
    Installed(CheckpointReceipt),
    /// There is no new checkpoint, and the storage goes on.
    Rejected(StorageError),
    /// Nobody knows whether the checkpoint is stored. Only a new start of the storage finds out.
    Indeterminate,
}

/// What a start has found in the database.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RecoveredStorageState {
    pub(super) table_record_counts: [u64; TableId::ALL.len()],
    pub(super) state_generation: u64,
    pub(super) storage_commit_sequence: u64,
    pub(super) logical_database_bytes: u64,
    pub(super) bulk_database_bytes: u64,
    pub(super) backup_stream_bytes: u64,
    pub(super) database_binding: DatabaseBinding,
    pub(super) storage_key_generation: u32,
    pub(super) recovery_epoch: RecoveryEpoch,
    pub(super) restored_backup_time: Option<u64>,
}

impl RecoveredStorageState {
    /// Returns the bytes of all records.
    #[must_use]
    pub const fn logical_database_bytes(&self) -> u64 {
        self.logical_database_bytes
    }

    /// Returns the bytes of all bulk rows.
    #[must_use]
    pub const fn bulk_database_bytes(&self) -> u64 {
        self.bulk_database_bytes
    }

    /// Returns the length of a backup.
    #[must_use]
    pub const fn backup_stream_bytes(&self) -> u64 {
        self.backup_stream_bytes
    }

    /// Returns the identity of the database, to which every sealed record is bound.
    #[must_use]
    pub const fn database_binding(&self) -> DatabaseBinding {
        self.database_binding
    }

    /// Returns the generation of the key that seals the records.
    #[must_use]
    pub const fn storage_key_generation(&self) -> u32 {
        self.storage_key_generation
    }

    /// Returns the recovery epoch. A restored database has a new one.
    #[must_use]
    pub const fn recovery_epoch(&self) -> RecoveryEpoch {
        self.recovery_epoch
    }

    /// Returns when the backup was made from which this database was restored, in Unix seconds.
    #[must_use]
    pub const fn restored_backup_time(&self) -> Option<u64> {
        self.restored_backup_time
    }

    /// Returns the number of rows of a table. The rows of bulk tables are not counted.
    #[must_use]
    pub fn table_record_count(&self, table: TableId) -> u64 {
        self.table_record_counts
            .get(usize::from(table.as_u16()))
            .copied()
            .unwrap_or(0)
    }

    /// Returns the state generation.
    #[must_use]
    pub const fn state_generation(&self) -> u64 {
        self.state_generation
    }

    /// Returns the storage commit sequence.
    #[must_use]
    pub const fn storage_commit_sequence(&self) -> u64 {
        self.storage_commit_sequence
    }
}
