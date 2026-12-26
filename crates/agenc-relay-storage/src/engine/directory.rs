//! The files of a database, opened for the relay or only to look at them, and the room beside them.

use std::fs::File;

use redb::AllocationAllowance;

use super::StorageEngine;
use crate::redb_store::RedbStore;
use crate::scratch::{ScratchAdmission, ScratchLocation};
use crate::{
    FilesystemCapacity, InspectionStateDirectory, StateDirectory, StorageError,
    StorageFaultInjector,
};

pub(super) enum EngineStateDirectory {
    Writable(StateDirectory),
    Inspection(InspectionStateDirectory),
}

impl EngineStateDirectory {
    pub(super) fn open_store(&self, cache_bytes: usize) -> Result<RedbStore, StorageError> {
        match self {
            Self::Writable(directory) => RedbStore::open_with_faults(
                directory.open_database_file()?,
                cache_bytes,
                directory.faults(),
            ),
            Self::Inspection(directory) => {
                RedbStore::open_read_only(&directory.database_descriptor_path(), cache_bytes)
            }
        }
    }

    pub(super) fn open_database_file(&self) -> Result<File, StorageError> {
        match self {
            Self::Writable(directory) => directory.open_database_file(),
            Self::Inspection(directory) => directory.open_database_file(),
        }
    }

    pub(super) fn faults(&self) -> StorageFaultInjector {
        match self {
            Self::Writable(directory) => directory.faults(),
            Self::Inspection(_) => StorageFaultInjector::disabled(),
        }
    }

    pub(super) fn read_guard(&self, expected_bytes: usize) -> Result<Vec<u8>, StorageError> {
        match self {
            Self::Writable(directory) => directory.read_guard(expected_bytes),
            Self::Inspection(directory) => directory.read_guard(expected_bytes),
        }
    }

    pub(super) fn replace_guard(&self, bytes: &[u8]) -> Result<(), StorageError> {
        match self {
            Self::Writable(directory) => directory.replace_guard(bytes),
            Self::Inspection(_) => Err(StorageError::FilesystemRejected(
                crate::FilesystemCause::PermissionRejected,
            )),
        }
    }

    pub(super) fn capacity(
        &self,
        fixed_reserve_bytes: u64,
        reserve_percent: u8,
    ) -> Result<FilesystemCapacity, StorageError> {
        match self {
            Self::Writable(directory) => directory.capacity(fixed_reserve_bytes, reserve_percent),
            Self::Inspection(directory) => directory.capacity(fixed_reserve_bytes, reserve_percent),
        }
    }

    pub(super) fn pending_construction(&self) -> Result<u64, StorageError> {
        match self {
            Self::Writable(directory) => directory.pending_construction(),
            Self::Inspection(directory) => directory.pending_construction(),
        }
    }

    /// The fundamental block size of the state filesystem, the granularity at which the
    /// guard temporaries and the database file grow.
    pub(super) fn block_size(&self) -> u64 {
        match self {
            Self::Writable(directory) => directory.block_size(),
            Self::Inspection(directory) => directory.block_size(),
        }
    }

    pub(super) fn admit_transaction(
        &self,
        fixed_reserve_bytes: u64,
        reserve_percent: u8,
    ) -> Result<FilesystemCapacity, StorageError> {
        match self {
            Self::Writable(directory) => {
                directory.admit_transaction(fixed_reserve_bytes, reserve_percent)
            }
            Self::Inspection(_) => Err(StorageError::FilesystemRejected(
                crate::FilesystemCause::PermissionRejected,
            )),
        }
    }

    /// Creates the private scratch entry a verification writes: a create-exclusive mode-0600
    /// file of the state directory removed through its retained descriptor, or, without
    /// writer authority, an anonymous inode on the same filesystem.
    pub(super) fn scratch_location(&self) -> Result<ScratchLocation, StorageError> {
        match self {
            Self::Writable(directory) => directory.create_recovery_scratch(),
            Self::Inspection(directory) => Ok(ScratchLocation::Anonymous {
                file: directory.create_anonymous_scratch()?,
            }),
        }
    }

    pub(super) const fn installs_repairable_guard(&self) -> bool {
        matches!(self, Self::Writable(_))
    }
}

/// The exact-filesystem gate every scratch transaction passes immediately before it begins:
/// a fresh sample of the state filesystem must hold `R(F)` plus the transaction's allowance.
///
/// This repeats the arithmetic of [`StateDirectory::admit_transaction`] for an explicit
/// allowance and for both directory authorities, because inspection samples capacity without
/// holding the writer lock.
pub(super) struct ScratchGate<'a> {
    pub(super) directory: &'a EngineStateDirectory,
    pub(super) fixed_reserve_bytes: u64,
    pub(super) reserve_percent: u8,
}

impl ScratchAdmission for ScratchGate<'_> {
    fn admit_scratch(&self, allowance: AllocationAllowance) -> Result<(), StorageError> {
        let capacity = self
            .directory
            .capacity(self.fixed_reserve_bytes, self.reserve_percent)?;
        let required = capacity
            .reserve_bytes
            .checked_add(allowance.bytes())
            .ok_or(StorageError::Overflow)?;
        if capacity.available_bytes < required {
            return Err(StorageError::FilesystemRejected(
                crate::FilesystemCause::InsufficientCapacity,
            ));
        }
        Ok(())
    }
}

impl StorageEngine {
    /// The gate every scratch transaction of this engine passes: the state filesystem sampled
    /// afresh against the configured reserve plus the transaction's allowance.
    pub(super) fn scratch_gate(&self) -> ScratchGate<'_> {
        ScratchGate {
            directory: &self.state_directory,
            fixed_reserve_bytes: self.limits.fixed_reserve_bytes,
            reserve_percent: self.limits.reserve_percent,
        }
    }
}
