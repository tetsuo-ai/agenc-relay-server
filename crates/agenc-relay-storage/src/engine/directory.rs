//! The directory of a database, opened for the relay or only to look at it.

use std::fs::File;

use super::StorageEngine;
use crate::platform::FilesystemCapacity;
use crate::redb_store::RedbStore;
use crate::scratch::ScratchLocation;
use crate::{
    FilesystemCause, InspectionStateDirectory, StateDirectory, StorageEngineLimits, StorageError,
    StorageFaultInjector,
};

pub(super) enum EngineStateDirectory {
    Writable(StateDirectory),
    Inspection(InspectionStateDirectory),
}

impl EngineStateDirectory {
    /// Returns the directory if the database may change.
    pub(super) const fn writable(&self) -> Result<&StateDirectory, StorageError> {
        match self {
            Self::Writable(directory) => Ok(directory),
            Self::Inspection(_) => Err(StorageError::FilesystemRejected(
                FilesystemCause::PermissionRejected,
            )),
        }
    }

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

    pub(super) fn capacity(
        &self,
        limits: &StorageEngineLimits,
    ) -> Result<FilesystemCapacity, StorageError> {
        match self {
            Self::Writable(directory) => directory.capacity(limits),
            Self::Inspection(directory) => directory.capacity(limits),
        }
    }

    pub(super) fn pending_construction(&self) -> Result<u64, StorageError> {
        match self {
            Self::Writable(directory) => directory.pending_construction(),
            Self::Inspection(directory) => directory.pending_construction(),
        }
    }

    /// Makes the file of a scratch. Without the right to write it never has a name.
    pub(super) fn scratch_location(&self) -> Result<ScratchLocation, StorageError> {
        match self {
            Self::Writable(directory) => directory.create_recovery_scratch(),
            Self::Inspection(directory) => directory.create_anonymous_scratch(),
        }
    }
}

impl StorageEngine {
    /// Refuses if the disk has too little room above the reserve for an operation, or for a
    /// transaction of a scratch, which may take as much.
    pub(super) fn require_room(&self) -> Result<(), StorageError> {
        self.state_directory
            .capacity(&self.limits)?
            .require_growth()
    }
}
