//! The limits of a database, and how a reload changes them while the engine runs.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use crate::StorageError;

/// Most manifests behind the last checkpoint. A start has to read all of them.
pub(super) const MAX_RETAINED_MANIFESTS: u64 = 1_000_000;
/// Most bytes that these manifests may have.
pub(super) const MAX_RETAINED_MANIFEST_BYTES: u64 = 4_294_967_296;
pub(super) const MIN_STORAGE_BYTES: u64 = 1_073_741_824;
pub(super) const MAX_STORAGE_BYTES: u64 = 1_099_511_627_776;
pub(super) const MIN_FIXED_RESERVE_BYTES: u64 = 67_108_864;
pub(super) const MIN_CHECKPOINT_MANIFESTS: u64 = 10_000;

/// The limits of a database. The configuration sets them.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StorageEngineLimits {
    /// Size of the cache of the engine.
    pub redb_cache_bytes: usize,
    /// Bytes of the file system that stay free.
    pub fixed_reserve_bytes: u64,
    /// The same in percent. The larger of both counts.
    pub reserve_percent: u8,
    /// Most bytes of records and bulk rows together.
    pub database_max_bytes: u64,
    /// Greatest length of a backup.
    pub backup_max_bytes: u64,
    /// The number of manifests after which the next checkpoint begins.
    pub integrity_checkpoint_manifests: u64,
}

impl StorageEngineLimits {
    /// Refuses limits out of their range.
    pub fn validate(self) -> Result<Self, StorageError> {
        StorageRuntimeLimits::from_engine(self)?;
        let is_valid = self.redb_cache_bytes != 0
            && (MIN_FIXED_RESERVE_BYTES..=MAX_STORAGE_BYTES).contains(&self.fixed_reserve_bytes)
            && (1..=25).contains(&self.reserve_percent);
        if is_valid {
            Ok(self)
        } else {
            Err(StorageError::LimitExceeded)
        }
    }
}

/// The limits that a reload can change.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StorageRuntimeLimits {
    pub(super) database_max_bytes: u64,
    backup_max_bytes: u64,
    integrity_checkpoint_manifests: u64,
}

impl StorageRuntimeLimits {
    /// Refuses limits out of their range, and a database that would not fit into a backup.
    pub fn new(
        database_max_bytes: u64,
        backup_max_bytes: u64,
        integrity_checkpoint_manifests: u64,
    ) -> Result<Self, StorageError> {
        let is_valid = (MIN_STORAGE_BYTES..=backup_max_bytes).contains(&database_max_bytes)
            && backup_max_bytes <= MAX_STORAGE_BYTES
            && (MIN_CHECKPOINT_MANIFESTS..=MAX_RETAINED_MANIFESTS)
                .contains(&integrity_checkpoint_manifests);
        if !is_valid {
            return Err(StorageError::LimitExceeded);
        }
        Ok(Self {
            database_max_bytes,
            backup_max_bytes,
            integrity_checkpoint_manifests,
        })
    }

    pub(super) fn from_engine(limits: StorageEngineLimits) -> Result<Self, StorageError> {
        Self::new(
            limits.database_max_bytes,
            limits.backup_max_bytes,
            limits.integrity_checkpoint_manifests,
        )
    }

    /// Changes the limits of an engine, and tells whether any of them was another one.
    pub(super) fn install_into(self, limits: &mut StorageEngineLimits) -> bool {
        let changed = StorageEngineLimits {
            database_max_bytes: self.database_max_bytes,
            backup_max_bytes: self.backup_max_bytes,
            integrity_checkpoint_manifests: self.integrity_checkpoint_manifests,
            ..*limits
        };
        std::mem::replace(limits, changed) != changed
    }

    /// Returns the most bytes of records and bulk rows together.
    #[must_use]
    pub const fn database_max_bytes(self) -> u64 {
        self.database_max_bytes
    }

    /// Returns the greatest length of a backup.
    #[must_use]
    pub const fn backup_max_bytes(self) -> u64 {
        self.backup_max_bytes
    }

    /// Returns the number of manifests after which the next checkpoint begins.
    #[must_use]
    pub const fn integrity_checkpoint_manifests(self) -> u64 {
        self.integrity_checkpoint_manifests
    }
}

/// What the state owner sees and changes of an engine while it runs.
#[derive(Clone)]
pub(crate) struct EngineControl {
    limits: Arc<Mutex<StorageRuntimeLimits>>,
    /// Whether the scan of a checkpoint has ended, so that it can be installed.
    checkpoint_ready: Arc<AtomicBool>,
}

impl EngineControl {
    pub(super) fn new(limits: StorageRuntimeLimits) -> Self {
        Self {
            limits: Arc::new(Mutex::new(limits)),
            checkpoint_ready: Arc::new(AtomicBool::new(false)),
        }
    }

    pub(super) fn limits(&self) -> StorageRuntimeLimits {
        *self.lock_limits()
    }

    /// The engine takes the new limits over with the next request.
    pub(crate) fn set_limits(&self, limits: StorageRuntimeLimits) {
        *self.lock_limits() = limits;
    }

    fn lock_limits(&self) -> MutexGuard<'_, StorageRuntimeLimits> {
        self.limits.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn is_checkpoint_ready(&self) -> bool {
        self.checkpoint_ready.load(Ordering::Acquire)
    }

    pub(super) fn set_checkpoint_ready(&self, is_ready: bool) {
        self.checkpoint_ready.store(is_ready, Ordering::Release);
    }
}
