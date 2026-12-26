//! The limits of a database, and how a reload changes them while the engine runs.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use crate::StorageError;

pub(super) const MAX_RETAINED_MANIFESTS: u64 = 1_000_000;
pub(super) const MAX_RETAINED_MANIFEST_BYTES: u64 = 4_294_967_296;
pub(super) const MIN_STORAGE_BYTES: u64 = 1_073_741_824;
pub(super) const MAX_STORAGE_BYTES: u64 = 1_099_511_627_776;
pub(super) const MIN_FIXED_RESERVE_BYTES: u64 = 67_108_864;
pub(super) const MIN_CHECKPOINT_MANIFESTS: u64 = 10_000;

/// Runtime limits enforced at the final durable storage boundary.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StorageEngineLimits {
    /// redb cache allocation in bytes.
    pub redb_cache_bytes: usize,
    /// Fixed free-space reserve.
    pub fixed_reserve_bytes: u64,
    /// Percentage free-space reserve.
    pub reserve_percent: u8,
    /// Logical database maximum.
    pub database_max_bytes: u64,
    /// Exact backup-stream maximum.
    pub backup_max_bytes: u64,
    /// Soft manifest count that starts a checkpoint scan.
    pub integrity_checkpoint_manifests: u64,
}

impl StorageEngineLimits {
    /// Validates every storage limit against its supported range.
    pub const fn validate(self) -> Result<Self, StorageError> {
        if !storage_limits_are_valid(self)
            || !reserve_limits_are_valid(self)
            || !checkpoint_limit_is_valid(self)
        {
            return Err(StorageError::LimitExceeded);
        }
        Ok(self)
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
    /// Validates one coherent live storage-limit view.
    pub const fn new(
        database_max_bytes: u64,
        backup_max_bytes: u64,
        integrity_checkpoint_manifests: u64,
    ) -> Result<Self, StorageError> {
        let candidate = Self {
            database_max_bytes,
            backup_max_bytes,
            integrity_checkpoint_manifests,
        };
        if candidate.database_max_bytes < MIN_STORAGE_BYTES
            || candidate.database_max_bytes > MAX_STORAGE_BYTES
            || candidate.backup_max_bytes < MIN_STORAGE_BYTES
            || candidate.backup_max_bytes > MAX_STORAGE_BYTES
            || candidate.database_max_bytes > candidate.backup_max_bytes
            || candidate.integrity_checkpoint_manifests < MIN_CHECKPOINT_MANIFESTS
            || candidate.integrity_checkpoint_manifests > MAX_RETAINED_MANIFESTS
        {
            return Err(StorageError::LimitExceeded);
        }
        Ok(candidate)
    }

    pub(crate) const fn from_engine(limits: StorageEngineLimits) -> Result<Self, StorageError> {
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

    /// Returns the logical database ceiling.
    #[must_use]
    pub const fn database_max_bytes(self) -> u64 {
        self.database_max_bytes
    }

    /// Returns the exact backup-stream ceiling.
    #[must_use]
    pub const fn backup_max_bytes(self) -> u64 {
        self.backup_max_bytes
    }

    /// Returns the retained-manifest checkpoint target.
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

const fn storage_limits_are_valid(limits: StorageEngineLimits) -> bool {
    limits.redb_cache_bytes != 0
        && limits.database_max_bytes >= MIN_STORAGE_BYTES
        && limits.database_max_bytes <= MAX_STORAGE_BYTES
        && limits.backup_max_bytes >= MIN_STORAGE_BYTES
        && limits.backup_max_bytes <= MAX_STORAGE_BYTES
        && limits.database_max_bytes <= limits.backup_max_bytes
}

const fn reserve_limits_are_valid(limits: StorageEngineLimits) -> bool {
    limits.fixed_reserve_bytes >= MIN_FIXED_RESERVE_BYTES
        && limits.fixed_reserve_bytes <= MAX_STORAGE_BYTES
        && limits.reserve_percent != 0
        && limits.reserve_percent <= 25
}

const fn checkpoint_limit_is_valid(limits: StorageEngineLimits) -> bool {
    limits.integrity_checkpoint_manifests >= MIN_CHECKPOINT_MANIFESTS
        && limits.integrity_checkpoint_manifests <= MAX_RETAINED_MANIFESTS
}
