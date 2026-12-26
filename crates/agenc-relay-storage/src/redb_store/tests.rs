//! Tests of the store, and the files that they work with.
#![forbid(unsafe_code)]

use std::fs;
use std::fs::OpenOptions;
use std::io::Error as IoError;
use std::ops::Bound::Unbounded;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use agenc_relay_crypto::StorageDigest;
use agenc_relay_types::DatabaseId;
use redb::{AllocationAllowance, MultimapTableDefinition};

use super::reading::{require_next_key, validate_row_shape};
use super::references::ReferenceScratch;
use super::reversal::{
    RECOVERY_SCRATCH_TABLE, RecoveryScratch, decode_present_version, decode_scratch_key,
    encode_present_version, scratch_key,
};
use super::writing::{REPLACED_BYTES_DELETED, RedbCommitFailure, RedbWrite};
use super::*;
use crate::bounded::MaintenanceOutcome;
use crate::scratch::{ScratchAdmission, ScratchLocation};
use crate::{
    AllowancePhase, BulkWrite, IntegrityManifest, IntegrityManifestTbs, IntegrityRecordMutation,
    IntegrityRecordVersion, MAX_SEALED_RECORD_BYTES, MAX_STORED_KEY_BYTES, RecordReference,
    StorageFaultBoundary, StorageFaultSite, StoredKey,
};

mod opening;
mod reading;
mod references;
mod reversal;
mod snapshots;
mod writing;

static NEXT_TEST_DIRECTORY: AtomicU64 = AtomicU64::new(0);

struct TestDirectory {
    path: PathBuf,
}

impl TestDirectory {
    fn create(label: &str) -> Result<Self, StorageError> {
        let sequence = NEXT_TEST_DIRECTORY.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "agenc-redb-store-{label}-{}-{sequence}",
            std::process::id()
        ));
        fs::create_dir(&path).map_err(|_| StorageError::DatabaseRejected)?;
        Ok(Self { path })
    }

    fn create_file(&self, name: &str) -> Result<File, StorageError> {
        OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(self.path.join(name))
            .map_err(|_| StorageError::DatabaseRejected)
    }

    fn open_directory(&self) -> Result<File, StorageError> {
        File::open(&self.path).map_err(|_| StorageError::DatabaseRejected)
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TestDirectory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

impl RedbStore {
    /// Whether every page is right, and used as the engine has noted it.
    pub(crate) fn has_right_pages(&mut self) -> Result<bool, StorageError> {
        match &mut self.database {
            RedbDatabase::Writable(database) => database.check_integrity().map_err(database_error),
            RedbDatabase::ReadOnly(_) => Err(StorageError::DatabaseRejected),
        }
    }
}

fn open_store(label: &str) -> Result<(TestDirectory, RedbStore), StorageError> {
    let directory = TestDirectory::create(label)?;
    let file = directory.create_file("state.redb")?;
    let store = RedbStore::open_with_faults(file, 1_048_576, StorageFaultInjector::disabled())?;
    Ok((directory, store))
}

/// The whole allowance, which every ordinary test transaction fits.
fn full_allowance() -> AllocationAllowance {
    AllocationAllowance::new(crate::MAX_STORAGE_TRANSACTION_PHYSICAL_GROWTH)
}

fn certain(failure: RedbCommitFailure) -> StorageError {
    match failure {
        RedbCommitFailure::Rejected(error) => error,
        RedbCommitFailure::Indeterminate => StorageError::DatabaseRejected,
    }
}

fn initialize(store: &RedbStore, writes: &[RedbWrite<'_>]) -> Result<(), StorageError> {
    store
        .initialize_database(b"header", b"reservation", writes, full_allowance())
        .map(|_| ())
        .map_err(certain)
}

/// Admits every scratch transaction: these tests exercise the scratch itself, not the gate.
struct AlwaysAdmit;

impl ScratchAdmission for AlwaysAdmit {
    fn admit_scratch(&self, _allowance: AllocationAllowance) -> Result<(), StorageError> {
        Ok(())
    }
}

fn scratch(directory: &TestDirectory, name: &str) -> Result<ScratchLocation, StorageError> {
    Ok(ScratchLocation::Exclusive {
        file: directory.create_file(name)?,
        directory: directory.open_directory()?,
        name: name.to_owned(),
    })
}

/// Stores manifests of `bytes` bytes under these numbers.
fn store_manifests(
    store: &RedbStore,
    numbers: std::ops::RangeInclusive<u64>,
    bytes: usize,
) -> Result<(), StorageError> {
    let record = vec![7; bytes];
    let keys = numbers.map(u64::to_be_bytes).collect::<Vec<_>>();
    let writes = keys
        .iter()
        .map(|key| RedbWrite {
            table: TableId::IntegrityManifest,
            key,
            value: Some(&record),
        })
        .collect::<Vec<_>>();
    store
        .commit_records(&writes, b"reservation", full_allowance())
        .map(|_| ())
        .map_err(certain)
}

fn reopen_store(directory: &TestDirectory, name: &str) -> Result<RedbStore, StorageError> {
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(directory.path().join(name))
        .map_err(|_| StorageError::DatabaseRejected)?;
    RedbStore::open_with_faults(file, 1_048_576, StorageFaultInjector::disabled())
}
