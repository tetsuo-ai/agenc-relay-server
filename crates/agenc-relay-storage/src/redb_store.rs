//! The only place that calls redb: one file with a fixed set of tables.
//!
//! Every transaction of the live database is on the disk before it returns, and it takes no more of
//! the disk than its allowance. It reports what it took, so that a piece of work with several
//! transactions can count them together. The temporary databases follow the rules of
//! [`crate::scratch`].

use std::fs::File;
use std::io::ErrorKind;
use std::os::unix::fs::FileExt as _;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use redb::{
    Database, DatabaseError, ReadOnlyDatabase, ReadTransaction, ReadableDatabase as _,
    TableDefinition,
};
use rustix::fs::{Advice, fadvise};

use crate::bounded::{LIVE_DATABASE_REGION_BYTES, live_database_builder, refusal_phase};
#[cfg(test)]
use crate::disk_log::DiskEvent;
use crate::scratch::{SCRATCH_SLICE_BYTES, SCRATCH_SLICE_ROWS};
use crate::{StorageError, StorageFaultInjector, TableId};

mod faults;
mod reading;
mod references;
mod reversal;
mod snapshot;
mod writing;

use faults::FaultingFileBackend;
pub(crate) use references::ReferenceScratch;
pub(crate) use reversal::RecoveryScratch;
pub(crate) use snapshot::SnapshotScan;
#[cfg(test)]
pub(crate) use writing::REPLACED_MANIFESTS_DELETED;
pub(crate) use writing::{BulkChange, RedbCommitFailure, RedbWrite};

const META_TABLE: TableDefinition<'static, &'static [u8], &'static [u8]> =
    TableDefinition::new("meta");

pub(crate) const HEADER_META_KEY: &[u8] = b"header/v1";
pub(crate) const RESERVATION_META_KEY: &[u8] = b"nonce-reservation/v1";

pub(crate) struct RedbStore {
    database: RedbDatabase,
    faults: StorageFaultInjector,
    publishing: Arc<AtomicBool>,
    repaired: Arc<AtomicBool>,
}

enum RedbDatabase {
    Writable(Database),
    ReadOnly(ReadOnlyDatabase),
}

impl RedbDatabase {
    fn begin_read(&self) -> Result<ReadTransaction, StorageError> {
        match self {
            Self::Writable(database) => database.begin_read(),
            Self::ReadOnly(database) => database.begin_read(),
        }
        .map_err(database_error)
    }

    fn writable(&self) -> Result<&Database, StorageError> {
        match self {
            Self::Writable(database) => Ok(database),
            Self::ReadOnly(_) => Err(StorageError::DatabaseRejected),
        }
    }

    /// An unbounded transaction, kept for the tests that shape a database the adapter refuses.
    #[cfg(test)]
    fn begin_write(&self) -> Result<redb::WriteTransaction, StorageError> {
        self.writable()?
            .begin_write()
            .map_err(|_| StorageError::DatabaseRejected)
    }
}

/// Whether a buffered slice has reached its row or byte budget.
fn slice_is_full(rows: usize, bytes: usize) -> bool {
    rows >= SCRATCH_SLICE_ROWS || bytes >= SCRATCH_SLICE_BYTES
}

impl RedbStore {
    pub(crate) fn open_with_faults(
        file: File,
        cache_bytes: usize,
        faults: StorageFaultInjector,
    ) -> Result<Self, StorageError> {
        if cache_bytes == 0 {
            return Err(StorageError::LimitExceeded);
        }
        require_bounded_region(&file)?;
        let mut builder = live_database_builder(cache_bytes);
        let repaired = Arc::new(AtomicBool::new(false));
        let observed_repair = Arc::clone(&repaired);
        let same_file = file.try_clone().map_err(crate::filesystem_rejected)?;
        #[cfg(test)]
        let log = faults.clone();
        // A repair calls this several times, and first before it looks at the pages.
        builder.set_repair_callback(move |session| {
            if observed_repair.swap(true, Ordering::AcqRel) {
                return;
            }
            // After a failed flush the system goes on to show changes that have not got to the disk
            // and that it will never write again. A repair that builds on them would lose the whole
            // database when the power fails. So the system forgets what it has of the file in its
            // memory, except for changes that it still has to write.
            if fadvise(&same_file, 0, None, Advice::DontNeed).is_err() {
                session.abort();
            }
            #[cfg(test)]
            log.record(|| DiskEvent::ForgetCache);
        });
        let publishing = Arc::new(AtomicBool::new(false));
        let database = if faults.is_enabled() {
            builder
                .create_with_backend(FaultingFileBackend::new(
                    file,
                    faults.clone(),
                    Arc::clone(&publishing),
                ))
                .map_err(database_error)?
        } else {
            builder.create_file(file).map_err(database_error)?
        };
        Ok(Self {
            database: RedbDatabase::Writable(database),
            faults,
            publishing,
            repaired,
        })
    }

    /// Reports whether this open had to repair the database, which a close that persisted
    /// its allocator state within its allowance makes unnecessary.
    pub(crate) fn opened_after_repair(&self) -> bool {
        self.repaired.load(Ordering::Acquire)
    }

    /// Whether the disk has failed. The database takes nothing more until it is opened again.
    pub(crate) fn has_failed(&self) -> bool {
        self.database.writable().is_ok_and(Database::has_failed)
    }

    pub(crate) fn open_read_only(
        descriptor_path: &std::path::Path,
        cache_bytes: usize,
    ) -> Result<Self, StorageError> {
        if cache_bytes == 0 {
            return Err(StorageError::LimitExceeded);
        }
        let file = File::open(descriptor_path).map_err(crate::filesystem_rejected)?;
        require_bounded_region(&file)?;
        let mut builder = redb::Builder::new();
        builder.set_cache_size(cache_bytes);
        let database = builder
            .open_read_only(descriptor_path)
            .map_err(|error| match error {
                DatabaseError::RepairAborted => StorageError::DatabaseNotClosed,
                error => database_error(error),
            })?;
        Ok(Self {
            database: RedbDatabase::ReadOnly(database),
            faults: StorageFaultInjector::disabled(),
            publishing: Arc::new(AtomicBool::new(false)),
            repaired: Arc::new(AtomicBool::new(false)),
        })
    }
}

fn table_definition(table: TableId) -> TableDefinition<'static, &'static [u8], &'static [u8]> {
    let definition = TableDefinition::new(table.name());
    // Each bulk row has a seal of its own, so a damaged page costs only the rows that are hit.
    if table.is_bulk() {
        definition.with_self_checked_rows()
    } else {
        definition
    }
}

/// The redb 4.2.0 file header fields that fix a database's region layout: the magic number,
/// then at fixed little-endian offsets the page size and the data pages per region.
const REDB_MAGIC: [u8; 9] = [b'r', b'e', b'd', b'b', 0x1A, 0x0A, 0xA9, 0x0D, 0x0A];
const REDB_PAGE_SIZE_OFFSET: u64 = 12;
const REDB_REGION_MAX_DATA_PAGES_OFFSET: u64 = 20;

/// Refuses an existing database whose header lays it out with regions larger than
/// [`LIVE_DATABASE_REGION_BYTES`], which the bounded allowance could never extend.
///
/// An empty file is a creation, which the builder lays out bounded; a file too short or
/// without the magic number is left for redb to reject. The region size is read exactly as
/// the vendored header parser reads it, so the check cannot disagree with the open.
fn require_bounded_region(file: &File) -> Result<(), StorageError> {
    let length = file.metadata().map_err(crate::filesystem_rejected)?.len();
    if length < REDB_REGION_MAX_DATA_PAGES_OFFSET + 4 {
        return Ok(());
    }
    let mut magic = [0_u8; 9];
    file.read_exact_at(&mut magic, 0)
        .map_err(crate::filesystem_rejected)?;
    if magic != REDB_MAGIC {
        return Ok(());
    }
    let mut field = [0_u8; 4];
    file.read_exact_at(&mut field, REDB_PAGE_SIZE_OFFSET)
        .map_err(crate::filesystem_rejected)?;
    let page_size = u64::from(u32::from_le_bytes(field));
    file.read_exact_at(&mut field, REDB_REGION_MAX_DATA_PAGES_OFFSET)
        .map_err(crate::filesystem_rejected)?;
    let region_bytes = u64::from(u32::from_le_bytes(field))
        .checked_mul(page_size)
        .ok_or(StorageError::Overflow)?;
    if region_bytes > LIVE_DATABASE_REGION_BYTES {
        return Err(StorageError::UnboundedRegion(region_bytes));
    }
    Ok(())
}

/// What an error of redb means for the live database. A file that is not as the relay has written it
/// is the same as a row that cannot be decoded: the database is damaged. Other errors come from
/// the disk or the operating system.
fn database_error(error: impl Into<redb::Error>) -> StorageError {
    match error.into() {
        redb::Error::Corrupted(_)
        | redb::Error::UpgradeRequired(_)
        | redb::Error::TableDoesNotExist(_) => StorageError::InvalidEncoding,
        // It does not begin like a database, or it is too short.
        redb::Error::Io(error)
            if matches!(
                error.kind(),
                ErrorKind::InvalidData | ErrorKind::UnexpectedEof
            ) =>
        {
            StorageError::InvalidEncoding
        }
        redb::Error::Allowance(refusal) => StorageError::AllowanceRefused(refusal_phase(refusal)),
        _ => StorageError::DatabaseRejected,
    }
}

/// A table could not be opened for writing; an allowance refusal keeps its own determinate
/// outcome and everything else is the determinate rejection before commit.
fn rejected_table(error: redb::TableError) -> RedbCommitFailure {
    RedbCommitFailure::Rejected(database_error(error))
}

/// A row could not be written; an allowance refusal keeps its own determinate outcome and
/// everything else is the determinate rejection before commit.
fn rejected_storage(error: redb::StorageError) -> RedbCommitFailure {
    RedbCommitFailure::Rejected(database_error(error))
}

impl RedbStore {}

#[cfg(test)]
mod tests;
