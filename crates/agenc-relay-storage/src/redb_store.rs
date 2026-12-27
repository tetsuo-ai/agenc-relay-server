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

use crate::bounded::LIVE_DATABASE_REGION_BYTES;
#[cfg(test)]
use crate::disk_log::DiskEvent;
use crate::{
    DATABASE_HEADER_BYTES, NONCE_RESERVATION_BYTES, StorageError, StorageFaultInjector, TableId,
};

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

/// What the header and the control record count against the limit of the database: their keys and
/// contents, and the length of each of these (4).
pub(crate) const META_ROWS_CHARGE: u64 = (4 * 4
    + HEADER_META_KEY.len()
    + DATABASE_HEADER_BYTES
    + RESERVATION_META_KEY.len()
    + NONCE_RESERVATION_BYTES) as u64;

pub(crate) struct RedbStore {
    database: RedbDatabase,
    faults: StorageFaultInjector,
    publishing: Arc<AtomicBool>,
    #[cfg(test)]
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

    /// Begins a transaction without a limit, for tests that make a database which the relay refuses.
    #[cfg(test)]
    fn begin_write(&self) -> Result<redb::WriteTransaction, StorageError> {
        self.writable()?
            .begin_write()
            .map_err(|_| StorageError::DatabaseRejected)
    }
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
        check_region_size(&file)?;
        let mut builder = redb::Builder::new();
        builder.set_cache_size(cache_bytes);
        builder.set_region_size(LIVE_DATABASE_REGION_BYTES);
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
        let database = if faults.watches_the_file() {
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
            #[cfg(test)]
            repaired,
        })
    }

    /// Whether redb had to look at every page to find the free ones. It need not after a close that
    /// has stored them.
    #[cfg(test)]
    pub(crate) fn was_repaired(&self) -> bool {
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
        check_region_size(&file)?;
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
            #[cfg(test)]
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

/// Where the header of a redb file has the size of a page and the number of pages in a region.
const PAGE_SIZE_OFFSET: u64 = 12;
const REGION_PAGES_OFFSET: u64 = 20;

/// Refuses a database whose header names another region size than the one with which the relay makes
/// it.
///
/// No checksum covers this part of the header. If the regions seemed to be larger, the file would
/// soon have to grow by more than an operation may take, and no change would be possible any more.
/// An empty file becomes a new database, and redb refuses one that is too short for a header.
fn check_region_size(file: &File) -> Result<(), StorageError> {
    let length = file.metadata().map_err(crate::filesystem_rejected)?.len();
    if length < REGION_PAGES_OFFSET + 4 {
        return Ok(());
    }
    let mut page_size = [0_u8; 4];
    let mut region_pages = [0_u8; 4];
    file.read_exact_at(&mut page_size, PAGE_SIZE_OFFSET)
        .and_then(|()| file.read_exact_at(&mut region_pages, REGION_PAGES_OFFSET))
        .map_err(crate::filesystem_rejected)?;
    let page_size = u64::from(u32::from_le_bytes(page_size));
    let region_pages = u64::from(u32::from_le_bytes(region_pages));
    if page_size.checked_mul(region_pages) != Some(LIVE_DATABASE_REGION_BYTES) {
        return Err(StorageError::InvalidEncoding);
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
        redb::Error::Allowance(_) => StorageError::GrowthRefused,
        _ => StorageError::DatabaseRejected,
    }
}

/// A step of a transaction failed before the commit, so nothing of it takes effect.
fn rejected(error: impl Into<redb::Error>) -> RedbCommitFailure {
    RedbCommitFailure::Rejected(database_error(error))
}

#[cfg(test)]
mod tests;
