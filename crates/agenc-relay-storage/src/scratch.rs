//! Temporary databases for checks that need an index of all rows: a start, `arcd check` and a
//! backup make them and throw them away.
//!
//! They lie beside the database. Each of their transactions covers a slice of the rows, may take no
//! more of the disk than an operation of the database, and begins only if there is that much room.
//! A transaction that is refused leaves the scratch as it was.
//!
//! Nobody reads a scratch after a restart. So it is never flushed, and nothing is stored when it is
//! closed. A start removes what a crash has left of one.

use std::fs::File;
use std::io::Error as IoError;
use std::os::unix::fs::FileExt as _;

use redb::{
    AllocationAllowance, BoundedWriteTransaction, Database, ReadTransaction, ReadableDatabase as _,
    StorageBackend, TableDefinition,
};
use rustix::fs::{AtFlags, unlinkat};

use crate::{MAX_STORAGE_TRANSACTION_PHYSICAL_GROWTH, StorageError};

/// What one transaction of a scratch may take of the disk.
pub(crate) const SCRATCH_TRANSACTION_ALLOWANCE: AllocationAllowance =
    AllocationAllowance::new(MAX_STORAGE_TRANSACTION_PHYSICAL_GROWTH);

/// A transaction covers this many rows at the most. Even if each of them lies on a page of its own,
/// that takes far less than the allowance.
pub(crate) const SCRATCH_SLICE_ROWS: usize = 4_096;

const SCRATCH_CACHE_BYTES: usize = 8 * 1_048_576;
/// The file grows by two regions at the most, which has to be less than a transaction may take.
const SCRATCH_REGION_BYTES: u64 = 64 * 1_048_576;

/// After each transaction the pages that it has freed are collected in some transactions more, each
/// with so many records and so much room. One that would need more is left out.
const SCRATCH_RECLAIM_ROUNDS: usize = 4;
const SCRATCH_RECLAIM_RECORDS: usize = 64;
const SCRATCH_RECLAIM_ALLOWANCE: u64 = 4 * 1_048_576;

pub(crate) type ScratchTable = TableDefinition<'static, &'static [u8], &'static [u8]>;

/// Refuses if the disk has too little room for a transaction of a scratch.
pub(crate) type RoomCheck<'a> = &'a dyn Fn() -> Result<(), StorageError>;

/// The new, empty file of a scratch.
pub(crate) enum ScratchLocation {
    /// It has a name in a directory, which the scratch removes in the end.
    Exclusive {
        /// The file.
        file: File,
        /// The directory.
        directory: File,
        /// The name.
        name: String,
    },
    /// It has no name and is gone as soon as it is closed.
    Anonymous {
        /// The file.
        file: File,
    },
}

/// The file as redb sees it. Nobody needs it after a restart, so nobody waits for the disk.
#[derive(Debug)]
struct ScratchFile(File);

impl StorageBackend for ScratchFile {
    fn len(&self) -> Result<u64, IoError> {
        self.0.metadata().map(|metadata| metadata.len())
    }

    fn read(&self, offset: u64, out: &mut [u8]) -> Result<(), IoError> {
        self.0.read_exact_at(out, offset)
    }

    fn set_len(&self, len: u64) -> Result<(), IoError> {
        self.0.set_len(len)
    }

    fn sync_data(&self) -> Result<(), IoError> {
        Ok(())
    }

    fn write(&self, offset: u64, data: &[u8]) -> Result<(), IoError> {
        self.0.write_all_at(data, offset)
    }
}

/// A temporary database. It is gone when this is dropped.
pub(crate) struct ScratchDatabase<'a> {
    database: Option<Database>,
    cleanup: Option<(File, String)>,
    require_room: RoomCheck<'a>,
    allowance: AllocationAllowance,
    /// What is left of the room that was there when the disk was last looked at. What the scratch
    /// itself takes does not count against the room for its next transactions, until a quarter of
    /// the allowance is used up and the disk is looked at again.
    window: u64,
    /// What each transaction has taken.
    #[cfg(test)]
    pub(crate) charges: Vec<u64>,
}

impl<'a> ScratchDatabase<'a> {
    /// Makes a database with these tables in an empty file. Whether it succeeds or not, the file is
    /// removed in the end.
    pub(crate) fn create(
        location: ScratchLocation,
        require_room: RoomCheck<'a>,
        tables: &[ScratchTable],
    ) -> Result<Self, StorageError> {
        let (file, cleanup) = match location {
            ScratchLocation::Exclusive {
                file,
                directory,
                name,
            } => (file, Some((directory, name))),
            ScratchLocation::Anonymous { file } => (file, None),
        };
        let mut scratch = Self {
            database: None,
            cleanup,
            require_room,
            allowance: SCRATCH_TRANSACTION_ALLOWANCE,
            window: 0,
            #[cfg(test)]
            charges: Vec::new(),
        };
        // redb makes the first region before there is any transaction that could count it.
        scratch.admit_window()?;
        let same_file = file.try_clone().map_err(crate::filesystem_rejected)?;
        let mut builder = redb::Builder::new();
        builder.set_cache_size(SCRATCH_CACHE_BYTES);
        builder.set_region_size(SCRATCH_REGION_BYTES);
        let database = builder.create_with_backend(ScratchFile(file));
        scratch.database = Some(database.map_err(scratch_error)?);
        let created_bytes = same_file
            .metadata()
            .map_err(crate::filesystem_rejected)?
            .len();
        scratch.window = scratch.window.saturating_sub(created_bytes);
        let transaction = scratch.begin()?;
        for table in tables {
            let _created = transaction.open_table(*table).map_err(scratch_error)?;
        }
        scratch.publish(transaction)?;
        Ok(scratch)
    }

    fn database(&self) -> Result<&Database, StorageError> {
        self.database.as_ref().ok_or(StorageError::Unavailable)
    }

    /// Begins a transaction, if the disk has room for it.
    pub(crate) fn begin(&mut self) -> Result<BoundedWriteTransaction, StorageError> {
        self.admit_window()?;
        self.database()?
            .begin_write_bounded(AllocationAllowance::new(self.window))
            .map_err(scratch_error)
    }

    fn admit_window(&mut self) -> Result<(), StorageError> {
        let floor = self.allowance.bytes() - self.allowance.bytes() / 4;
        if self.window < floor {
            (self.require_room)()?;
            self.window = self.allowance.bytes();
        }
        Ok(())
    }

    /// Commits a transaction, and collects the pages that it has freed.
    pub(crate) fn publish(
        &mut self,
        transaction: BoundedWriteTransaction,
    ) -> Result<(), StorageError> {
        let prepared = transaction.prepare().map_err(scratch_error)?;
        let charged = prepared.allowance_charged().map_err(scratch_error)?;
        prepared.publish().map_err(scratch_error)?;
        self.window = self.window.saturating_sub(charged);
        #[cfg(test)]
        self.charges.push(charged);
        self.reclaim()
    }

    /// Collects freed pages, so that the file does not grow by every page that a slice has written
    /// anew. redb does not say what that takes, so all that it may take counts.
    fn reclaim(&mut self) -> Result<(), StorageError> {
        for _round in 0..SCRATCH_RECLAIM_ROUNDS {
            self.admit_window()?;
            let grant = self.window.min(SCRATCH_RECLAIM_ALLOWANCE);
            self.window = self.window.saturating_sub(grant);
            let progress = match self
                .database()?
                .reclaim_bounded(AllocationAllowance::new(grant), SCRATCH_RECLAIM_RECORDS)
            {
                Ok(progress) => progress,
                Err(redb::Error::Allowance(_)) => break,
                Err(error) => return Err(scratch_error(error)),
            };
            if !progress.remaining || progress.records == 0 {
                break;
            }
        }
        Ok(())
    }

    /// Begins to read what has been committed.
    pub(crate) fn read(&self) -> Result<ReadTransaction, StorageError> {
        self.database()?.begin_read().map_err(scratch_error)
    }
}

impl Drop for ScratchDatabase<'_> {
    fn drop(&mut self) {
        if let Some(database) = self.database.take() {
            // Without room to store which pages are free, redb writes nothing at the close.
            let _ = database.persist_allocator_state_bounded(AllocationAllowance::new(0));
        }
        if let Some((directory, name)) = self.cleanup.take() {
            let _ = unlinkat(&directory, name.as_str(), AtFlags::empty());
        }
    }
}

/// What an error of redb means for a scratch. Nobody trusts the file, so it does not matter whether
/// the file or the disk is at fault.
pub(crate) fn scratch_error(error: impl Into<redb::Error>) -> StorageError {
    match error.into() {
        redb::Error::Allowance(_) => StorageError::GrowthRefused,
        _ => StorageError::DatabaseRejected,
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::fs::{self, OpenOptions};
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    use redb::ReadableTableMetadata as _;
    use rustix::fs::{MemfdFlags, SealFlags, fcntl_add_seals, memfd_create};

    use super::*;
    use crate::FilesystemCause;

    static NEXT_TEST_DIRECTORY: AtomicU64 = AtomicU64::new(0);
    const TABLE: ScratchTable = TableDefinition::new("scratch_rows");
    const ROW_VALUE: [u8; 36] = [7_u8; 36];
    const FULL: StorageError =
        StorageError::FilesystemRejected(FilesystemCause::InsufficientCapacity);

    struct TestDirectory {
        path: PathBuf,
    }

    impl TestDirectory {
        fn create(label: &str) -> Result<Self, StorageError> {
            let sequence = NEXT_TEST_DIRECTORY.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "agenc-scratch-{label}-{}-{sequence}",
                std::process::id()
            ));
            fs::create_dir(&path).map_err(crate::filesystem_rejected)?;
            Ok(Self { path })
        }

        fn scratch<'a>(
            &self,
            require_room: RoomCheck<'a>,
        ) -> Result<ScratchDatabase<'a>, StorageError> {
            let name = "scratch.redb";
            let location = ScratchLocation::Exclusive {
                file: OpenOptions::new()
                    .read(true)
                    .write(true)
                    .create_new(true)
                    .open(self.path.join(name))
                    .map_err(crate::filesystem_rejected)?,
                directory: File::open(&self.path).map_err(crate::filesystem_rejected)?,
                name: name.to_owned(),
            };
            ScratchDatabase::create(location, require_room, &[TABLE])
        }

        /// The size of the only file, if there is one.
        fn file_bytes(&self) -> Result<Option<u64>, StorageError> {
            let mut files = fs::read_dir(&self.path).map_err(crate::filesystem_rejected)?;
            files
                .next()
                .map(|file| file.and_then(|file| Ok(file.metadata()?.len())))
                .transpose()
                .map_err(crate::filesystem_rejected)
        }
    }

    impl Drop for TestDirectory {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    const ALWAYS: RoomCheck<'static> = &|| Ok(());

    /// Stores rows in one transaction, with keys of this length.
    fn publish_rows(
        scratch: &mut ScratchDatabase<'_>,
        rows: impl Iterator<Item = u32>,
        key_bytes: usize,
    ) -> Result<(), StorageError> {
        let transaction = scratch.begin()?;
        {
            let mut table = transaction.open_table(TABLE).map_err(scratch_error)?;
            for row in rows {
                let mut key = row.to_be_bytes().to_vec();
                key.resize(key_bytes, 0);
                table
                    .insert(key.as_slice(), ROW_VALUE.as_slice())
                    .map_err(scratch_error)?;
            }
        }
        scratch.publish(transaction)
    }

    fn row_count(scratch: &ScratchDatabase<'_>) -> Result<u64, StorageError> {
        let rows = scratch.read()?.open_table(TABLE).map_err(scratch_error)?;
        rows.len().map_err(scratch_error)
    }

    #[test]
    fn a_transaction_that_takes_too_much_is_refused_and_the_next_one_works()
    -> Result<(), StorageError> {
        let directory = TestDirectory::create("refused")?;
        let mut scratch = directory.scratch(ALWAYS)?;
        publish_rows(&mut scratch, 0..64, 32)?;
        publish_rows(&mut scratch, 64..128, 32)?;
        let ordinary = scratch.charges.iter().max().copied().unwrap_or_default();

        scratch.allowance = AllocationAllowance::new(2 * ordinary);
        scratch.window = 0;
        assert_eq!(
            publish_rows(&mut scratch, 1_000..5_096, 32),
            Err(StorageError::GrowthRefused)
        );
        assert_eq!(row_count(&scratch)?, 128);
        publish_rows(&mut scratch, 128..192, 32)?;
        assert_eq!(row_count(&scratch)?, 192);
        drop(scratch);
        assert_eq!(directory.file_bytes()?, None);
        Ok(())
    }

    #[test]
    fn a_scratch_asks_for_room_again_when_a_quarter_of_it_is_used_up() -> Result<(), StorageError> {
        let directory = TestDirectory::create("room")?;
        let is_full = Cell::new(false);
        let looks = Cell::new(0);
        let look = || {
            looks.set(looks.get() + 1);
            if is_full.get() { Err(FULL) } else { Ok(()) }
        };
        let mut scratch = directory.scratch(&look)?;
        publish_rows(&mut scratch, 0..8, 32)?;
        assert_eq!(looks.get(), 1);

        scratch.window = SCRATCH_TRANSACTION_ALLOWANCE.bytes() / 4 * 3 - 1;
        publish_rows(&mut scratch, 8..16, 32)?;
        assert_eq!(looks.get(), 2);

        is_full.set(true);
        publish_rows(&mut scratch, 16..24, 32)?;
        scratch.window = 0;
        assert_eq!(publish_rows(&mut scratch, 24..32, 32), Err(FULL));
        assert_eq!(row_count(&scratch)?, 24);
        drop(scratch);
        assert_eq!(directory.scratch(&look).err(), Some(FULL));
        assert_eq!(directory.file_bytes()?, None);
        Ok(())
    }

    #[test]
    fn a_disk_that_fails_is_no_want_of_room() -> Result<(), StorageError> {
        let flags = MemfdFlags::CLOEXEC | MemfdFlags::ALLOW_SEALING;
        let file = File::from(memfd_create("scratch", flags).map_err(crate::filesystem_rejected)?);
        let location = ScratchLocation::Anonymous {
            file: file.try_clone().map_err(crate::filesystem_rejected)?,
        };
        let mut scratch = ScratchDatabase::create(location, ALWAYS, &[TABLE])?;
        publish_rows(&mut scratch, 0..8, 32)?;

        // From now on every write fails.
        fcntl_add_seals(&file, SealFlags::WRITE).map_err(crate::filesystem_rejected)?;
        assert_eq!(
            publish_rows(&mut scratch, 8..16, 32),
            Err(StorageError::DatabaseRejected)
        );
        Ok(())
    }

    #[test]
    fn rows_that_are_written_anew_do_not_make_the_file_grow() -> Result<(), StorageError> {
        let directory = TestDirectory::create("rewritten")?;
        let mut scratch = directory.scratch(ALWAYS)?;
        for _ in 0..4 {
            publish_rows(&mut scratch, 0..2_048, 64)?;
        }
        let file_bytes = directory.file_bytes()?;
        for _ in 0..32 {
            publish_rows(&mut scratch, 0..2_048, 64)?;
        }
        assert_eq!(directory.file_bytes()?, file_bytes);
        Ok(())
    }

    #[test]
    fn a_slice_whose_rows_all_lie_on_other_pages_takes_far_less_than_the_allowance()
    -> Result<(), StorageError> {
        let directory = TestDirectory::create("far-apart")?;
        let mut scratch = directory.scratch(ALWAYS)?;
        let key_bytes = 2 + crate::MAX_STORED_KEY_BYTES;
        let rows = u32::try_from(SCRATCH_SLICE_ROWS).map_err(|_| StorageError::Overflow)?;
        // So many rows do not fit on one page.
        let distance = 64;
        for slice in 0..distance {
            publish_rows(&mut scratch, slice * rows..(slice + 1) * rows, key_bytes)?;
        }
        let far_apart = (0..rows).map(|row| row * distance);
        publish_rows(&mut scratch, far_apart, key_bytes)?;
        let charged = scratch.charges.last().copied().unwrap_or_default();
        let each_on_its_own_page = u64::from(rows) * 4_096;
        let expected = each_on_its_own_page..=SCRATCH_TRANSACTION_ALLOWANCE.bytes() / 8;
        assert!(expected.contains(&charged), "{charged}");
        Ok(())
    }
}
