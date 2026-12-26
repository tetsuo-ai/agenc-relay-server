//! Safe Linux filesystem adapter for locks, space admission, and atomic guards.

use std::fs::File;
use std::io::{Read as _, Write as _};
use std::os::fd::{AsFd, AsRawFd as _};
use std::path::{Component, Path, PathBuf};

use agenc_relay_crypto::OsEntropy;
use rustix::fs::{
    AtFlags, CWD, Dir, FileType, Mode, OFlags, RenameFlags, StatVfs, fstat, fstatfs, fstatvfs,
    fsync, openat, renameat_with, statat, unlinkat,
};

use crate::scratch::ScratchLocation;
use crate::{
    FilesystemCause, MAX_STORAGE_TRANSACTION_PHYSICAL_GROWTH, StorageError, StorageFaultBoundary,
    StorageFaultInjector, StorageFaultSite,
};

const DATABASE_FILE: &str = "database.redb";
const GUARD_FILE: &str = "rollback.guard";
const WRITER_LOCK_FILE: &str = "writer.lock";
/// Prefix of the random create-exclusive file a backup is written to before its rename.
const BACKUP_TEMPORARY_PREFIX: &str = ".agenc-backup-tmp-v1-";
/// Prefix of the random scratch database used while startup replays manifests.
const RECOVERY_SCRATCH_PREFIX: &str = ".agenc-recovery-scratch-v1-";
/// Prefix of the random file a rollback guard is written to before its rename.
const GUARD_TEMPORARY_PREFIX: &str = ".rollback.guard.agenc-tmp-v1-";

/// `fstatfs` magic of ext4.
const EXT4_MAGIC: u64 = 0xEF53;
/// `fstatfs` magic of XFS.
const XFS_MAGIC: u64 = 0x5846_5342;
/// `fstatfs` magic of tmpfs. It is accepted for tests: its content does not survive a reboot.
const TMPFS_MAGIC: u64 = 0x0102_1994;

/// Retains only the classified cause of a raw `std::io::Error`.
fn io_rejected(error: std::io::Error) -> StorageError {
    crate::filesystem_rejected(error)
}

/// Retains only the classified cause of a raw errno.
fn rustix_rejected(error: rustix::io::Errno) -> StorageError {
    crate::filesystem_rejected(error)
}

/// Effective free-space and reserve sample taken from one open filesystem.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FilesystemCapacity {
    /// Bytes available to the daemon UID.
    pub available_bytes: u64,
    /// Greater of the fixed and percentage reserve.
    pub reserve_bytes: u64,
}

/// Open, no-follow state-directory authority and lifetime writer lock.
pub struct StateDirectory {
    directory: File,
    writer_lock: File,
    construction_sibling: PathBuf,
    block_size: u64,
    faults: StorageFaultInjector,
}

/// Read-only state-directory authority used by stopped-daemon inspection.
///
/// Opening this authority never creates the writer lock, removes temporary
/// files, repairs the database, or replaces the rollback guard.
pub struct InspectionStateDirectory {
    directory: File,
    database: File,
    construction_sibling: PathBuf,
    block_size: u64,
}

/// Atomically moves one initialized path into place without replacing an
/// entry created after preflight validation.
pub fn rename_path_no_replace(source: &Path, target: &Path) -> Result<(), StorageError> {
    renameat_with(CWD, source, CWD, target, RenameFlags::NOREPLACE).map_err(rustix_rejected)
}

/// Validated backup location that creates no file until source verification completes.
pub struct BackupDestination {
    directory_path: PathBuf,
    final_name: String,
}

/// Bounded, descriptor-relative reader for an existing backup directory.
///
/// Enumeration and file opens use the same validated directory authority.
/// Candidate files are accepted only when they are regular mode-0600 files
/// on that directory's filesystem.
pub struct BackupDirectoryReader {
    entries: Dir,
    examined: usize,
    maximum_entries: usize,
}

impl BackupDirectoryReader {
    /// Opens one mode-0700 backup directory without following a symlink.
    pub fn open(directory_path: &Path, maximum_entries: usize) -> Result<Self, StorageError> {
        if maximum_entries == 0 {
            return Err(StorageError::LimitExceeded);
        }
        let directory = openat(
            CWD,
            directory_path,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(rustix_rejected)?;
        validate_file(&directory, FileType::Directory, Mode::RWXU)?;
        Ok(Self {
            entries: Dir::new(directory).map_err(rustix_rejected)?,
            examined: 0,
            maximum_entries,
        })
    }

    /// Returns the next UTF-8 directory entry after accounting for every
    /// entry the kernel supplied. Dot entries and non-UTF-8 names are skipped.
    pub fn next_name(&mut self) -> Result<Option<String>, StorageError> {
        loop {
            let Some(entry) = self.entries.next() else {
                return Ok(None);
            };
            let entry = entry.map_err(rustix_rejected)?;
            self.examined = self.examined.checked_add(1).ok_or(StorageError::Overflow)?;
            if self.examined > self.maximum_entries {
                return Err(StorageError::LimitExceeded);
            }
            let bytes = entry.file_name().to_bytes();
            if matches!(bytes, b"." | b"..") {
                continue;
            }
            let Ok(name) = std::str::from_utf8(bytes) else {
                continue;
            };
            return Ok(Some(name.to_owned()));
        }
    }

    /// Opens one named candidate relative to the validated directory.
    pub fn open_candidate(&self, name: &str) -> Result<File, StorageError> {
        validate_single_component(name)?;
        let directory = self.entries.fd().map_err(rustix_rejected)?;
        let candidate = openat(
            directory,
            name,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(rustix_rejected)?;
        validate_file(&candidate, FileType::RegularFile, Mode::RUSR | Mode::WUSR)?;
        require_same_filesystem(directory, &candidate)?;
        Ok(File::from(candidate))
    }
}

impl BackupDestination {
    /// Retains a directory and one safe final component without touching the filesystem.
    pub fn new(directory_path: &Path, final_name: &str) -> Result<Self, StorageError> {
        validate_single_component(final_name)?;
        Ok(Self {
            directory_path: directory_path.to_path_buf(),
            final_name: final_name.to_owned(),
        })
    }

    pub(crate) fn create_output(
        self,
        faults: StorageFaultInjector,
    ) -> Result<BackupOutput, StorageError> {
        BackupOutput::create(&self.directory_path, &self.final_name, faults)
    }
}

/// Create-exclusive backup output published by no-replace rename and directory sync.
pub(crate) struct BackupOutput {
    directory: File,
    file: File,
    temporary_name: String,
    final_name: String,
    /// The no-replace rename has happened; the temporary name is gone and
    /// the final name refers to `file`'s inode unless someone replaced it.
    renamed: bool,
    faults: StorageFaultInjector,
    #[cfg(test)]
    after_rename: Option<AfterRenameHook>,
}

/// Test-only interposition between the rename and the rest of publication:
/// receives the directory, the written file, and the final name.
#[cfg(test)]
type AfterRenameHook = Box<dyn FnOnce(&File, &File, &str) -> Result<(), StorageError>>;

/// One backup published under its final name: the exact inode that was
/// written and verified, reopened by that name.
pub(crate) struct PublishedBackup {
    file: File,
}

impl PublishedBackup {
    pub(crate) const fn file_mut(&mut self) -> &mut File {
        &mut self.file
    }
}

impl BackupOutput {
    /// Creates a random mode-0600 temporary file in a validated mode-0700 backup directory.
    fn create(
        directory_path: &Path,
        final_name: &str,
        faults: StorageFaultInjector,
    ) -> Result<Self, StorageError> {
        validate_single_component(final_name)?;
        let directory_fd = openat(
            CWD,
            directory_path,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(rustix_rejected)?;
        validate_file(&directory_fd, FileType::Directory, Mode::RWXU)?;
        let directory = File::from(directory_fd);
        // One producer per backup directory. The directory descriptor itself carries the lock,
        // so no extra file appears in the directory, a crashed producer releases it, and the
        // sweep below can never remove another live producer's temporary.
        directory
            .try_lock()
            .map_err(|_| StorageError::WriterLocked)?;
        cleanup_random_temporaries(&directory, BACKUP_TEMPORARY_PREFIX)?;
        let temporary_name = random_temporary_name(BACKUP_TEMPORARY_PREFIX)?;
        let file_fd = openat(
            &directory,
            temporary_name.as_str(),
            OFlags::RDWR | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::RUSR | Mode::WUSR,
        )
        .map_err(rustix_rejected)?;
        validate_file(&file_fd, FileType::RegularFile, Mode::RUSR | Mode::WUSR)?;
        require_same_filesystem(&directory, &file_fd)?;
        Ok(Self {
            directory,
            file: File::from(file_fd),
            temporary_name,
            final_name: final_name.to_owned(),
            renamed: false,
            faults,
            #[cfg(test)]
            after_rename: None,
        })
    }

    pub(crate) const fn file(&self) -> &File {
        &self.file
    }

    #[cfg(test)]
    pub(crate) fn file_mut(&mut self) -> &mut File {
        &mut self.file
    }

    /// Publishes the fully written and verified temporary under its final
    /// name.
    ///
    /// The file descriptor written and verified is kept through the
    /// no-replace rename, so the final name refers to that exact inode. The
    /// rename is the irreversible boundary: a failure before it leaves only
    /// the temporary, which `Drop` removes; a failure after it (directory
    /// sync, reopen, validation) retracts the artifact only after proving
    /// that the final name still refers to the written inode, then syncs the
    /// directory, so a failed publication never leaves an unverified file
    /// under the final name and a same-name retry is possible. A final name
    /// that no longer refers to the written inode is never touched.
    pub(crate) fn publish(mut self) -> Result<PublishedBackup, StorageError> {
        self.faults.check(
            StorageFaultSite::BackupFileSync,
            StorageFaultBoundary::Before,
        )?;
        self.file.sync_all().map_err(io_rejected)?;
        self.faults.check(
            StorageFaultSite::BackupFileSync,
            StorageFaultBoundary::After,
        )?;
        self.faults
            .check(StorageFaultSite::BackupRename, StorageFaultBoundary::Before)?;
        renameat_with(
            &self.directory,
            self.temporary_name.as_str(),
            &self.directory,
            self.final_name.as_str(),
            RenameFlags::NOREPLACE,
        )
        .map_err(rustix_rejected)?;
        self.renamed = true;
        match self.complete_publication() {
            Ok(published) => Ok(published),
            Err(error) => {
                self.retract_after_rename();
                Err(error)
            }
        }
    }

    /// Everything after the irreversible rename.
    fn complete_publication(&mut self) -> Result<PublishedBackup, StorageError> {
        self.faults
            .check(StorageFaultSite::BackupRename, StorageFaultBoundary::After)?;
        #[cfg(test)]
        if let Some(hook) = self.after_rename.take() {
            hook(&self.directory, &self.file, self.final_name.as_str())?;
        }
        self.faults.check(
            StorageFaultSite::BackupDirectorySync,
            StorageFaultBoundary::Before,
        )?;
        fsync(&self.directory).map_err(rustix_rejected)?;
        self.faults.check(
            StorageFaultSite::BackupDirectorySync,
            StorageFaultBoundary::After,
        )?;
        let published = openat(
            &self.directory,
            self.final_name.as_str(),
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(rustix_rejected)?;
        validate_file(&published, FileType::RegularFile, Mode::RUSR | Mode::WUSR)?;
        require_same_filesystem(&self.directory, &published)?;
        // The name must still refer to the exact inode that was written and
        // verified; anything else under it is a foreign artifact.
        if !same_inode(&self.file, &published)? {
            return Err(StorageError::FilesystemRejected(
                FilesystemCause::UnsafePath,
            ));
        }
        Ok(PublishedBackup {
            file: File::from(published),
        })
    }

    /// Removes the artifact under the final name only if that name still
    /// refers to the written inode, then syncs the directory. A foreign inode
    /// under the name is left alone. Errors here are deliberately dropped:
    /// the caller already carries the publication failure, and a leftover
    /// verified file is a refused (never overwritten) same-name retry, not a
    /// corruption.
    fn retract_after_rename(&self) {
        let Ok(named) = statat(
            &self.directory,
            self.final_name.as_str(),
            AtFlags::SYMLINK_NOFOLLOW,
        ) else {
            return;
        };
        let Ok(written) = fstat(&self.file) else {
            return;
        };
        if named.st_dev != written.st_dev || named.st_ino != written.st_ino {
            return;
        }
        if unlinkat(&self.directory, self.final_name.as_str(), AtFlags::empty()).is_ok() {
            let _synced = fsync(&self.directory);
        }
    }
}

/// Whether two descriptors refer to one inode on one device.
fn same_inode<Left: AsFd, Right: AsFd>(left: Left, right: Right) -> Result<bool, StorageError> {
    let left = fstat(left).map_err(rustix_rejected)?;
    let right = fstat(right).map_err(rustix_rejected)?;
    Ok(left.st_dev == right.st_dev && left.st_ino == right.st_ino)
}

impl Drop for BackupOutput {
    fn drop(&mut self) {
        if !self.renamed {
            let _ = unlinkat(
                &self.directory,
                self.temporary_name.as_str(),
                AtFlags::empty(),
            );
        }
    }
}

impl StateDirectory {
    /// Opens a mode-0700 directory on a supported filesystem and locks its fixed writer file.
    pub fn open(path: &Path) -> Result<Self, StorageError> {
        Self::open_with_faults(path, StorageFaultInjector::disabled())
    }

    /// Opens the state directory with one deterministic fault schedule.
    pub fn open_with_faults(
        path: &Path,
        faults: StorageFaultInjector,
    ) -> Result<Self, StorageError> {
        let construction_sibling = construction_sibling(path)?;
        let directory_fd = openat(
            CWD,
            path,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(rustix_rejected)?;
        validate_file(&directory_fd, FileType::Directory, Mode::RWXU)?;
        require_supported_filesystem(&directory_fd)?;
        let block_size = fstatvfs(&directory_fd).map_err(rustix_rejected)?.f_frsize;
        let writer_fd = openat(
            &directory_fd,
            WRITER_LOCK_FILE,
            OFlags::RDWR | OFlags::CREATE | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::RUSR | Mode::WUSR,
        )
        .map_err(rustix_rejected)?;
        validate_file(&writer_fd, FileType::RegularFile, Mode::RUSR | Mode::WUSR)?;
        let writer_lock = File::from(writer_fd);
        faults.check(StorageFaultSite::WriterLock, StorageFaultBoundary::Before)?;
        writer_lock
            .try_lock()
            .map_err(|_| StorageError::WriterLocked)?;
        faults.check(StorageFaultSite::WriterLock, StorageFaultBoundary::After)?;
        cleanup_random_temporaries(&directory_fd, RECOVERY_SCRATCH_PREFIX)?;
        cleanup_random_temporaries(&directory_fd, GUARD_TEMPORARY_PREFIX)?;
        Ok(Self {
            directory: File::from(directory_fd),
            writer_lock,
            construction_sibling,
            block_size,
            faults,
        })
    }

    /// Returns the fundamental allocation block size of the filesystem.
    #[must_use]
    pub const fn block_size(&self) -> u64 {
        self.block_size
    }

    pub(crate) fn faults(&self) -> StorageFaultInjector {
        self.faults.clone()
    }

    /// Samples UID-available bytes and computes the checked effective reserve.
    pub fn capacity(
        &self,
        fixed_reserve_bytes: u64,
        reserve_percent: u8,
    ) -> Result<FilesystemCapacity, StorageError> {
        self.faults.run(StorageFaultSite::CapacityAdmission, || {
            self.capacity_inner(fixed_reserve_bytes, reserve_percent)
        })
    }

    /// How many unfinished restores into this path there are: one or none.
    pub(crate) fn pending_construction(&self) -> Result<u64, StorageError> {
        pending_construction(&self.construction_sibling)
    }

    fn capacity_inner(
        &self,
        fixed_reserve_bytes: u64,
        reserve_percent: u8,
    ) -> Result<FilesystemCapacity, StorageError> {
        if reserve_percent > 100 {
            return Err(StorageError::LimitExceeded);
        }
        let statistics = fstatvfs(&self.directory).map_err(rustix_rejected)?;
        self.faults.observed_capacity(capacity_from_statistics(
            &statistics,
            fixed_reserve_bytes,
            reserve_percent,
        )?)
    }

    /// Enforces `R(F) + G` immediately before a durable transaction.
    pub fn admit_transaction(
        &self,
        fixed_reserve_bytes: u64,
        reserve_percent: u8,
    ) -> Result<FilesystemCapacity, StorageError> {
        let capacity = self.capacity(fixed_reserve_bytes, reserve_percent)?;
        let required = capacity
            .reserve_bytes
            .checked_add(MAX_STORAGE_TRANSACTION_PHYSICAL_GROWTH)
            .ok_or(StorageError::Overflow)?;
        if capacity.available_bytes < required {
            return Err(StorageError::FilesystemRejected(
                FilesystemCause::InsufficientCapacity,
            ));
        }
        Ok(capacity)
    }

    /// Opens the fixed database path without following a final symlink.
    pub fn open_database_file(&self) -> Result<File, StorageError> {
        let fd = openat(
            &self.directory,
            DATABASE_FILE,
            OFlags::RDWR | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::RUSR | Mode::WUSR,
        )
        .map_err(rustix_rejected)?;
        validate_file(&fd, FileType::RegularFile, Mode::RUSR | Mode::WUSR)?;
        require_same_filesystem(&self.directory, &fd)?;
        Ok(File::from(fd))
    }

    /// Creates the fixed database path exclusively inside a fresh staging directory.
    pub fn create_database_file(&self) -> Result<File, StorageError> {
        let fd = openat(
            &self.directory,
            DATABASE_FILE,
            OFlags::RDWR | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::RUSR | Mode::WUSR,
        )
        .map_err(rustix_rejected)?;
        validate_file(&fd, FileType::RegularFile, Mode::RUSR | Mode::WUSR)?;
        require_same_filesystem(&self.directory, &fd)?;
        Ok(File::from(fd))
    }

    /// Reads and validates the exact fixed rollback guard.
    pub fn read_guard(&self, expected_bytes: usize) -> Result<Vec<u8>, StorageError> {
        let fd = openat(
            &self.directory,
            GUARD_FILE,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(rustix_rejected)?;
        validate_file(&fd, FileType::RegularFile, Mode::RUSR | Mode::WUSR)?;
        require_same_filesystem(&self.directory, &fd)?;
        let file = File::from(fd);
        let mut bytes = Vec::new();
        bytes
            .try_reserve_exact(expected_bytes)
            .map_err(|_| StorageError::AllocationFailed)?;
        self.faults
            .check(StorageFaultSite::RecordRead, StorageFaultBoundary::Before)?;
        file.take(
            u64::try_from(
                expected_bytes
                    .checked_add(1)
                    .ok_or(StorageError::Overflow)?,
            )
            .map_err(|_| StorageError::Overflow)?,
        )
        .read_to_end(&mut bytes)
        .map_err(io_rejected)?;
        self.faults
            .check(StorageFaultSite::RecordRead, StorageFaultBoundary::After)?;
        if bytes.len() != expected_bytes {
            return Err(StorageError::InvalidEncoding);
        }
        Ok(bytes)
    }

    /// Reports whether the directory has a rollback guard, whatever kind of entry it is.
    ///
    /// The first guard is written last, so a directory without one holds no complete database.
    pub(crate) fn has_guard(&self) -> Result<bool, StorageError> {
        match statat(&self.directory, GUARD_FILE, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(_) => Ok(true),
            Err(rustix::io::Errno::NOENT) => Ok(false),
            Err(error) => Err(rustix_rejected(error)),
        }
    }

    /// Rejects every existing guard entry before sequence-zero initialization.
    pub(crate) fn require_absent_guard(&self) -> Result<(), StorageError> {
        if self.has_guard()? {
            return Err(StorageError::FilesystemRejected(
                FilesystemCause::UnsafePath,
            ));
        }
        Ok(())
    }

    /// Removes the database file that an interrupted initialization left behind, if there is one.
    pub(crate) fn remove_incomplete_database(&self) -> Result<(), StorageError> {
        self.require_absent_guard()?;
        match unlinkat(&self.directory, DATABASE_FILE, AtFlags::empty()) {
            Ok(()) | Err(rustix::io::Errno::NOENT) => Ok(()),
            Err(error) => Err(rustix_rejected(error)),
        }
    }

    /// Publishes the first guard without replacing a concurrently created entry.
    pub(crate) fn install_initial_guard(&self, bytes: &[u8]) -> Result<(), StorageError> {
        self.write_guard(bytes, RenameFlags::NOREPLACE)
    }

    /// Replaces the guard with create-exclusive temporary, file sync, rename, and directory sync.
    pub fn replace_guard(&self, bytes: &[u8]) -> Result<(), StorageError> {
        self.write_guard(bytes, RenameFlags::empty())
    }

    fn write_guard(&self, bytes: &[u8], flags: RenameFlags) -> Result<(), StorageError> {
        let temporary_name = random_guard_temporary_name()?;
        self.faults.check(
            StorageFaultSite::GuardTemporaryCreate,
            StorageFaultBoundary::Before,
        )?;
        let temporary = openat(
            &self.directory,
            temporary_name.as_str(),
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::RUSR | Mode::WUSR,
        )
        .map_err(rustix_rejected)?;
        validate_file(&temporary, FileType::RegularFile, Mode::RUSR | Mode::WUSR)?;
        require_same_filesystem(&self.directory, &temporary)?;
        self.faults.check(
            StorageFaultSite::GuardTemporaryCreate,
            StorageFaultBoundary::After,
        )?;
        let mut file = File::from(temporary);
        self.faults
            .check(StorageFaultSite::GuardWrite, StorageFaultBoundary::Before)?;
        file.write_all(bytes).map_err(io_rejected)?;
        self.faults
            .check(StorageFaultSite::GuardWrite, StorageFaultBoundary::After)?;
        self.faults.check(
            StorageFaultSite::GuardFileSync,
            StorageFaultBoundary::Before,
        )?;
        file.sync_all().map_err(io_rejected)?;
        self.faults
            .check(StorageFaultSite::GuardFileSync, StorageFaultBoundary::After)?;
        self.faults
            .check(StorageFaultSite::GuardRename, StorageFaultBoundary::Before)?;
        renameat_with(
            &self.directory,
            temporary_name.as_str(),
            &self.directory,
            GUARD_FILE,
            flags,
        )
        .map_err(rustix_rejected)?;
        self.faults
            .check(StorageFaultSite::GuardRename, StorageFaultBoundary::After)?;
        self.faults.check(
            StorageFaultSite::GuardDirectorySync,
            StorageFaultBoundary::Before,
        )?;
        fsync(&self.directory).map_err(rustix_rejected)?;
        self.faults.check(
            StorageFaultSite::GuardDirectorySync,
            StorageFaultBoundary::After,
        )?;
        let reopened = self.read_guard(bytes.len())?;
        if reopened != bytes {
            return Err(StorageError::AuthenticationFailed);
        }
        Ok(())
    }

    /// Creates the private file of one scratch database, which is removed when it closes.
    pub(crate) fn create_recovery_scratch(&self) -> Result<ScratchLocation, StorageError> {
        let temporary_name = random_temporary_name(RECOVERY_SCRATCH_PREFIX)?;
        let scratch = openat(
            &self.directory,
            temporary_name.as_str(),
            OFlags::RDWR | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::RUSR | Mode::WUSR,
        )
        .map_err(rustix_rejected)?;
        validate_file(&scratch, FileType::RegularFile, Mode::RUSR | Mode::WUSR)?;
        require_same_filesystem(&self.directory, &scratch)?;
        Ok(ScratchLocation::Exclusive {
            file: File::from(scratch),
            directory: self.directory.try_clone().map_err(io_rejected)?,
            name: temporary_name,
        })
    }
}

impl InspectionStateDirectory {
    /// Opens an existing mode-0700 state directory without taking write
    /// authority over any entry.
    pub fn open(path: &Path) -> Result<Self, StorageError> {
        let construction_sibling = construction_sibling(path)?;
        let directory_fd = openat(
            CWD,
            path,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(rustix_rejected)?;
        validate_file(&directory_fd, FileType::Directory, Mode::RWXU)?;
        require_supported_filesystem(&directory_fd)?;
        let block_size = fstatvfs(&directory_fd).map_err(rustix_rejected)?.f_frsize;
        let database_fd = openat(
            &directory_fd,
            DATABASE_FILE,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(rustix_rejected)?;
        validate_file(&database_fd, FileType::RegularFile, Mode::RUSR | Mode::WUSR)?;
        require_same_filesystem(&directory_fd, &database_fd)?;
        Ok(Self {
            directory: File::from(directory_fd),
            database: File::from(database_fd),
            construction_sibling,
            block_size,
        })
    }

    /// Returns the fundamental allocation block size of the filesystem.
    #[must_use]
    pub const fn block_size(&self) -> u64 {
        self.block_size
    }

    /// Returns a process-local path to the already validated database
    /// descriptor. redb opens this path read-only and therefore cannot race a
    /// replacement of the state-directory entry.
    pub(crate) fn database_descriptor_path(&self) -> PathBuf {
        PathBuf::from(format!("/proc/self/fd/{}", self.database.as_raw_fd()))
    }

    pub(crate) fn open_database_file(&self) -> Result<File, StorageError> {
        self.database.try_clone().map_err(io_rejected)
    }

    /// Reads and validates the fixed rollback guard without write authority.
    pub(crate) fn read_guard(&self, expected_bytes: usize) -> Result<Vec<u8>, StorageError> {
        let fd = openat(
            &self.directory,
            GUARD_FILE,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(rustix_rejected)?;
        validate_file(&fd, FileType::RegularFile, Mode::RUSR | Mode::WUSR)?;
        require_same_filesystem(&self.directory, &fd)?;
        let file = File::from(fd);
        let mut bytes = Vec::new();
        bytes
            .try_reserve_exact(expected_bytes)
            .map_err(|_| StorageError::AllocationFailed)?;
        file.take(
            u64::try_from(
                expected_bytes
                    .checked_add(1)
                    .ok_or(StorageError::Overflow)?,
            )
            .map_err(|_| StorageError::Overflow)?,
        )
        .read_to_end(&mut bytes)
        .map_err(io_rejected)?;
        if bytes.len() != expected_bytes {
            return Err(StorageError::InvalidEncoding);
        }
        Ok(bytes)
    }

    /// Samples UID-available bytes and computes the checked effective reserve.
    pub(crate) fn capacity(
        &self,
        fixed_reserve_bytes: u64,
        reserve_percent: u8,
    ) -> Result<FilesystemCapacity, StorageError> {
        if reserve_percent > 100 {
            return Err(StorageError::LimitExceeded);
        }
        let statistics = fstatvfs(&self.directory).map_err(rustix_rejected)?;
        capacity_from_statistics(&statistics, fixed_reserve_bytes, reserve_percent)
    }

    /// How many unfinished restores into this path there are: one or none.
    pub(crate) fn pending_construction(&self) -> Result<u64, StorageError> {
        pending_construction(&self.construction_sibling)
    }

    /// Creates an anonymous mode-0600 scratch inode on the state
    /// filesystem. Unsupported `O_TMPFILE` is a closed inspection failure.
    pub(crate) fn create_anonymous_scratch(&self) -> Result<File, StorageError> {
        let scratch = openat(
            &self.directory,
            ".",
            OFlags::RDWR | OFlags::TMPFILE | OFlags::CLOEXEC,
            Mode::RUSR | Mode::WUSR,
        )
        .map_err(rustix_rejected)?;
        validate_file(&scratch, FileType::RegularFile, Mode::RUSR | Mode::WUSR)?;
        let metadata = fstat(&scratch).map_err(rustix_rejected)?;
        if metadata.st_nlink != 0 {
            return Err(StorageError::FilesystemRejected(
                FilesystemCause::UnsafePath,
            ));
        }
        require_same_filesystem(&self.directory, &scratch)?;
        Ok(File::from(scratch))
    }
}

fn random_guard_temporary_name() -> Result<String, StorageError> {
    random_temporary_name(GUARD_TEMPORARY_PREFIX)
}

/// Looks for the staging directory of an unfinished restore, and at nothing else.
fn pending_construction(sibling: &Path) -> Result<u64, StorageError> {
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    match openat(CWD, sibling, flags, Mode::empty()) {
        Ok(directory) => {
            validate_file(&directory, FileType::Directory, Mode::RWXU)?;
            Ok(1)
        }
        Err(rustix::io::Errno::NOENT) => Ok(0),
        Err(error) => Err(rustix_rejected(error)),
    }
}

fn construction_sibling(path: &Path) -> Result<PathBuf, StorageError> {
    let output_name =
        path.file_name()
            .and_then(|name| name.to_str())
            .ok_or(StorageError::FilesystemRejected(
                FilesystemCause::UnsafePath,
            ))?;
    validate_single_component(output_name)?;
    let parent = path.parent().ok_or(StorageError::FilesystemRejected(
        FilesystemCause::UnsafePath,
    ))?;
    let sibling = format!(".{output_name}{}", crate::restore::STAGING_SUFFIX);
    validate_single_component(&sibling)?;
    Ok(parent.join(sibling))
}

/// Computes UID-available bytes and the effective reserve `max(fixed, ceil(total * percent / 100))`.
fn capacity_from_statistics(
    statistics: &StatVfs,
    fixed_reserve_bytes: u64,
    reserve_percent: u8,
) -> Result<FilesystemCapacity, StorageError> {
    let block_size = statistics.f_frsize;
    let available_bytes = statistics
        .f_bavail
        .checked_mul(block_size)
        .ok_or(StorageError::Overflow)?;
    let total_bytes = statistics
        .f_blocks
        .checked_mul(block_size)
        .ok_or(StorageError::Overflow)?;
    let percentage_reserve = total_bytes
        .checked_mul(u64::from(reserve_percent))
        .and_then(|bytes| bytes.checked_add(99))
        .ok_or(StorageError::Overflow)?
        / 100;
    Ok(FilesystemCapacity {
        available_bytes,
        reserve_bytes: fixed_reserve_bytes.max(percentage_reserve),
    })
}

fn random_temporary_name(prefix: &str) -> Result<String, StorageError> {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut random = [0_u8; 16];
    OsEntropy::fill(&mut random)?;
    let capacity = prefix.len().checked_add(32).ok_or(StorageError::Overflow)?;
    let mut name = String::with_capacity(capacity);
    name.push_str(prefix);
    for byte in random {
        let high = usize::from(byte >> 4);
        let low = usize::from(byte & 0x0f);
        name.push(char::from(
            *HEX.get(high).ok_or(StorageError::InvalidEncoding)?,
        ));
        name.push(char::from(
            *HEX.get(low).ok_or(StorageError::InvalidEncoding)?,
        ));
    }
    Ok(name)
}

fn validate_single_component(name: &str) -> Result<(), StorageError> {
    let mut components = Path::new(name).components();
    if name.is_empty()
        || !matches!(components.next(), Some(Component::Normal(_)))
        || components.next().is_some()
    {
        return Err(StorageError::FilesystemRejected(
            FilesystemCause::UnsafePath,
        ));
    }
    Ok(())
}

fn cleanup_random_temporaries(directory: &impl AsFd, prefix: &str) -> Result<(), StorageError> {
    for entry in Dir::read_from(directory).map_err(rustix_rejected)? {
        let entry = entry.map_err(rustix_rejected)?;
        let Ok(name) = entry.file_name().to_str() else {
            continue;
        };
        let Some(suffix) = name.strip_prefix(prefix) else {
            continue;
        };
        if suffix.len() != 32 || !suffix.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(StorageError::FilesystemRejected(
                FilesystemCause::UnsafePath,
            ));
        }
        unlinkat(directory, entry.file_name(), AtFlags::empty()).map_err(rustix_rejected)?;
    }
    Ok(())
}

impl Drop for StateDirectory {
    fn drop(&mut self) {
        let _ = self.writer_lock.unlock();
    }
}

fn validate_file(
    fd: &impl AsFd,
    expected_type: FileType,
    expected_mode: Mode,
) -> Result<(), StorageError> {
    let metadata = fstat(fd).map_err(rustix_rejected)?;
    if FileType::from_raw_mode(metadata.st_mode) != expected_type {
        return Err(StorageError::FilesystemRejected(
            FilesystemCause::UnsafePath,
        ));
    }
    if Mode::from_raw_mode(metadata.st_mode) != expected_mode {
        return Err(StorageError::FilesystemRejected(
            FilesystemCause::PermissionRejected,
        ));
    }
    Ok(())
}

/// Checks that there is room for a backup, and that the database can still change afterwards if it
/// is on the same file system.
pub(crate) fn admit_backup_output(
    file: &File,
    required_stream_bytes: u64,
    fixed_reserve_bytes: u64,
    reserve_percent: u8,
    faults: &StorageFaultInjector,
) -> Result<(), StorageError> {
    if reserve_percent > 100 {
        return Err(StorageError::LimitExceeded);
    }
    if file.metadata().map_err(io_rejected)?.len() != 0 {
        return Err(StorageError::FilesystemRejected(
            FilesystemCause::UnsafePath,
        ));
    }
    validate_file(file, FileType::RegularFile, Mode::RUSR | Mode::WUSR)?;
    let statistics = fstatvfs(file).map_err(rustix_rejected)?;
    let capacity = faults.observed_capacity(capacity_from_statistics(
        &statistics,
        fixed_reserve_bytes,
        reserve_percent,
    )?)?;
    let required = capacity
        .reserve_bytes
        .checked_add(MAX_STORAGE_TRANSACTION_PHYSICAL_GROWTH)
        .and_then(|bytes| bytes.checked_add(required_stream_bytes))
        .ok_or(StorageError::Overflow)?;
    if capacity.available_bytes < required {
        return Err(StorageError::FilesystemRejected(
            FilesystemCause::InsufficientCapacity,
        ));
    }
    Ok(())
}

fn require_same_filesystem<Left: std::os::fd::AsFd, Right: std::os::fd::AsFd>(
    left: Left,
    right: Right,
) -> Result<(), StorageError> {
    let left_stat = fstat(left).map_err(rustix_rejected)?;
    let right_stat = fstat(right).map_err(rustix_rejected)?;
    if left_stat.st_dev != right_stat.st_dev {
        return Err(StorageError::FilesystemRejected(
            FilesystemCause::UnsafePath,
        ));
    }
    Ok(())
}

/// Refuses a state directory on a filesystem type the store is not tested on.
fn require_supported_filesystem(directory: &impl AsFd) -> Result<(), StorageError> {
    let statistics = fstatfs(directory).map_err(rustix_rejected)?;
    if u64::try_from(statistics.f_type).is_ok_and(filesystem_is_supported) {
        Ok(())
    } else {
        Err(StorageError::FilesystemRejected(
            FilesystemCause::Unsupported,
        ))
    }
}

const fn filesystem_is_supported(magic: u64) -> bool {
    matches!(magic, EXT4_MAGIC | XFS_MAGIC | TMPFS_MAGIC)
}

/// The names in a directory, in order.
#[cfg(test)]
pub(crate) fn directory_names(directory: &Path) -> Result<Vec<String>, StorageError> {
    let entries = std::fs::read_dir(directory).map_err(io_rejected)?;
    let names = entries
        .filter_map(Result::ok)
        .map(|entry| entry.file_name());
    let mut names: Vec<String> = names
        .map(|name| name.to_string_lossy().into_owned())
        .collect();
    names.sort();
    Ok(names)
}

#[cfg(test)]
mod tests {
    use std::fs::{self, OpenOptions};
    use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::*;

    static NEXT_DIRECTORY: AtomicU64 = AtomicU64::new(0);

    struct TestDirectory(PathBuf);

    impl TestDirectory {
        fn create(label: &str) -> Result<Self, StorageError> {
            let sequence = NEXT_DIRECTORY.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "agenc-platform-{label}-{}-{sequence}",
                std::process::id()
            ));
            fs::create_dir(&path).map_err(io_rejected)?;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).map_err(io_rejected)?;
            Ok(Self(path))
        }

        fn create_file(&self, name: &str, mode: u32) -> Result<File, StorageError> {
            OpenOptions::new()
                .read(true)
                .write(true)
                .create_new(true)
                .mode(mode)
                .open(self.0.join(name))
                .map_err(io_rejected)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TestDirectory {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn block_size_of(path: &Path) -> Result<u64, StorageError> {
        let directory = File::open(path).map_err(io_rejected)?;
        Ok(fstatvfs(&directory).map_err(rustix_rejected)?.f_frsize)
    }

    #[test]
    fn only_the_tested_filesystem_types_are_supported() {
        for supported in [0xEF53, 0x5846_5342, 0x0102_1994] {
            assert!(filesystem_is_supported(supported));
        }
        // btrfs, NFS, overlayfs, FUSE, 9p, CIFS, ZFS, proc, and neighbours of a listed value.
        for refused in [
            0x9123_683E,
            0x6969,
            0x794C_7630,
            0x6573_5546,
            0x0102_1997,
            0xFF53_4D42,
            0x2FC1_2FC1,
            0x9FA0,
            0,
            0xEF52,
            0xEF54,
            u64::MAX,
        ] {
            assert!(!filesystem_is_supported(refused));
        }
    }

    #[test]
    fn an_open_directory_on_another_filesystem_is_refused() -> Result<(), StorageError> {
        let unsupported = Err(StorageError::FilesystemRejected(
            FilesystemCause::Unsupported,
        ));
        let process = File::open("/proc/self").map_err(io_rejected)?;
        assert_eq!(require_supported_filesystem(&process), unsupported);
        let directory = TestDirectory::create("supported")?;
        let opened = File::open(directory.path()).map_err(io_rejected)?;
        assert_eq!(require_supported_filesystem(&opened), Ok(()));
        Ok(())
    }

    #[test]
    fn a_backup_name_is_exactly_one_path_component() {
        assert!(BackupDestination::new(Path::new("/tmp"), "backup.bin").is_ok());
        for name in ["", ".", "..", "nested/backup", "/absolute"] {
            assert!(matches!(
                BackupDestination::new(Path::new("/tmp"), name),
                Err(StorageError::FilesystemRejected(_))
            ));
        }
    }

    #[test]
    fn backup_directory_reader_is_bounded_and_opens_only_safe_candidates()
    -> Result<(), StorageError> {
        use std::io::{Read as _, Write as _};
        use std::os::unix::fs::symlink;

        let directory = TestDirectory::create("backup-reader")?;
        let mut file = directory.create_file("candidate.agenc-backup", 0o600)?;
        file.write_all(b"verified-input").map_err(io_rejected)?;
        drop(file);
        symlink(
            directory.path().join("candidate.agenc-backup"),
            directory.path().join("linked.agenc-backup"),
        )
        .map_err(io_rejected)?;

        let mut reader = BackupDirectoryReader::open(directory.path(), 4)?;
        let mut names = Vec::new();
        while let Some(name) = reader.next_name()? {
            names.push(name);
        }
        names.sort();
        assert_eq!(
            names,
            vec![
                "candidate.agenc-backup".to_owned(),
                "linked.agenc-backup".to_owned()
            ]
        );
        let mut candidate = reader.open_candidate("candidate.agenc-backup")?;
        let mut bytes = Vec::new();
        candidate.read_to_end(&mut bytes).map_err(io_rejected)?;
        assert_eq!(bytes, b"verified-input");
        assert!(matches!(
            reader.open_candidate("linked.agenc-backup").err(),
            Some(StorageError::FilesystemRejected(_))
        ));

        let mut bounded = BackupDirectoryReader::open(directory.path(), 3)?;
        let mut next = bounded.next_name();
        assert!(matches!(next, Ok(Some(_))));
        // Both dot entries consume budget. The filesystem may return one after a candidate.
        for _ in 0..names.len() {
            let Ok(Some(name)) = &next else { break };
            assert!(names.contains(name));
            next = bounded.next_name();
        }
        assert_eq!(next, Err(StorageError::LimitExceeded));
        Ok(())
    }

    #[test]
    fn temporary_cleanup_removes_only_well_formed_owned_files() -> Result<(), StorageError> {
        let directory = TestDirectory::create("cleanup")?;
        let directory_fd = openat(
            CWD,
            directory.path(),
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(rustix_rejected)?;
        let prefix = ".agenc-test-";
        let valid_name = format!("{prefix}{}", "a".repeat(32));
        directory.create_file(&valid_name, 0o600)?;
        directory.create_file("unrelated", 0o600)?;
        cleanup_random_temporaries(&directory_fd, prefix)?;
        assert!(!directory.path().join(valid_name).exists());
        assert!(directory.path().join("unrelated").exists());

        directory.create_file(&format!("{prefix}short"), 0o600)?;
        assert!(matches!(
            cleanup_random_temporaries(&directory_fd, prefix),
            Err(StorageError::FilesystemRejected(_))
        ));
        Ok(())
    }

    #[test]
    fn temporary_cleanup_uses_the_open_directory_after_path_replacement() -> Result<(), StorageError>
    {
        let root = TestDirectory::create("cleanup-replaced-path")?;
        let path = root.path().join("original");
        let moved = root.path().join("moved");
        fs::create_dir(&path).map_err(io_rejected)?;
        let directory = openat(
            CWD,
            &path,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(rustix_rejected)?;
        let prefix = ".agenc-test-";
        let name = format!("{prefix}{}", "a".repeat(32));
        fs::write(path.join(&name), b"owned temporary").map_err(io_rejected)?;
        fs::rename(&path, &moved).map_err(io_rejected)?;
        fs::create_dir(&path).map_err(io_rejected)?;
        // A malformed entry in the replacement must not influence the open authority.
        let decoy = path.join(format!("{prefix}short"));
        fs::write(&decoy, b"unrelated directory").map_err(io_rejected)?;
        cleanup_random_temporaries(&directory, prefix)?;
        assert!(!moved.join(&name).exists());
        assert_eq!(
            fs::read(&decoy).map_err(io_rejected)?,
            b"unrelated directory"
        );

        // A second pass must have a fresh enumeration cursor on that same directory.
        fs::write(moved.join(&name), b"later temporary").map_err(io_rejected)?;
        cleanup_random_temporaries(&directory, prefix)?;
        assert!(!moved.join(&name).exists());
        assert!(decoy.exists());
        Ok(())
    }

    #[test]
    fn inspection_keeps_directory_entries_and_uses_anonymous_scratch() -> Result<(), StorageError> {
        let directory = TestDirectory::create("inspection")?;
        directory.create_file(DATABASE_FILE, 0o600)?;
        directory.create_file(GUARD_FILE, 0o600)?;
        let recovery_temporary = format!("{RECOVERY_SCRATCH_PREFIX}{}", "a".repeat(32));
        let guard_temporary = format!("{GUARD_TEMPORARY_PREFIX}{}", "b".repeat(32));
        directory.create_file(&recovery_temporary, 0o600)?;
        directory.create_file(&guard_temporary, 0o600)?;
        let entries = || -> Result<Vec<String>, StorageError> {
            let mut names = fs::read_dir(directory.path())
                .map_err(io_rejected)?
                .map(|entry| {
                    entry
                        .map_err(io_rejected)?
                        .file_name()
                        .into_string()
                        .map_err(|_| StorageError::FilesystemRejected(FilesystemCause::UnsafePath))
                })
                .collect::<Result<Vec<_>, _>>()?;
            names.sort();
            Ok(names)
        };
        let before = entries()?;
        let inspection = InspectionStateDirectory::open(directory.path())?;
        assert_eq!(inspection.block_size(), block_size_of(directory.path())?);
        assert!(!directory.path().join(WRITER_LOCK_FILE).exists());
        let scratch = inspection.create_anonymous_scratch()?;
        let metadata = fstat(&scratch).map_err(rustix_rejected)?;
        assert_eq!(metadata.st_nlink, 0);
        assert_eq!(
            Mode::from_raw_mode(metadata.st_mode),
            Mode::RUSR | Mode::WUSR
        );
        assert_eq!(entries()?, before);
        drop(scratch);
        drop(inspection);
        assert_eq!(entries()?, before);
        assert!(directory.path().join(recovery_temporary).exists());
        assert!(directory.path().join(guard_temporary).exists());
        Ok(())
    }

    fn written_backup_output(
        directory: &TestDirectory,
        final_name: &str,
        body: &[u8],
    ) -> Result<BackupOutput, StorageError> {
        let mut output = BackupOutput::create(
            directory.path(),
            final_name,
            StorageFaultInjector::disabled(),
        )?;
        output.file_mut().write_all(body).map_err(io_rejected)?;
        Ok(output)
    }

    /// A failure after the irreversible rename retracts the artifact the
    /// same operation wrote, proves it by inode, syncs the directory, and
    /// leaves nothing under either name, so the same-name retry publishes.
    #[test]
    fn a_failure_after_the_rename_retracts_only_the_written_inode_and_frees_the_name()
    -> Result<(), StorageError> {
        let directory = TestDirectory::create("backup-retract")?;
        let mut output = written_backup_output(&directory, "state.backup", b"verified bytes")?;
        output.after_rename = Some(Box::new(|_, _, _| Err(StorageError::DatabaseRejected)));
        assert_eq!(output.publish().err(), Some(StorageError::DatabaseRejected));
        assert_eq!(directory_names(directory.path())?, Vec::<String>::new());

        let retry = written_backup_output(&directory, "state.backup", b"verified bytes")?;
        let published = retry.publish()?;
        assert_eq!(
            fs::read(directory.path().join("state.backup")).map_err(io_rejected)?,
            b"verified bytes"
        );
        assert!(same_inode(&published.file, &published.file)?);
        assert_eq!(
            directory_names(directory.path())?,
            vec![String::from("state.backup")]
        );
        Ok(())
    }

    /// A final name that no longer refers to the written inode is a foreign
    /// artifact: publication fails and the foreign file is never unlinked or
    /// overwritten, whatever it contains.
    #[test]
    fn a_replaced_final_inode_fails_publication_without_touching_the_foreign_file()
    -> Result<(), StorageError> {
        let directory = TestDirectory::create("backup-foreign")?;
        let mut output = written_backup_output(&directory, "state.backup", b"ours")?;
        output.after_rename = Some(Box::new(|directory, _, final_name| {
            // Another actor replaces the just-published name with its own
            // inode between the rename and the reopen.
            let foreign = format!("{final_name}.foreign");
            let fd = openat(
                directory,
                foreign.as_str(),
                OFlags::RDWR | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::RUSR | Mode::WUSR,
            )
            .map_err(rustix_rejected)?;
            File::from(fd).write_all(b"theirs").map_err(io_rejected)?;
            renameat_with(
                directory,
                foreign.as_str(),
                directory,
                final_name,
                RenameFlags::empty(),
            )
            .map_err(rustix_rejected)
        }));
        assert_eq!(
            output.publish().err(),
            Some(StorageError::FilesystemRejected(
                FilesystemCause::UnsafePath
            ))
        );
        assert_eq!(
            fs::read(directory.path().join("state.backup")).map_err(io_rejected)?,
            b"theirs"
        );
        assert_eq!(
            directory_names(directory.path())?,
            vec![String::from("state.backup")]
        );
        // The occupied name refuses a same-name retry instead of replacing it.
        let retry = written_backup_output(&directory, "state.backup", b"ours again")?;
        assert_eq!(
            retry.publish().err(),
            Some(StorageError::FilesystemRejected(
                FilesystemCause::UnsafePath
            ))
        );
        assert_eq!(
            fs::read(directory.path().join("state.backup")).map_err(io_rejected)?,
            b"theirs"
        );
        Ok(())
    }

    /// A final artifact whose mode was changed after the rename fails the
    /// reopen validation; it is still the written inode, so it is retracted.
    #[test]
    fn a_final_artifact_that_fails_validation_after_the_rename_is_retracted()
    -> Result<(), StorageError> {
        let directory = TestDirectory::create("backup-mode")?;
        let mut output = written_backup_output(&directory, "state.backup", b"ours")?;
        output.after_rename = Some(Box::new(|directory, _, final_name| {
            let path = directory_path_of(directory)?.join(final_name);
            fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).map_err(io_rejected)
        }));
        assert_eq!(
            output.publish().err(),
            Some(StorageError::FilesystemRejected(
                FilesystemCause::PermissionRejected
            ))
        );
        assert_eq!(directory_names(directory.path())?, Vec::<String>::new());
        Ok(())
    }

    /// A crash after the rename cannot retract: the complete file (synced
    /// before the rename) stays under the final name, a same-name retry is
    /// refused rather than replacing it, and a fresh name still publishes.
    #[test]
    fn a_crash_after_the_rename_leaves_a_complete_artifact_that_a_retry_never_replaces()
    -> Result<(), StorageError> {
        let directory = TestDirectory::create("backup-crash")?;
        let output = written_backup_output(&directory, "state.backup", b"complete")?;
        output.file.sync_all().map_err(io_rejected)?;
        renameat_with(
            &output.directory,
            output.temporary_name.as_str(),
            &output.directory,
            output.final_name.as_str(),
            RenameFlags::NOREPLACE,
        )
        .map_err(rustix_rejected)?;
        // The process ends here without completing publication.
        drop(output);
        assert_eq!(
            directory_names(directory.path())?,
            vec![String::from("state.backup")]
        );
        let retry = written_backup_output(&directory, "state.backup", b"retry")?;
        assert_eq!(
            retry.publish().err(),
            Some(StorageError::FilesystemRejected(
                FilesystemCause::UnsafePath
            ))
        );
        assert_eq!(
            fs::read(directory.path().join("state.backup")).map_err(io_rejected)?,
            b"complete"
        );
        let fresh = written_backup_output(&directory, "state-2.backup", b"fresh")?;
        drop(fresh.publish()?);
        assert_eq!(
            directory_names(directory.path())?,
            vec![String::from("state-2.backup"), String::from("state.backup")]
        );
        Ok(())
    }

    fn directory_path_of(directory: &File) -> Result<PathBuf, StorageError> {
        fs::read_link(format!("/proc/self/fd/{}", directory.as_raw_fd())).map_err(io_rejected)
    }

    #[test]
    fn backup_outputs_hold_the_directory_lock_and_sweep_only_stale_temporaries()
    -> Result<(), StorageError> {
        let directory = TestDirectory::create("backup-lock")?;
        let faults = StorageFaultInjector::disabled();
        let first = BackupOutput::create(directory.path(), "first.backup", faults.clone())?;
        assert_eq!(
            BackupOutput::create(directory.path(), "second.backup", faults.clone()).err(),
            Some(StorageError::WriterLocked)
        );
        drop(first);

        let stale = format!("{BACKUP_TEMPORARY_PREFIX}{}", "b".repeat(32));
        directory.create_file(&stale, 0o600)?;
        let second = BackupOutput::create(directory.path(), "second.backup", faults)?;
        assert!(!directory.path().join(stale).exists());
        drop(second);
        assert_eq!(
            fs::read_dir(directory.path()).map_err(io_rejected)?.count(),
            0
        );
        Ok(())
    }

    #[test]
    fn file_validation_and_backup_admission_fail_closed() -> Result<(), StorageError> {
        let directory = TestDirectory::create("admission")?;
        let file = directory.create_file("empty", 0o600)?;
        validate_file(&file, FileType::RegularFile, Mode::RUSR | Mode::WUSR)?;
        // Each refusal keeps its closed cause: type, mode, configuration,
        // and state are distinguishable to an operator and to a test.
        assert_eq!(
            validate_file(&file, FileType::Directory, Mode::RUSR | Mode::WUSR),
            Err(StorageError::FilesystemRejected(
                FilesystemCause::UnsafePath
            ))
        );
        assert_eq!(
            validate_file(&file, FileType::RegularFile, Mode::RUSR),
            Err(StorageError::FilesystemRejected(
                FilesystemCause::PermissionRejected
            ))
        );
        assert_eq!(
            admit_backup_output(&file, 0, 0, 101, &StorageFaultInjector::disabled()),
            Err(StorageError::LimitExceeded)
        );
        assert_eq!(
            admit_backup_output(&file, u64::MAX / 2, 0, 0, &StorageFaultInjector::disabled()),
            Err(StorageError::FilesystemRejected(
                FilesystemCause::InsufficientCapacity
            ))
        );
        admit_backup_output(&file, 0, 0, 0, &StorageFaultInjector::disabled())?;
        assert_eq!(
            admit_backup_output(
                &file,
                u64::MAX,
                u64::MAX,
                0,
                &StorageFaultInjector::disabled()
            ),
            Err(StorageError::Overflow)
        );

        file.set_len(1).map_err(io_rejected)?;
        assert_eq!(
            admit_backup_output(&file, 0, 0, 0, &StorageFaultInjector::disabled()),
            Err(StorageError::FilesystemRejected(
                FilesystemCause::UnsafePath
            ))
        );
        // Raw operating-system failures classify at the adapter boundary and
        // keep nothing but the cause.
        assert_eq!(
            io_rejected(std::io::Error::from_raw_os_error(2)),
            StorageError::FilesystemRejected(FilesystemCause::MissingState)
        );
        assert_eq!(
            io_rejected(std::io::Error::from_raw_os_error(13)),
            StorageError::FilesystemRejected(FilesystemCause::PermissionRejected)
        );
        assert_eq!(
            rustix_rejected(rustix::io::Errno::NOSPC),
            StorageError::FilesystemRejected(FilesystemCause::InsufficientCapacity)
        );
        assert_eq!(
            rustix_rejected(rustix::io::Errno::IO),
            StorageError::FilesystemRejected(FilesystemCause::IoFailure)
        );
        require_same_filesystem(directory.create_file("second", 0o600)?, file)?;
        Ok(())
    }

    #[test]
    fn initial_guard_publication_preserves_an_entry_created_after_admission()
    -> Result<(), StorageError> {
        let directory = TestDirectory::create("initial-guard-race")?;
        let state = StateDirectory::open(directory.path())?;
        state.require_absent_guard()?;
        let mut previous = directory.create_file(GUARD_FILE, 0o600)?;
        previous.write_all(b"previous").map_err(io_rejected)?;
        assert!(matches!(
            state.install_initial_guard(b"replacement"),
            Err(StorageError::FilesystemRejected(_))
        ));
        assert_eq!(state.read_guard(8)?, b"previous");
        assert!(matches!(
            state.require_absent_guard(),
            Err(StorageError::FilesystemRejected(_))
        ));
        Ok(())
    }

    #[test]
    fn first_guard_publication_preserves_later_normal_replacement() -> Result<(), StorageError> {
        let directory = TestDirectory::create("initial-guard")?;
        let state = StateDirectory::open(directory.path())?;
        state.require_absent_guard()?;
        state.install_initial_guard(b"initial")?;
        assert_eq!(state.read_guard(7)?, b"initial");
        assert!(matches!(
            state.install_initial_guard(b"replacement"),
            Err(StorageError::FilesystemRejected(_))
        ));
        state.replace_guard(b"committed")?;
        assert_eq!(state.read_guard(9)?, b"committed");
        Ok(())
    }

    #[test]
    fn state_directory_exercises_capacity_guard_and_exclusive_database_paths()
    -> Result<(), StorageError> {
        let directory = TestDirectory::create("state")?;
        let stale_guard = format!("{GUARD_TEMPORARY_PREFIX}{}", "c".repeat(32));
        directory.create_file(&stale_guard, 0o600)?;
        let state = StateDirectory::open(directory.path())?;
        assert!(!directory.path().join(stale_guard).exists());
        assert_eq!(state.block_size(), block_size_of(directory.path())?);
        assert_eq!(state.capacity(0, 101), Err(StorageError::LimitExceeded));
        let capacity = state.capacity(0, 0)?;
        assert!(capacity.available_bytes > 0);

        assert_eq!(
            state.read_guard(1),
            Err(StorageError::FilesystemRejected(
                FilesystemCause::MissingState
            ))
        );
        state.replace_guard(b"guard")?;
        assert_eq!(state.read_guard(5)?, b"guard");
        assert_eq!(state.read_guard(4), Err(StorageError::InvalidEncoding));

        let database = state.create_database_file()?;
        assert_eq!(database.metadata().map_err(io_rejected)?.len(), 0);
        assert!(matches!(
            state.create_database_file(),
            Err(StorageError::FilesystemRejected(_))
        ));
        assert_eq!(
            state
                .open_database_file()?
                .metadata()
                .map_err(io_rejected)?
                .len(),
            0
        );
        let ScratchLocation::Exclusive {
            file: scratch,
            name,
            ..
        } = state.create_recovery_scratch()?
        else {
            return Err(StorageError::StaleState);
        };
        assert_eq!(scratch.metadata().map_err(io_rejected)?.len(), 0);
        assert!(directory.path().join(name).exists());
        Ok(())
    }
}
