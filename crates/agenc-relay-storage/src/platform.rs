//! The files of the storage: what a directory must be like, the lock of the writer, the guard, the
//! files of backups, and the room on the disk.
//!
//! Every file is opened below its open directory, and never through a symbolic link.

use std::fs::File;
use std::io::{Read as _, Write as _};
use std::os::fd::{AsFd, AsRawFd as _};
use std::path::{Component, Path, PathBuf};

use agenc_relay_crypto::OsEntropy;
use rustix::fs::{
    AtFlags, CWD, Dir, FileType, Mode, OFlags, RenameFlags, fstat, fstatfs, fstatvfs, fsync,
    openat, renameat_with, statat, unlinkat,
};
use rustix::path::Arg;

use crate::scratch::ScratchLocation;
use crate::{
    FilesystemCause, MAX_STORAGE_TRANSACTION_PHYSICAL_GROWTH, StorageEngineLimits, StorageError,
    StorageFaultInjector, StorageFaultSite, filesystem_rejected,
};

const DATABASE_FILE: &str = "database.redb";
const GUARD_FILE: &str = "rollback.guard";
const WRITER_LOCK_FILE: &str = "writer.lock";
/// How the names of temporary files begin. 32 random hexadecimal digits follow.
const BACKUP_TEMPORARY_PREFIX: &str = ".agenc-backup-tmp-v1-";
const RECOVERY_SCRATCH_PREFIX: &str = ".agenc-recovery-scratch-v1-";
const GUARD_TEMPORARY_PREFIX: &str = ".rollback.guard.agenc-tmp-v1-";

/// `fstatfs` magic of ext4.
const EXT4_MAGIC: u64 = 0xEF53;
/// `fstatfs` magic of XFS.
const XFS_MAGIC: u64 = 0x5846_5342;
/// `fstatfs` magic of tmpfs. It is accepted for tests: its content does not survive a reboot.
const TMPFS_MAGIC: u64 = 0x0102_1994;

/// Files and directories of the storage are for its own user only.
const PRIVATE_FILE: Mode = Mode::RUSR.union(Mode::WUSR);
const PRIVATE_DIRECTORY: Mode = Mode::RWXU;

/// How much of a file system is free.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct FilesystemCapacity {
    /// What the relay could still write.
    pub(crate) available_bytes: u64,
    /// What it has to leave free: the larger one of the two settings for the reserve.
    pub(crate) reserve_bytes: u64,
}

impl FilesystemCapacity {
    /// Asks the file system on which a file or a directory is.
    fn of(file: &impl AsFd, limits: &StorageEngineLimits) -> Result<Self, StorageError> {
        let statistics = fstatvfs(file).map_err(filesystem_rejected)?;
        let bytes = |blocks: u64| {
            blocks
                .checked_mul(statistics.f_frsize)
                .ok_or(StorageError::Overflow)
        };
        let percent = bytes(statistics.f_blocks)?
            .checked_mul(u64::from(limits.reserve_percent))
            .ok_or(StorageError::Overflow)?
            .div_ceil(100);
        Ok(Self {
            available_bytes: bytes(statistics.f_bavail)?,
            reserve_bytes: limits.fixed_reserve_bytes.max(percent),
        })
    }

    /// Refuses if there is too little room above the reserve for the largest growth of an
    /// operation.
    pub(crate) fn require_growth(self) -> Result<(), StorageError> {
        self.require(MAX_STORAGE_TRANSACTION_PHYSICAL_GROWTH)
    }

    fn require(self, bytes: u64) -> Result<(), StorageError> {
        let required = self
            .reserve_bytes
            .checked_add(bytes)
            .ok_or(StorageError::Overflow)?;
        if self.available_bytes < required {
            return Err(StorageError::FilesystemRejected(
                FilesystemCause::InsufficientCapacity,
            ));
        }
        Ok(())
    }
}

/// The directory of a database that this process may change. No other process can open it so as
/// long as this is there.
pub struct StateDirectory {
    directory: File,
    writer_lock: File,
    construction_sibling: PathBuf,
    block_size: u64,
    faults: StorageFaultInjector,
}

/// The directory of a database that this process only reads. Nothing in it changes: there is no
/// lock, and what an interrupted run has left stays there.
pub struct InspectionStateDirectory {
    directory: File,
    database: File,
    construction_sibling: PathBuf,
}

/// Renames a file or a directory, and never replaces one that is there already.
pub fn rename_path_no_replace(source: &Path, target: &Path) -> Result<(), StorageError> {
    rename_no_replace(CWD, source, target)
}

/// Renames without replacing anything. NFS and some other file systems cannot do that.
fn rename_no_replace(
    directory: impl AsFd,
    source: impl Arg,
    target: impl Arg,
) -> Result<(), StorageError> {
    renameat_with(
        &directory,
        source,
        &directory,
        target,
        RenameFlags::NOREPLACE,
    )
    .map_err(|error| match error {
        rustix::io::Errno::INVAL => StorageError::FilesystemRejected(FilesystemCause::Unsupported),
        other => filesystem_rejected(other),
    })
}

/// Where a backup goes.
pub struct BackupDestination {
    directory_path: PathBuf,
    final_name: String,
}

impl BackupDestination {
    /// Takes a directory and the name of a file in it. Nothing is made before the rows of the
    /// backup have been checked.
    pub fn new(directory_path: &Path, final_name: &str) -> Result<Self, StorageError> {
        validate_single_component(final_name)?;
        Ok(Self {
            directory_path: directory_path.to_path_buf(),
            final_name: final_name.to_owned(),
        })
    }
}

/// Reads a directory with backups.
pub struct BackupDirectoryReader {
    entries: Dir,
    examined: usize,
    maximum_entries: usize,
}

impl BackupDirectoryReader {
    /// Opens the directory. Reading it fails if it has more entries than this.
    pub fn open(directory_path: &Path, maximum_entries: usize) -> Result<Self, StorageError> {
        let directory = open_private_directory(directory_path)?;
        Ok(Self {
            entries: Dir::new(directory).map_err(filesystem_rejected)?,
            examined: 0,
            maximum_entries,
        })
    }

    /// Returns the next name. Names that are no UTF-8 are left out.
    pub fn next_name(&mut self) -> Result<Option<String>, StorageError> {
        loop {
            let Some(entry) = self.entries.next() else {
                return Ok(None);
            };
            let entry = entry.map_err(filesystem_rejected)?;
            self.examined = self.examined.checked_add(1).ok_or(StorageError::Overflow)?;
            if self.examined > self.maximum_entries {
                return Err(StorageError::LimitExceeded);
            }
            match entry.file_name().to_str() {
                Ok("." | "..") | Err(_) => {}
                Ok(name) => return Ok(Some(name.to_owned())),
            }
        }
    }

    /// Opens one of the files.
    pub fn open_candidate(&self, name: &str) -> Result<File, StorageError> {
        validate_single_component(name)?;
        let directory = self.entries.fd().map_err(filesystem_rejected)?;
        open_private_file(&directory, name, OFlags::RDONLY)
    }
}

/// A backup that is being written. Its file has a random name until it is complete.
pub(crate) struct BackupOutput {
    directory: File,
    file: File,
    /// The present name of the file.
    name: String,
    final_name: String,
    is_published: bool,
    faults: StorageFaultInjector,
}

impl BackupOutput {
    /// Makes the file, and removes what interrupted backups have left in the directory.
    pub(crate) fn create(
        destination: BackupDestination,
        faults: StorageFaultInjector,
    ) -> Result<Self, StorageError> {
        let directory = open_private_directory(&destination.directory_path)?;
        // The lock is on the directory itself, so there is no file for it. As long as another
        // process makes a backup here, its file is no leftover.
        directory
            .try_lock()
            .map_err(|_| StorageError::WriterLocked)?;
        remove_temporary_files(&directory, BACKUP_TEMPORARY_PREFIX)?;
        let name = random_temporary_name(BACKUP_TEMPORARY_PREFIX)?;
        let file = create_private_file(&directory, &name)?;
        Ok(Self {
            directory,
            file,
            name,
            final_name: destination.final_name,
            is_published: false,
            faults,
        })
    }

    pub(crate) const fn file(&self) -> &File {
        &self.file
    }

    /// Refuses if there is no room for a backup of this length. It must leave so much that the
    /// database can still change if it is on the same file system.
    pub(crate) fn require_room(
        &self,
        stream_bytes: u64,
        limits: &StorageEngineLimits,
    ) -> Result<(), StorageError> {
        let capacity = FilesystemCapacity::of(&self.file, limits)?;
        let required = MAX_STORAGE_TRANSACTION_PHYSICAL_GROWTH
            .checked_add(stream_bytes)
            .ok_or(StorageError::Overflow)?;
        self.faults.observed_capacity(capacity)?.require(required)
    }

    /// Brings to the disk what has been written.
    pub(crate) fn sync(&self) -> Result<(), StorageError> {
        self.faults.run(StorageFaultSite::BackupFileSync, || {
            self.file.sync_all().map_err(filesystem_rejected)
        })
    }

    /// Gives the complete file its name, which must be free. If that fails, the name is free again
    /// afterwards, so the same backup can be tried once more.
    pub(crate) fn publish(mut self) -> Result<(), StorageError> {
        self.sync()?;
        let faults = self.faults.clone();
        faults.run(StorageFaultSite::BackupRename, || {
            rename_no_replace(
                &self.directory,
                self.name.as_str(),
                self.final_name.as_str(),
            )?;
            self.name.clone_from(&self.final_name);
            Ok(())
        })?;
        faults.run(StorageFaultSite::BackupDirectorySync, || {
            fsync(&self.directory).map_err(filesystem_rejected)
        })?;
        self.is_published = true;
        Ok(())
    }
}

impl Drop for BackupOutput {
    fn drop(&mut self) {
        if !self.is_published {
            let _ = unlinkat(&self.directory, self.name.as_str(), AtFlags::empty());
        }
    }
}

impl StateDirectory {
    /// Opens the directory of a database, takes the lock of the writer, and removes the temporary
    /// files that an interrupted run has left.
    pub fn open(path: &Path) -> Result<Self, StorageError> {
        Self::open_with_faults(path, StorageFaultInjector::disabled())
    }

    /// Opens the directory for a test that lets something fail.
    pub fn open_with_faults(
        path: &Path,
        faults: StorageFaultInjector,
    ) -> Result<Self, StorageError> {
        let construction_sibling = construction_sibling(path)?;
        let directory = open_private_directory(path)?;
        require_supported_filesystem(&directory)?;
        let writer_lock =
            open_private_file(&directory, WRITER_LOCK_FILE, OFlags::RDWR | OFlags::CREATE)?;
        faults.run(StorageFaultSite::WriterLock, || {
            writer_lock
                .try_lock()
                .map_err(|_| StorageError::WriterLocked)
        })?;
        remove_temporary_files(&directory, RECOVERY_SCRATCH_PREFIX)?;
        remove_temporary_files(&directory, GUARD_TEMPORARY_PREFIX)?;
        Ok(Self {
            block_size: fstatvfs(&directory).map_err(filesystem_rejected)?.f_frsize,
            directory,
            writer_lock,
            construction_sibling,
            faults,
        })
    }

    /// Returns the size of the blocks in which the file system gives out its room.
    pub(crate) const fn block_size(&self) -> u64 {
        self.block_size
    }

    pub(crate) fn faults(&self) -> StorageFaultInjector {
        self.faults.clone()
    }

    pub(crate) fn capacity(
        &self,
        limits: &StorageEngineLimits,
    ) -> Result<FilesystemCapacity, StorageError> {
        self.faults.run(StorageFaultSite::CapacityAdmission, || {
            let capacity = FilesystemCapacity::of(&self.directory, limits)?;
            self.faults.observed_capacity(capacity)
        })
    }

    /// How many unfinished restores into this path there are: one or none.
    pub(crate) fn pending_construction(&self) -> Result<u64, StorageError> {
        pending_construction(&self.construction_sibling)
    }

    pub(crate) fn open_database_file(&self) -> Result<File, StorageError> {
        open_private_file(&self.directory, DATABASE_FILE, OFlags::RDWR)
    }

    pub(crate) fn create_database_file(&self) -> Result<File, StorageError> {
        create_private_file(&self.directory, DATABASE_FILE)
    }

    pub(crate) fn read_guard(&self, expected_bytes: usize) -> Result<Vec<u8>, StorageError> {
        self.faults.run(StorageFaultSite::RecordRead, || {
            read_guard(&self.directory, expected_bytes)
        })
    }

    /// Reports whether the directory has a guard, whatever it is.
    ///
    /// The first guard is written last, so a directory without one holds no complete database.
    pub(crate) fn has_guard(&self) -> Result<bool, StorageError> {
        match statat(&self.directory, GUARD_FILE, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(_) => Ok(true),
            Err(rustix::io::Errno::NOENT) => Ok(false),
            Err(error) => Err(filesystem_rejected(error)),
        }
    }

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
            Err(error) => Err(filesystem_rejected(error)),
        }
    }

    /// Writes the first guard. It fails if there is one.
    pub(crate) fn install_initial_guard(&self, bytes: &[u8]) -> Result<(), StorageError> {
        self.write_guard(bytes, RenameFlags::NOREPLACE)
    }

    pub(crate) fn replace_guard(&self, bytes: &[u8]) -> Result<(), StorageError> {
        self.write_guard(bytes, RenameFlags::empty())
    }

    /// Writes a guard under another name and gives it its own when it is on the disk. So there is a
    /// complete guard at every moment, the old one or the new one.
    fn write_guard(&self, bytes: &[u8], flags: RenameFlags) -> Result<(), StorageError> {
        let faults = &self.faults;
        let name = random_temporary_name(GUARD_TEMPORARY_PREFIX)?;
        let mut file = faults.run(StorageFaultSite::GuardTemporaryCreate, || {
            create_private_file(&self.directory, &name)
        })?;
        faults.run(StorageFaultSite::GuardWrite, || {
            file.write_all(bytes).map_err(filesystem_rejected)
        })?;
        faults.run(StorageFaultSite::GuardFileSync, || {
            file.sync_all().map_err(filesystem_rejected)
        })?;
        faults.run(StorageFaultSite::GuardRename, || {
            renameat_with(
                &self.directory,
                name.as_str(),
                &self.directory,
                GUARD_FILE,
                flags,
            )
            .map_err(filesystem_rejected)
        })?;
        faults.run(StorageFaultSite::GuardDirectorySync, || {
            fsync(&self.directory).map_err(filesystem_rejected)
        })
    }

    /// Makes the file of a scratch.
    pub(crate) fn create_recovery_scratch(&self) -> Result<ScratchLocation, StorageError> {
        let name = random_temporary_name(RECOVERY_SCRATCH_PREFIX)?;
        Ok(ScratchLocation::Exclusive {
            file: create_private_file(&self.directory, &name)?,
            directory: self.directory.try_clone().map_err(filesystem_rejected)?,
            name,
        })
    }
}

impl Drop for StateDirectory {
    fn drop(&mut self) {
        let _ = self.writer_lock.unlock();
    }
}

impl InspectionStateDirectory {
    /// Opens the directory of a database that no relay uses.
    pub fn open(path: &Path) -> Result<Self, StorageError> {
        let construction_sibling = construction_sibling(path)?;
        let directory = open_private_directory(path)?;
        require_supported_filesystem(&directory)?;
        Ok(Self {
            database: open_private_file(&directory, DATABASE_FILE, OFlags::RDONLY)?,
            directory,
            construction_sibling,
        })
    }

    /// Returns a path that leads to the open database file, because redb takes a path. So it opens
    /// the same file, even if another one has taken its place meanwhile.
    pub(crate) fn database_descriptor_path(&self) -> PathBuf {
        PathBuf::from(format!("/proc/self/fd/{}", self.database.as_raw_fd()))
    }

    pub(crate) fn open_database_file(&self) -> Result<File, StorageError> {
        self.database.try_clone().map_err(filesystem_rejected)
    }

    pub(crate) fn read_guard(&self, expected_bytes: usize) -> Result<Vec<u8>, StorageError> {
        read_guard(&self.directory, expected_bytes)
    }

    pub(crate) fn capacity(
        &self,
        limits: &StorageEngineLimits,
    ) -> Result<FilesystemCapacity, StorageError> {
        FilesystemCapacity::of(&self.directory, limits)
    }

    /// How many unfinished restores into this path there are: one or none.
    pub(crate) fn pending_construction(&self) -> Result<u64, StorageError> {
        pending_construction(&self.construction_sibling)
    }

    /// Makes the file of a scratch, which never has a name.
    pub(crate) fn create_anonymous_scratch(&self) -> Result<ScratchLocation, StorageError> {
        let flags = OFlags::RDWR | OFlags::TMPFILE | OFlags::CLOEXEC;
        let file =
            openat(&self.directory, ".", flags, PRIVATE_FILE).map_err(filesystem_rejected)?;
        Ok(ScratchLocation::Anonymous {
            file: File::from(file),
        })
    }
}

/// Opens a directory that only its own user may enter.
fn open_private_directory(path: &Path) -> Result<File, StorageError> {
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let directory = openat(CWD, path, flags, Mode::empty()).map_err(filesystem_rejected)?;
    require_kind(&directory, FileType::Directory, PRIVATE_DIRECTORY)?;
    Ok(File::from(directory))
}

/// Opens a file that only its own user may read, on the file system of its directory. Something
/// else under this name is refused, and a pipe does not keep the relay waiting.
fn open_private_file(
    directory: &impl AsFd,
    name: &str,
    flags: OFlags,
) -> Result<File, StorageError> {
    let flags = flags | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK;
    let file = openat(directory, name, flags, PRIVATE_FILE).map_err(filesystem_rejected)?;
    require_kind(&file, FileType::RegularFile, PRIVATE_FILE)?;
    let device = |status: rustix::fs::Stat| status.st_dev;
    let own = fstat(&file).map(device).map_err(filesystem_rejected)?;
    if own != fstat(directory).map(device).map_err(filesystem_rejected)? {
        return Err(StorageError::FilesystemRejected(
            FilesystemCause::UnsafePath,
        ));
    }
    Ok(File::from(file))
}

/// Makes a file with a name that must be free.
fn create_private_file(directory: &File, name: &str) -> Result<File, StorageError> {
    let flags = OFlags::RDWR | OFlags::CREATE | OFlags::EXCL;
    open_private_file(directory, name, flags)
}

fn read_guard(directory: &File, expected_bytes: usize) -> Result<Vec<u8>, StorageError> {
    let file = open_private_file(directory, GUARD_FILE, OFlags::RDONLY)?;
    let limit = u64::try_from(expected_bytes)
        .ok()
        .and_then(|bytes| bytes.checked_add(1))
        .ok_or(StorageError::Overflow)?;
    let mut bytes = Vec::new();
    file.take(limit)
        .read_to_end(&mut bytes)
        .map_err(filesystem_rejected)?;
    if bytes.len() != expected_bytes {
        return Err(StorageError::InvalidEncoding);
    }
    Ok(bytes)
}

/// Looks for the staging directory of an unfinished restore, and at nothing else.
fn pending_construction(sibling: &Path) -> Result<u64, StorageError> {
    match open_private_directory(sibling) {
        Ok(_) => Ok(1),
        Err(StorageError::FilesystemRejected(FilesystemCause::MissingState)) => Ok(0),
        Err(error) => Err(error),
    }
}

/// Returns the path of the staging directory from which a restore would put a database at `path`.
fn construction_sibling(path: &Path) -> Result<PathBuf, StorageError> {
    let unsafe_path = StorageError::FilesystemRejected(FilesystemCause::UnsafePath);
    let name = path.file_name().and_then(|name| name.to_str());
    let name = name.ok_or(unsafe_path)?;
    let parent = path.parent().ok_or(unsafe_path)?;
    Ok(parent.join(format!(".{name}{}", crate::restore::STAGING_SUFFIX)))
}

fn random_temporary_name(prefix: &str) -> Result<String, StorageError> {
    let mut random = [0_u8; 16];
    OsEntropy::fill(&mut random)?;
    Ok(format!("{prefix}{:032x}", u128::from_be_bytes(random)))
}

fn validate_single_component(name: &str) -> Result<(), StorageError> {
    let mut components = Path::new(name).components();
    if !matches!(components.next(), Some(Component::Normal(_))) || components.next().is_some() {
        return Err(StorageError::FilesystemRejected(
            FilesystemCause::UnsafePath,
        ));
    }
    Ok(())
}

/// Removes the temporary files of one kind. A name that begins like one of them but is none is
/// refused: nobody knows what it is.
fn remove_temporary_files(directory: &File, prefix: &str) -> Result<(), StorageError> {
    for entry in Dir::read_from(directory).map_err(filesystem_rejected)? {
        let entry = entry.map_err(filesystem_rejected)?;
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
        unlinkat(directory, entry.file_name(), AtFlags::empty()).map_err(filesystem_rejected)?;
    }
    Ok(())
}

fn require_kind(file: &impl AsFd, kind: FileType, mode: Mode) -> Result<(), StorageError> {
    let status = fstat(file).map_err(filesystem_rejected)?;
    if FileType::from_raw_mode(status.st_mode) != kind {
        return Err(StorageError::FilesystemRejected(
            FilesystemCause::UnsafePath,
        ));
    }
    if Mode::from_raw_mode(status.st_mode) != mode {
        return Err(StorageError::FilesystemRejected(
            FilesystemCause::PermissionRejected,
        ));
    }
    Ok(())
}

/// Refuses a file system on which the storage has not been tried out.
fn require_supported_filesystem(directory: &impl AsFd) -> Result<(), StorageError> {
    let statistics = fstatfs(directory).map_err(filesystem_rejected)?;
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
    let entries = std::fs::read_dir(directory).map_err(filesystem_rejected)?;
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
    use std::fs::{self, Permissions};
    use std::os::unix::fs::{PermissionsExt as _, symlink};
    use std::sync::atomic::{AtomicU64, Ordering};

    use rustix::fs::mkfifoat;

    use super::*;

    static NEXT_DIRECTORY: AtomicU64 = AtomicU64::new(0);

    const FULL: StorageError =
        StorageError::FilesystemRejected(FilesystemCause::InsufficientCapacity);
    const MISSING: StorageError = StorageError::FilesystemRejected(FilesystemCause::MissingState);
    const UNSAFE_PATH: StorageError = StorageError::FilesystemRejected(FilesystemCause::UnsafePath);
    const WRONG_PERMISSIONS: StorageError =
        StorageError::FilesystemRejected(FilesystemCause::PermissionRejected);

    struct TestDirectory(PathBuf);

    impl TestDirectory {
        fn create() -> Result<Self, StorageError> {
            let sequence = NEXT_DIRECTORY.fetch_add(1, Ordering::Relaxed);
            let name = format!("agenc-platform-{}-{sequence}", std::process::id());
            let path = std::env::temp_dir().join(name);
            fs::create_dir(&path).map_err(filesystem_rejected)?;
            set_mode(&path, 0o700)?;
            Ok(Self(path))
        }

        fn write(&self, name: &str, bytes: &[u8]) -> Result<PathBuf, StorageError> {
            let path = self.0.join(name);
            fs::write(&path, bytes).map_err(filesystem_rejected)?;
            set_mode(&path, 0o600)?;
            Ok(path)
        }

        fn read(&self, name: &str) -> Result<Vec<u8>, StorageError> {
            fs::read(self.0.join(name)).map_err(filesystem_rejected)
        }

        fn names(&self) -> Result<Vec<String>, StorageError> {
            directory_names(&self.0)
        }
    }

    impl Drop for TestDirectory {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn set_mode(path: &Path, mode: u32) -> Result<(), StorageError> {
        fs::set_permissions(path, Permissions::from_mode(mode)).map_err(filesystem_rejected)
    }

    fn limits(fixed_reserve_bytes: u64, reserve_percent: u8) -> StorageEngineLimits {
        StorageEngineLimits {
            redb_cache_bytes: 1,
            fixed_reserve_bytes,
            reserve_percent,
            database_max_bytes: 1,
            backup_max_bytes: 1,
            integrity_checkpoint_manifests: 1,
        }
    }

    #[test]
    fn only_the_tested_filesystem_types_are_supported() -> Result<(), StorageError> {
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
        let process = File::open("/proc/self").map_err(filesystem_rejected)?;
        assert_eq!(
            require_supported_filesystem(&process),
            Err(StorageError::FilesystemRejected(
                FilesystemCause::Unsupported
            ))
        );
        Ok(())
    }

    /// Such a file system answers like this one to a directory that should move into itself.
    #[test]
    fn a_file_system_that_cannot_rename_without_replacing_is_not_supported()
    -> Result<(), StorageError> {
        let directory = TestDirectory::create()?;
        let path = directory.0.join("moving");
        fs::create_dir(&path).map_err(filesystem_rejected)?;
        assert_eq!(
            rename_path_no_replace(&path, &path.join("inside")),
            Err(StorageError::FilesystemRejected(
                FilesystemCause::Unsupported
            ))
        );
        Ok(())
    }

    #[test]
    fn a_state_directory_is_a_private_directory_and_no_link() -> Result<(), StorageError> {
        let parent = TestDirectory::create()?;
        let path = parent.0.join("state");
        let open = || StateDirectory::open(&path).map(|_| ());
        let inspect = || InspectionStateDirectory::open(&path).map(|_| ());
        assert_eq!(open(), Err(MISSING));
        fs::create_dir(&path).map_err(filesystem_rejected)?;
        set_mode(&path, 0o750)?;
        assert_eq!(open(), Err(WRONG_PERMISSIONS));
        assert_eq!(inspect(), Err(WRONG_PERMISSIONS));
        set_mode(&path, 0o700)?;
        open()?;
        assert_eq!(inspect(), Err(MISSING));

        let moved = parent.0.join("moved");
        fs::rename(&path, &moved).map_err(filesystem_rejected)?;
        symlink(&moved, &path).map_err(filesystem_rejected)?;
        assert!(open().is_err());
        fs::remove_file(&path).map_err(filesystem_rejected)?;
        parent.write("state", b"a file")?;
        assert_eq!(open(), Err(UNSAFE_PATH));
        Ok(())
    }

    #[test]
    fn a_database_has_one_writer() -> Result<(), StorageError> {
        let directory = TestDirectory::create()?;
        let writer = StateDirectory::open(&directory.0)?;
        let second = StateDirectory::open(&directory.0);
        assert_eq!(second.err(), Some(StorageError::WriterLocked));
        drop(writer);
        StateDirectory::open(&directory.0).map(|_| ())
    }

    #[test]
    fn a_start_removes_temporary_files_and_nothing_else() -> Result<(), StorageError> {
        let directory = TestDirectory::create()?;
        for prefix in [GUARD_TEMPORARY_PREFIX, RECOVERY_SCRATCH_PREFIX] {
            directory.write(&format!("{prefix}{}", "0123456789abcdef".repeat(2)), b"")?;
        }
        directory.write("notes", b"")?;
        drop(StateDirectory::open(&directory.0)?);
        assert_eq!(directory.names()?, ["notes", WRITER_LOCK_FILE]);

        let unknown = directory.write(&format!("{RECOVERY_SCRATCH_PREFIX}notes"), b"")?;
        let opened = StateDirectory::open(&directory.0);
        assert_eq!(opened.err(), Some(UNSAFE_PATH));
        assert!(unknown.exists());
        Ok(())
    }

    #[test]
    fn an_inspection_leaves_the_directory_as_it_is() -> Result<(), StorageError> {
        let directory = TestDirectory::create()?;
        directory.write(DATABASE_FILE, b"database")?;
        directory.write(GUARD_FILE, b"guard")?;
        let digits = "a".repeat(32);
        directory.write(&format!("{RECOVERY_SCRATCH_PREFIX}{digits}"), b"")?;
        directory.write(&format!("{GUARD_TEMPORARY_PREFIX}{digits}"), b"")?;
        let before = directory.names()?;
        let inspection = InspectionStateDirectory::open(&directory.0)?;
        let scratch = inspection.create_anonymous_scratch()?;
        assert_eq!(inspection.read_guard(5)?, b"guard");
        assert_eq!(directory.names()?, before);
        drop((scratch, inspection));
        assert_eq!(directory.names()?, before);
        Ok(())
    }

    #[test]
    fn the_file_of_a_database_is_made_only_once() -> Result<(), StorageError> {
        let directory = TestDirectory::create()?;
        let state = StateDirectory::open(&directory.0)?;
        assert!(state.open_database_file().is_err());
        state.create_database_file()?;
        assert_eq!(state.create_database_file().err(), Some(UNSAFE_PATH));
        state.open_database_file()?;
        set_mode(&directory.0.join(DATABASE_FILE), 0o640)?;
        let opened = state.open_database_file();
        assert_eq!(opened.err(), Some(WRONG_PERMISSIONS));

        state.remove_incomplete_database()?;
        state.create_database_file()?;
        state.install_initial_guard(b"guard")?;
        assert_eq!(state.remove_incomplete_database(), Err(UNSAFE_PATH));
        state.open_database_file().map(|_| ())
    }

    #[test]
    fn the_first_guard_never_replaces_another_one() -> Result<(), StorageError> {
        let directory = TestDirectory::create()?;
        let state = StateDirectory::open(&directory.0)?;
        assert_eq!(state.read_guard(5), Err(MISSING));
        state.require_absent_guard()?;
        state.install_initial_guard(b"first")?;
        assert_eq!(state.require_absent_guard(), Err(UNSAFE_PATH));
        assert_eq!(state.install_initial_guard(b"other"), Err(UNSAFE_PATH));
        assert_eq!(state.read_guard(5)?, b"first");
        state.replace_guard(b"second")?;
        assert_eq!(state.read_guard(6)?, b"second");
        // A guard has a fixed length.
        assert_eq!(state.read_guard(5), Err(StorageError::InvalidEncoding));
        assert_eq!(state.read_guard(7), Err(StorageError::InvalidEncoding));
        Ok(())
    }

    #[test]
    fn a_change_needs_room_for_its_growth_above_the_reserve() -> Result<(), StorageError> {
        let directory = TestDirectory::create()?;
        let faults = StorageFaultInjector::disabled().with_capacity_headroom(0);
        let state = StateDirectory::open_with_faults(&directory.0, faults.clone())?;
        for (headroom, expected) in [
            (MAX_STORAGE_TRANSACTION_PHYSICAL_GROWTH - 1, Err(FULL)),
            (MAX_STORAGE_TRANSACTION_PHYSICAL_GROWTH, Ok(())),
        ] {
            faults.set_capacity_headroom(headroom)?;
            assert_eq!(state.capacity(&limits(1, 1))?.require_growth(), expected);
        }
        Ok(())
    }

    #[test]
    fn the_reserve_is_the_larger_one_of_the_two_settings() -> Result<(), StorageError> {
        let directory = TestDirectory::create()?;
        let state = StateDirectory::open(&directory.0)?;
        let capacity = state.capacity(&limits(7, 0))?;
        assert!(capacity.available_bytes > 0);
        assert_eq!(capacity.reserve_bytes, 7);
        let file_system = fstatvfs(&state.directory).map_err(filesystem_rejected)?;
        let bytes = file_system.f_blocks * file_system.f_frsize;
        let capacity = state.capacity(&limits(7, 25))?;
        assert_eq!(capacity.reserve_bytes, bytes.div_ceil(4));
        let capacity = state.capacity(&limits(bytes, 25))?;
        assert_eq!(capacity.reserve_bytes, bytes);
        assert_eq!(capacity.require_growth(), Err(FULL));
        Ok(())
    }

    #[test]
    fn a_backup_name_is_exactly_one_path_component() {
        let directory = Path::new("/tmp");
        assert!(BackupDestination::new(directory, "backup.bin").is_ok());
        for name in ["", ".", "..", "nested/backup", "/absolute"] {
            let destination = BackupDestination::new(directory, name);
            assert_eq!(destination.err(), Some(UNSAFE_PATH), "{name:?}");
        }
    }

    #[test]
    fn a_backup_directory_is_read_up_to_a_limit_and_leads_nowhere_else() -> Result<(), StorageError>
    {
        let directory = TestDirectory::create()?;
        let backup = directory.write("candidate", b"a backup")?;
        symlink(&backup, directory.0.join("linked")).map_err(filesystem_rejected)?;
        mkfifoat(CWD, directory.0.join("pipe"), PRIVATE_FILE).map_err(filesystem_rejected)?;
        let names = |limit| -> Result<Vec<String>, StorageError> {
            let mut reader = BackupDirectoryReader::open(&directory.0, limit)?;
            let mut names = Vec::new();
            while let Some(name) = reader.next_name()? {
                names.push(name);
            }
            names.sort();
            Ok(names)
        };
        // The entries for the directory itself and for the one above it count too.
        assert_eq!(names(5)?, ["candidate", "linked", "pipe"]);
        assert_eq!(names(4), Err(StorageError::LimitExceeded));

        let reader = BackupDirectoryReader::open(&directory.0, 5)?;
        let mut bytes = Vec::new();
        reader
            .open_candidate("candidate")?
            .read_to_end(&mut bytes)
            .map_err(filesystem_rejected)?;
        assert_eq!(bytes, b"a backup");
        for name in ["linked", "pipe", "../candidate", "missing"] {
            assert!(reader.open_candidate(name).is_err(), "{name}");
        }
        set_mode(&backup, 0o644)?;
        let opened = reader.open_candidate("candidate");
        assert_eq!(opened.err(), Some(WRONG_PERMISSIONS));
        Ok(())
    }

    fn backup(directory: &TestDirectory, name: &str) -> Result<BackupOutput, StorageError> {
        let destination = BackupDestination::new(&directory.0, name)?;
        BackupOutput::create(destination, StorageFaultInjector::disabled())
    }

    #[test]
    fn only_one_process_at_a_time_makes_a_backup_in_a_directory() -> Result<(), StorageError> {
        let directory = TestDirectory::create()?;
        directory.write(&format!("{BACKUP_TEMPORARY_PREFIX}{}", "b".repeat(32)), b"")?;
        let first = backup(&directory, "first")?;
        assert_eq!(directory.names()?, [first.name.as_str()]);
        let second = backup(&directory, "second");
        assert_eq!(second.err(), Some(StorageError::WriterLocked));
        assert_eq!(directory.names()?, [first.name.as_str()]);
        drop(first);
        backup(&directory, "second")?;
        assert!(directory.names()?.is_empty());
        Ok(())
    }

    #[test]
    fn a_backup_never_takes_the_place_of_another_file() -> Result<(), StorageError> {
        let directory = TestDirectory::create()?;
        for (bytes, expected) in [(b"first ", Ok(())), (b"second", Err(UNSAFE_PATH))] {
            let output = backup(&directory, "backup")?;
            output
                .file()
                .write_all(bytes)
                .map_err(filesystem_rejected)?;
            assert_eq!(output.publish(), expected);
            assert_eq!(directory.names()?, ["backup"]);
        }
        assert_eq!(directory.read("backup")?, b"first ");
        Ok(())
    }

    #[test]
    fn beside_a_backup_there_has_to_be_room_for_the_next_change() -> Result<(), StorageError> {
        let directory = TestDirectory::create()?;
        let mut output = backup(&directory, "backup")?;
        output.faults = StorageFaultInjector::disabled()
            .with_capacity_headroom(MAX_STORAGE_TRANSACTION_PHYSICAL_GROWTH + 100);
        assert_eq!(output.require_room(100, &limits(1, 1)), Ok(()));
        assert_eq!(output.require_room(101, &limits(1, 1)), Err(FULL));
        assert_eq!(
            output.require_room(u64::MAX, &limits(1, 1)),
            Err(StorageError::Overflow)
        );
        Ok(())
    }
}
