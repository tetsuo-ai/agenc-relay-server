//! The directory a restore writes, first under a staging name and then under its final name.

use std::fs::{File, read_dir, symlink_metadata};
use std::os::fd::OwnedFd;
use std::path::{Component, Path, PathBuf};

use rustix::fs::{
    CWD, FileType, Mode, OFlags, RenameFlags, fstat, fsync, mkdirat, openat, renameat_with,
};

use crate::{
    StateDirectory, StorageError, StorageFaultBoundary, StorageFaultInjector, StorageFaultSite,
};

/// Suffix of the hidden sibling directory that holds an unfinished restore.
pub(crate) const STAGING_SUFFIX: &str = ".agenc-construction-v1";
const DATABASE_FILE: &str = "database.redb";
const GUARD_FILE: &str = "rollback.guard";
const WRITER_LOCK_FILE: &str = "writer.lock";

/// How far the restore into one output directory has come.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum RestorePhase {
    /// The staging directory exists, the output directory does not.
    Staging,
    /// The output directory exists: the restore is finished and can only be verified again.
    Installed,
}

/// The output directory of one restore command and its staging directory.
pub(super) struct RestoreDirectory {
    parent: File,
    parent_path: PathBuf,
    output_name: String,
    staging_name: String,
    phase: RestorePhase,
    faults: StorageFaultInjector,
}

/// The directory that a restore into `output_path` has left behind when it was stopped before its
/// end. A command with `resume` goes on with it.
#[must_use]
pub fn unfinished_restore(output_path: &Path) -> Option<PathBuf> {
    RestoreDirectory::open(output_path, true, StorageFaultInjector::disabled())
        .ok()
        .filter(|directory| directory.phase == RestorePhase::Staging)
        .map(|directory| directory.selected_path())
}

impl RestoreDirectory {
    /// Creates a staging directory for a new restore, or finds the one directory that an
    /// earlier run left behind when `resume` is set. Everything else is refused, so a restore
    /// never writes into a directory that something else made.
    pub(super) fn open(
        output_path: &Path,
        resume: bool,
        faults: StorageFaultInjector,
    ) -> Result<Self, StorageError> {
        validate_lexical_absolute_path(output_path)?;
        let output_name = output_path
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or(StorageError::InvalidEncoding)?
            .to_owned();
        let parent_path = output_path
            .parent()
            .ok_or(StorageError::InvalidEncoding)?
            .canonicalize()
            .map_err(crate::filesystem_rejected)?;
        let staging_name = format!(".{output_name}{STAGING_SUFFIX}");
        let parent_fd = openat(
            CWD,
            &parent_path,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(crate::filesystem_rejected)?;
        require_kind_and_mode(&parent_fd, FileType::Directory, None)?;
        let output_exists = directory_exists(&parent_path.join(&output_name))?;
        let staging_exists = directory_exists(&parent_path.join(&staging_name))?;
        let phase = match (resume, staging_exists, output_exists) {
            (false, false, false) => {
                mkdirat(&parent_fd, staging_name.as_str(), Mode::RWXU)
                    .map_err(crate::filesystem_rejected)?;
                fsync(&parent_fd).map_err(crate::filesystem_rejected)?;
                RestorePhase::Staging
            }
            (true, true, false) => RestorePhase::Staging,
            (true, false, true) => RestorePhase::Installed,
            _ => return Err(StorageError::ResumeMismatch),
        };
        Ok(Self {
            parent: File::from(parent_fd),
            parent_path,
            output_name,
            staging_name,
            phase,
            faults,
        })
    }

    pub(super) const fn phase(&self) -> RestorePhase {
        self.phase
    }

    /// The directory that holds the database now.
    pub(super) fn selected_path(&self) -> PathBuf {
        self.parent_path.join(match self.phase {
            RestorePhase::Staging => &self.staging_name,
            RestorePhase::Installed => &self.output_name,
        })
    }

    /// Opens the directory that holds the database now, with the writer lock.
    pub(super) fn open_state_directory(&self) -> Result<StateDirectory, StorageError> {
        StateDirectory::open_with_faults(&self.selected_path(), self.faults.clone())
    }

    /// Renames a staging directory to the output name, unless something has that name, and
    /// returns the path of the output directory. The new name is on the disk then.
    pub(super) fn install(self) -> Result<PathBuf, StorageError> {
        if self.phase == RestorePhase::Staging {
            self.rename_staging()?;
        }
        fsync(&self.parent).map_err(crate::filesystem_rejected)?;
        Ok(self.parent_path.join(&self.output_name))
    }

    fn rename_staging(&self) -> Result<(), StorageError> {
        let staging = openat(
            &self.parent,
            self.staging_name.as_str(),
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(crate::filesystem_rejected)?;
        require_kind_and_mode(&staging, FileType::Directory, Some(Mode::RWXU))?;
        validate_completed_membership(&self.selected_path())?;
        let database = open_regular(&staging, DATABASE_FILE)?;
        let guard = open_regular(&staging, GUARD_FILE)?;
        let writer_lock = File::from(open_regular(&staging, WRITER_LOCK_FILE)?);
        writer_lock
            .try_lock()
            .map_err(|_| StorageError::WriterLocked)?;
        fsync(&database).map_err(crate::filesystem_rejected)?;
        fsync(&guard).map_err(crate::filesystem_rejected)?;
        fsync(&writer_lock).map_err(crate::filesystem_rejected)?;
        fsync(&staging).map_err(crate::filesystem_rejected)?;
        self.faults.check(
            StorageFaultSite::ConstructionDirectoryRename,
            StorageFaultBoundary::Before,
        )?;
        renameat_with(
            &self.parent,
            self.staging_name.as_str(),
            &self.parent,
            self.output_name.as_str(),
            RenameFlags::NOREPLACE,
        )
        .map_err(crate::filesystem_rejected)?;
        self.faults.check(
            StorageFaultSite::ConstructionDirectoryRename,
            StorageFaultBoundary::After,
        )
    }
}

fn validate_lexical_absolute_path(path: &Path) -> Result<(), StorageError> {
    if !path.is_absolute()
        || path
            .components()
            .any(|component| matches!(component, Component::CurDir | Component::ParentDir))
    {
        return Err(StorageError::InvalidEncoding);
    }
    Ok(())
}

fn directory_exists(path: &Path) -> Result<bool, StorageError> {
    match symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_dir() && !metadata.file_type().is_symlink() => {
            Ok(true)
        }
        Ok(_) => Err(StorageError::FilesystemRejected(
            crate::FilesystemCause::UnsafePath,
        )),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(crate::filesystem_rejected(error)),
    }
}

fn open_regular(directory: &OwnedFd, name: &str) -> Result<OwnedFd, StorageError> {
    let file = openat(
        directory,
        name,
        OFlags::RDWR | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(crate::filesystem_rejected)?;
    require_kind_and_mode(&file, FileType::RegularFile, Some(Mode::RUSR | Mode::WUSR))?;
    Ok(file)
}

fn require_kind_and_mode(
    file: &OwnedFd,
    expected_kind: FileType,
    expected_mode: Option<Mode>,
) -> Result<(), StorageError> {
    let status = fstat(file).map_err(crate::filesystem_rejected)?;
    let actual_mode = Mode::from_raw_mode(status.st_mode);
    if FileType::from_raw_mode(status.st_mode) != expected_kind {
        return Err(StorageError::FilesystemRejected(
            crate::FilesystemCause::UnsafePath,
        ));
    }
    if !expected_mode.is_none_or(|mode| actual_mode & Mode::RWXU == mode)
        || actual_mode.intersects(Mode::RWXG | Mode::RWXO)
    {
        return Err(StorageError::FilesystemRejected(
            crate::FilesystemCause::PermissionRejected,
        ));
    }
    Ok(())
}

fn validate_completed_membership(path: &Path) -> Result<(), StorageError> {
    let mut names = Vec::with_capacity(3);
    for entry in read_dir(path).map_err(crate::filesystem_rejected)? {
        let entry = entry.map_err(crate::filesystem_rejected)?;
        let name = entry
            .file_name()
            .into_string()
            .map_err(|_| StorageError::InvalidEncoding)?;
        names.push(name);
        if names.len() > 3 {
            return Err(StorageError::StaleState);
        }
    }
    names.sort_unstable();
    if names != [DATABASE_FILE, GUARD_FILE, WRITER_LOCK_FILE] {
        return Err(StorageError::StaleState);
    }
    Ok(())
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
                "agenc-restore-directory-{label}-{}-{sequence}",
                std::process::id()
            ));
            fs::create_dir(&path).map_err(crate::filesystem_rejected)?;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700))
                .map_err(crate::filesystem_rejected)?;
            Ok(Self(path))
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

    fn private_file(path: &Path) -> Result<(), StorageError> {
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .map_err(crate::filesystem_rejected)?;
        Ok(())
    }

    #[test]
    fn a_path_is_absolute_without_dots_and_a_file_is_no_directory() -> Result<(), StorageError> {
        assert_eq!(
            validate_lexical_absolute_path(Path::new("relative")),
            Err(StorageError::InvalidEncoding)
        );
        assert_eq!(
            validate_lexical_absolute_path(Path::new("/tmp/../ambiguous")),
            Err(StorageError::InvalidEncoding)
        );
        validate_lexical_absolute_path(Path::new("/tmp/unambiguous"))?;

        let directory = TestDirectory::create("queries")?;
        assert!(!directory_exists(&directory.path().join("missing"))?);
        let file = directory.path().join("file");
        private_file(&file)?;
        assert!(matches!(
            directory_exists(&file),
            Err(StorageError::FilesystemRejected(_))
        ));
        assert!(directory_exists(directory.path())?);
        Ok(())
    }

    #[test]
    fn a_complete_database_has_three_files_and_no_other() -> Result<(), StorageError> {
        let directory = TestDirectory::create("membership")?;
        assert_eq!(
            validate_completed_membership(directory.path()),
            Err(StorageError::StaleState)
        );
        for name in [DATABASE_FILE, GUARD_FILE, WRITER_LOCK_FILE] {
            private_file(&directory.path().join(name))?;
        }
        validate_completed_membership(directory.path())?;
        private_file(&directory.path().join("unexpected"))?;
        assert_eq!(
            validate_completed_membership(directory.path()),
            Err(StorageError::StaleState)
        );
        Ok(())
    }

    #[test]
    fn a_new_restore_needs_free_names_and_a_resumed_one_exactly_one_directory()
    -> Result<(), StorageError> {
        let parent = TestDirectory::create("phases")?;
        let output = parent.path().join("output");
        let open =
            |resume| RestoreDirectory::open(&output, resume, StorageFaultInjector::disabled());
        assert!(matches!(open(true), Err(StorageError::ResumeMismatch)));
        assert_eq!(unfinished_restore(&output), None);

        let staging = open(false)?;
        assert_eq!(staging.phase(), RestorePhase::Staging);
        assert_eq!(
            staging.selected_path(),
            parent.path().join(".output.agenc-construction-v1")
        );
        assert_eq!(unfinished_restore(&output), Some(staging.selected_path()));
        assert!(staging.selected_path().is_dir());
        assert!(matches!(open(false), Err(StorageError::ResumeMismatch)));
        assert_eq!(open(true)?.phase(), RestorePhase::Staging);

        // Only the three files of a complete database are installed.
        assert_eq!(open(true)?.install(), Err(StorageError::StaleState));
        for name in [DATABASE_FILE, GUARD_FILE, WRITER_LOCK_FILE] {
            private_file(&staging.selected_path().join(name))?;
        }
        assert_eq!(staging.install()?, output);
        let installed = open(true)?;
        assert_eq!(installed.phase(), RestorePhase::Installed);
        assert_eq!(unfinished_restore(&output), None);
        assert_eq!(installed.selected_path(), output);
        assert!(matches!(open(false), Err(StorageError::ResumeMismatch)));

        fs::create_dir(parent.path().join(".output.agenc-construction-v1"))
            .map_err(crate::filesystem_rejected)?;
        assert!(matches!(open(true), Err(StorageError::ResumeMismatch)));
        Ok(())
    }

    #[test]
    fn a_directory_that_others_can_open_is_refused() -> Result<(), StorageError> {
        let directory = TestDirectory::create("mode")?;
        let fd = openat(
            CWD,
            directory.path(),
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(crate::filesystem_rejected)?;
        require_kind_and_mode(&fd, FileType::Directory, Some(Mode::RWXU))?;
        assert!(matches!(
            require_kind_and_mode(&fd, FileType::RegularFile, Some(Mode::RWXU)),
            Err(StorageError::FilesystemRejected(_))
        ));
        fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o750))
            .map_err(crate::filesystem_rejected)?;
        assert!(matches!(
            require_kind_and_mode(&fd, FileType::Directory, Some(Mode::RWXU)),
            Err(StorageError::FilesystemRejected(_))
        ));
        Ok(())
    }
}
