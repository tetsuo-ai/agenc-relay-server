//! Writing the files of a new relay.

use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, Write as _};
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _, PermissionsExt as _};
use std::path::Path;

use rustix::fs::{CWD, Dir, Mode, OFlags, fchown, fstat, fsync, openat};
use rustix::process::{Gid, Uid, geteuid};

use super::OfflineError;
use super::directory::Owner;

/// Mode of files that hold a key.
pub(super) const SECRET_MODE: u32 = 0o600;

/// Creates a directory with exactly this mode. It must not exist yet.
pub(super) fn create_directory(path: &Path, mode: u32) -> Result<(), OfflineError> {
    let created = DirBuilder::new()
        .mode(mode)
        .create(path)
        // The umask may have taken bits away.
        .and_then(|()| fs::set_permissions(path, fs::Permissions::from_mode(mode)));
    created.map_err(|error| OfflineError::file("create the directory", path, &error))
}

/// Writes a new file with exactly this mode. It must not exist yet.
pub(super) fn write_new(path: &Path, bytes: &[u8], mode: u32) -> Result<(), OfflineError> {
    let write = || {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .open(path)?;
        file.set_permissions(fs::Permissions::from_mode(mode))?;
        file.write_all(bytes)
    };
    write().map_err(|error: io::Error| OfflineError::file("write", path, &error))
}

/// Makes a file, or a directory with everything in it, durable. Root also gives it to `owner`.
///
/// Only what this process has made is given away: the owner of the directory above could have put
/// something else in its place.
pub(super) fn hand_over(path: &Path, owner: Owner) -> Result<(), OfflineError> {
    let refused = |error: rustix::io::Errno| OfflineError::file("complete", path, &error.into());
    let file = open_no_follow(CWD, path).map_err(refused)?;
    let user = geteuid();
    if fstat(&file).map_err(refused)?.st_uid != user.as_raw() {
        return Err(OfflineError::refused(format!(
            "{} was replaced while arcd init was at work",
            path.display()
        )));
    }
    let owner = user
        .is_root()
        .then(|| (Uid::from_raw(owner.uid), Gid::from_raw(owner.gid)));
    finish(&file, owner).map_err(refused)
}

fn finish(file: &File, owner: Option<(Uid, Gid)>) -> rustix::io::Result<()> {
    if rustix::fs::FileType::from_raw_mode(fstat(file)?.st_mode).is_dir() {
        for entry in Dir::read_from(file)? {
            let entry = entry?;
            let name = Path::new(std::ffi::OsStr::from_bytes(entry.file_name().to_bytes()));
            if name != Path::new(".") && name != Path::new("..") {
                finish(&open_no_follow(file, name)?, owner)?;
            }
        }
    }
    if let Some((uid, gid)) = owner {
        fchown(file, Some(uid), Some(gid))?;
    }
    fsync(file)
}

fn open_no_follow(directory: impl std::os::fd::AsFd, path: &Path) -> rustix::io::Result<File> {
    let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    openat(directory, path, flags, Mode::empty()).map(File::from)
}

/// Makes the names in the directory of a file durable.
pub(super) fn sync_parent(path: &Path) -> io::Result<()> {
    match path.parent() {
        Some(parent) => File::open(parent)?.sync_all(),
        None => Ok(()),
    }
}
