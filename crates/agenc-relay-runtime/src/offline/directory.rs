//! Directories that may hold the files of a relay.

use std::fs;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};

use super::OfflineError;

/// The user and the group of a file or directory.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Owner {
    pub(super) uid: u32,
    pub(super) gid: u32,
}

/// An existing directory in which only its owner can replace files.
#[derive(Debug)]
pub(super) struct SafeDirectory {
    pub(super) mode: u32,
    pub(super) owner: Owner,
    /// Device and inode of every directory from the root down to this one.
    chain: Vec<(u64, u64)>,
}

impl SafeDirectory {
    /// Looks at a directory for the option that names it or a file in it.
    ///
    /// The relay refuses its files if somebody else can write to any directory above them, so
    /// this checks the whole path. A symbolic link on it is refused too.
    pub(super) fn open(option: &str, path: &Path) -> Result<Self, OfflineError> {
        let refused = |at: &Path, reason: &str| {
            Err(OfflineError::refused(format!(
                "{option}: {} {reason}",
                at.display()
            )))
        };
        let mut chain = Vec::new();
        let mut last = None;
        let mut cursor = PathBuf::new();
        for component in path.components() {
            cursor.push(component);
            let metadata = match fs::symlink_metadata(&cursor) {
                Ok(metadata) => metadata,
                Err(error) => return refused(&cursor, &format!("cannot be used: {error}")),
            };
            if metadata.is_symlink() {
                return refused(&cursor, "is a symbolic link; name the directory itself");
            }
            if !metadata.is_dir() {
                return refused(&cursor, "is not a directory");
            }
            if metadata.mode() & 0o022 != 0 {
                return refused(
                    &cursor,
                    "can be written by its group or by others, who could replace the files of the \
                     relay; take that right away (chmod go-w) or choose another place",
                );
            }
            chain.push((metadata.dev(), metadata.ino()));
            last = Some(metadata);
        }
        let Some(metadata) = last else {
            return refused(path, "is not a directory");
        };
        Ok(Self {
            mode: metadata.mode() & 0o777,
            owner: Owner {
                uid: metadata.uid(),
                gid: metadata.gid(),
            },
            chain,
        })
    }

    /// Whether the other directory is this one or lies in it, by whatever path it was reached.
    pub(super) fn holds(&self, other: &Self) -> bool {
        self.chain
            .last()
            .is_some_and(|identity| other.chain.contains(identity))
    }
}
