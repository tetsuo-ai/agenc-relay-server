//! Where the files of a new relay go, and whether they may go there.

use std::fs;
use std::io;
use std::path::{Component, Path, PathBuf};

use rustix::process::geteuid;

use super::OfflineError;
use super::directory::{Owner, SafeDirectory};
use super::init::InitRequest;

const CONFIG: &str = "--config";
const OPERATOR_KEY: &str = "--operator-signing-key-file";
const DATA: &str = "--data-dir";
const RUNTIME: &str = "--runtime-dir";

/// What `arcd init` creates in the data directory.
pub(super) const DATA_DIRECTORIES: [&str; 4] = ["keys", "trust", "state", "backups"];

/// A restore builds the new database here, where nobody else may look.
const DATA_MODE: u32 = 0o700;
/// The group is let in, because it connects to the sockets.
const RUNTIME_MODE: u32 = 0o750;

/// The checked places of the files of a new relay.
pub(super) struct Targets<'a> {
    pub(super) config_file: &'a Path,
    pub(super) operator_key_file: &'a Path,
    pub(super) data_dir: &'a Path,
    pub(super) config_owner: Owner,
    pub(super) operator_key_owner: Owner,
    pub(super) data_owner: Owner,
    /// The directories that have to be created first, with their modes.
    pub(super) missing: Vec<(PathBuf, u32)>,
}

impl<'a> Targets<'a> {
    /// Refuses every place where the relay would not accept its files, and every place where
    /// there is something already.
    pub(super) fn check(request: &'a InitRequest) -> Result<Self, OfflineError> {
        for (option, path) in [
            (CONFIG, &request.config_file),
            (OPERATOR_KEY, &request.operator_key_file),
            (DATA, &request.data_dir),
            (RUNTIME, &request.runtime_dir),
        ] {
            check_path(option, path)?;
        }
        let config = Place::of_file(CONFIG, &request.config_file)?;
        let operator_key = Place::of_file(OPERATOR_KEY, &request.operator_key_file)?;
        let data = Place::of_service(DATA, &request.data_dir, DATA_MODE)?;
        let runtime = Place::of_service(RUNTIME, &request.runtime_dir, RUNTIME_MODE)?;
        check_separation(request, [&config, &operator_key], [&data, &runtime])?;
        data.require_mode(DATA, DATA_MODE)?;
        runtime.require_mode(RUNTIME, RUNTIME_MODE)?;
        require_absent(CONFIG, &request.config_file)?;
        require_absent(OPERATOR_KEY, &request.operator_key_file)?;
        for name in DATA_DIRECTORIES {
            require_empty(&request.data_dir.join(name))?;
        }
        Ok(Self {
            config_file: &request.config_file,
            operator_key_file: &request.operator_key_file,
            data_dir: &request.data_dir,
            config_owner: config.directory.owner,
            operator_key_owner: operator_key.directory.owner,
            data_owner: data.directory.owner,
            missing: [(&data, DATA_MODE), (&runtime, RUNTIME_MODE)]
                .into_iter()
                .filter(|(place, _)| !place.exists)
                .map(|(place, mode)| (place.path.to_path_buf(), mode))
                .collect(),
        })
    }
}

/// A directory, or the one above it if it does not exist yet.
struct Place<'a> {
    path: &'a Path,
    exists: bool,
    directory: SafeDirectory,
}

impl<'a> Place<'a> {
    /// The directory in which a file is to be created.
    fn of_file(option: &str, file: &'a Path) -> Result<Self, OfflineError> {
        let path = file.parent().ok_or_else(|| no_file_name(option))?;
        Ok(Self {
            path,
            exists: true,
            directory: SafeDirectory::open(option, path)?,
        })
    }

    /// A directory that belongs to the account under which the relay runs. Root cannot create it,
    /// because nobody has said which account that is.
    fn of_service(option: &str, path: &'a Path, mode: u32) -> Result<Self, OfflineError> {
        if !is_missing(path) {
            return Ok(Self {
                path,
                exists: true,
                directory: SafeDirectory::open(option, path)?,
            });
        }
        if geteuid().is_root() {
            return Err(OfflineError::refused(format!(
                "{option}: {path} does not exist; create it for the account of the service, \
                 for example with install -d -o arcd -g arcd -m {mode:04o} {path}",
                path = path.display()
            )));
        }
        let parent = path.parent().ok_or_else(|| no_file_name(option))?;
        Ok(Self {
            path,
            exists: false,
            directory: SafeDirectory::open(option, parent)?,
        })
    }

    fn holds(&self, other: &Self) -> bool {
        self.path == other.path || self.exists && self.directory.holds(&other.directory)
    }

    fn require_mode(&self, option: &str, mode: u32) -> Result<(), OfflineError> {
        if !self.exists || self.directory.mode == mode {
            return Ok(());
        }
        Err(OfflineError::refused(format!(
            "{option}: the mode of {} has to be {mode:04o} (chmod {mode:o})",
            self.path.display()
        )))
    }
}

/// The relay must not be able to change its configuration or to use the key of its operator, and
/// nothing but sockets belongs into the runtime directory.
fn check_separation(
    request: &InitRequest,
    [config, operator_key]: [&Place<'_>; 2],
    [data, runtime]: [&Place<'_>; 2],
) -> Result<(), OfflineError> {
    if data.holds(runtime) || runtime.holds(data) {
        return Err(OfflineError::refused(format!(
            "{DATA} and {RUNTIME}: neither directory may lie in the other"
        )));
    }
    for (option, file) in [(CONFIG, config), (OPERATOR_KEY, operator_key)] {
        for (root_option, root) in [(DATA, data), (RUNTIME, runtime)] {
            if root.holds(file) {
                return Err(OfflineError::refused(format!(
                    "{option}: the file must lie outside of {root_option} {}, which belongs to \
                     the running relay",
                    root.path.display()
                )));
            }
        }
    }
    if request.config_file == request.operator_key_file {
        return Err(OfflineError::refused(format!(
            "{CONFIG} and {OPERATOR_KEY} name the same file"
        )));
    }
    Ok(())
}

/// The configuration names the paths as text, and the relay reads them literally.
fn check_path(option: &str, path: &Path) -> Result<(), OfflineError> {
    let plain = path
        .components()
        .all(|component| matches!(component, Component::RootDir | Component::Normal(_)));
    if path.is_absolute() && plain && path.to_str().is_some() {
        return Ok(());
    }
    Err(OfflineError::refused(format!(
        "{option}: {} is not an absolute path in UTF-8 without \"..\"",
        path.display()
    )))
}

fn no_file_name(option: &str) -> OfflineError {
    OfflineError::refused(format!("{option}: / cannot be used"))
}

fn is_missing(path: &Path) -> bool {
    fs::symlink_metadata(path).is_err_and(|error| error.kind() == io::ErrorKind::NotFound)
}

fn require_absent(option: &str, path: &Path) -> Result<(), OfflineError> {
    if is_missing(path) {
        return Ok(());
    }
    Err(OfflineError::refused(format!(
        "{option}: {} exists already, and arcd init replaces nothing; name another file",
        path.display()
    )))
}

/// A directory without anything in it may be there: the package creates it.
fn require_empty(path: &Path) -> Result<(), OfflineError> {
    if is_missing(path) {
        return Ok(());
    }
    let is_directory = fs::symlink_metadata(path).is_ok_and(|metadata| metadata.is_dir());
    let is_empty = is_directory
        && fs::read_dir(path)
            .map_err(|error| OfflineError::file("read", path, &error))?
            .next()
            .is_none();
    if is_empty {
        return Ok(());
    }
    Err(OfflineError::refused(format!(
        "{DATA}: {} is not an empty directory; if there is a relay already, choose another place \
         for the new one; if it is the rest of an arcd init that was interrupted, remove it",
        path.display()
    )))
}
