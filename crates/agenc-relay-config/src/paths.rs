//! Path resolution against the configuration file and host-depth path checks.

use std::fs;
use std::io::Read as _;
use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _, PermissionsExt as _};
use std::path::{Component, Path, PathBuf};
use std::sync::OnceLock;

use rustix::fs::{Access, CWD, FileType, Mode, OFlags, Stat, access, fstat, openat};
use toml::Table;

use crate::bounds::{MAX_CONFIG_BYTES, MAX_PUBLIC_TEXT_BYTES, MAX_PUBLIC_TEXT_LINES};
use crate::config::Config;
use crate::document::{optional_string, string};
use crate::error::{ConfigError, FileFault, IssueSink, SchemaKey, ValidationStage};
use crate::listeners::ListenerBind;

const MAX_CERTIFICATE_BYTES: u64 = 65_536;
/// The mode of a directory that only the relay may use.
const PRIVATE_DIRECTORY_MODE: u32 = 0o700;

pub(crate) const STATE_DIR_RULE: &str = "use a directory below server.data_dir that is separate from the runtime and backup directories";
pub(crate) const BACKUP_DIR_RULE: &str =
    "use a directory other than server.data_dir that is separate from the runtime directory";
pub(crate) const RUNTIME_DIR_RULE: &str = "use a directory other than server.data_dir";
pub(crate) const FILE_LOCATION_RULE: &str =
    "keep this file outside the state, backup and runtime directories";

/// Resolves relative configuration paths against the configuration file's
/// canonical parent directory.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct PathResolver {
    base: Option<PathBuf>,
}

impl PathResolver {
    /// A resolver with no base: relative paths are rejected.
    #[must_use]
    pub const fn none() -> Self {
        Self { base: None }
    }

    /// A resolver rooted at the canonical parent of the configuration file.
    pub fn for_config_file(path: &Path) -> Result<Self, ConfigError> {
        let parent = path.parent().ok_or(ConfigError::InvalidValue)?;
        let base = fs::canonicalize(parent).map_err(|error| FileFault::from_io(&error))?;
        Self::with_base(base)
    }

    /// A resolver rooted at an explicit absolute directory.
    pub fn with_base(base: PathBuf) -> Result<Self, ConfigError> {
        if !base.is_absolute() || base.components().any(is_unsafe_component) {
            return Err(ConfigError::InvalidValue);
        }
        Ok(Self { base: Some(base) })
    }

    /// Resolves one configured path to an absolute, dot-free path.
    pub fn resolve(&self, text: &str) -> Result<PathBuf, ConfigError> {
        let path = Path::new(text);
        if path.is_absolute() {
            return absolute_path(text);
        }
        let base = self.base.as_ref().ok_or(ConfigError::InvalidValue)?;
        let joined = base.join(path);
        if joined.components().any(is_unsafe_component) {
            return Err(ConfigError::InvalidValue);
        }
        Ok(joined)
    }
}

/// Reads a required path of a table.
pub(crate) fn path(
    table: &Table,
    name: &str,
    resolver: &PathResolver,
) -> Result<PathBuf, ConfigError> {
    resolver.resolve(string(table, name)?)
}

/// Reads an optional path of a table.
pub(crate) fn optional_path(
    table: &Table,
    name: &str,
    resolver: &PathResolver,
) -> Result<Option<PathBuf>, ConfigError> {
    optional_string(table, name)?
        .map(|text| resolver.resolve(text))
        .transpose()
}

/// Validates an absolute path with no `.` or `..` components.
pub(crate) fn absolute_path(text: &str) -> Result<PathBuf, ConfigError> {
    let path = PathBuf::from(text);
    if !path.is_absolute() || path.components().any(is_unsafe_component) {
        return Err(ConfigError::InvalidValue);
    }
    Ok(path)
}

pub(crate) fn is_unsafe_component(component: Component<'_>) -> bool {
    matches!(component, Component::CurDir | Component::ParentDir)
}

/// Reads one protected regular file from a single no-follow descriptor, bounded
/// by `maximum` bytes. Group- or world-writable files and files whose identity,
/// size, mode, or modification metadata changes during the read are rejected.
///
/// # Errors
///
/// Returns a closed configuration error when the path, descriptor metadata,
/// allocation, read, or stability check fails.
pub fn read_protected_bytes(path: &Path, maximum: u64) -> Result<Vec<u8>, ConfigError> {
    read_protected_bytes_with_hook(path, maximum, || {})
}

/// The same as [`read_protected_bytes`] with a hook between the first
/// descriptor status check and the bounded read, so tests can prove that a
/// file which grows, changes, or is replaced after inspection is rejected
/// and that the declared maximum is enforced on the descriptor before any
/// allocation.
///
/// # Errors
///
/// Returns a closed configuration error when the path, descriptor metadata,
/// allocation, read, or stability check fails.
pub fn read_protected_bytes_with_hook(
    path: &Path,
    maximum: u64,
    after_initial_status: impl FnOnce(),
) -> Result<Vec<u8>, ConfigError> {
    if !path.is_absolute() || path.components().any(is_unsafe_component) {
        return Err(ConfigError::InvalidValue);
    }
    protected_ancestors(path)?;

    let fd = openat(
        CWD,
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
        Mode::empty(),
    )
    .map_err(|error| FileFault::from_io(&error.into()))?;
    read_opened_protected_bytes(fs::File::from(fd), maximum, after_initial_status)
}

/// Reads one protected regular UTF-8 text file bounded by `maximum` bytes.
pub(crate) fn read_protected_text(path: &Path, maximum: u64) -> Result<String, ConfigError> {
    let bytes = read_protected_bytes(path, maximum)?;
    String::from_utf8(bytes).map_err(|_| FileFault::NotText.into())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct ProtectedFileStatus {
    device: u64,
    inode: u64,
    links: u64,
    size: u64,
    mode: u32,
    modified_seconds: i64,
    modified_nanoseconds: u64,
    changed_seconds: i64,
    changed_nanoseconds: u64,
}

fn protected_file_status(
    file: &fs::File,
    maximum: u64,
) -> Result<ProtectedFileStatus, ConfigError> {
    let status = fstat(file).map_err(|error| FileFault::from_io(&error.into()))?;
    check_file_status(&status, maximum)
}

fn check_file_status(status: &Stat, maximum: u64) -> Result<ProtectedFileStatus, ConfigError> {
    let size = u64::try_from(status.st_size).map_err(|_| FileFault::WrongKind)?;
    let mode = status.st_mode & 0o7777;
    let modified_seconds = status.st_mtime;
    let modified_nanoseconds = status.st_mtime_nsec;
    let changed_seconds = status.st_ctime;
    let changed_nanoseconds = status.st_ctime_nsec;
    if FileType::from_raw_mode(status.st_mode) != FileType::RegularFile {
        return Err(FileFault::WrongKind.into());
    }
    if status.st_nlink != 1 {
        return Err(FileFault::SecondName.into());
    }
    check_owner(status.st_uid, mode & 0o044 == 0)?;
    if mode & 0o022 != 0 {
        return Err(FileFault::WritableByOthers.into());
    }
    if size > maximum {
        return Err(FileFault::TooLong(maximum).into());
    }
    // `nlink_t` is `u64` on x86_64 Linux and `u32` on AArch64 Linux.
    #[allow(clippy::useless_conversion)]
    let links = u64::from(status.st_nlink);
    Ok(ProtectedFileStatus {
        device: status.st_dev,
        inode: status.st_ino,
        links,
        size,
        mode,
        modified_seconds,
        modified_nanoseconds,
        changed_seconds,
        changed_nanoseconds,
    })
}

fn read_opened_protected_bytes(
    mut file: fs::File,
    maximum: u64,
    after_initial_status: impl FnOnce(),
) -> Result<Vec<u8>, ConfigError> {
    let before = protected_file_status(&file, maximum)?;
    after_initial_status();

    let read_limit = maximum.checked_add(1).ok_or(ConfigError::Overflow)?;
    let capacity = usize::try_from(read_limit).map_err(|_| ConfigError::Overflow)?;
    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(capacity)
        .map_err(|_| FileFault::Refused)?;
    file.by_ref()
        .take(read_limit)
        .read_to_end(&mut bytes)
        .map_err(|error| FileFault::from_io(&error))?;

    let after = protected_file_status(&file, maximum)?;
    let bytes_read = u64::try_from(bytes.len()).map_err(|_| ConfigError::Overflow)?;
    if before != after || bytes_read != after.size {
        return Err(FileFault::Changed.into());
    }
    Ok(bytes)
}

/// Returns whether `candidate` is `root` or lies strictly below it.
pub(crate) fn is_within(candidate: &Path, root: &Path) -> bool {
    candidate.starts_with(root)
}

/// Runs the stage-3 host checks: directory existence and types, state and
/// secret directory permissions, and public text file limits.
pub(crate) fn verify_host_paths(config: &Config, sink: &mut IssueSink) {
    let stage = ValidationStage::PathsAndFileTypes;
    check_directory(
        &config.server.data_dir,
        SchemaKey::new("server", "data_dir"),
        None,
        sink,
    );
    check_directory(
        &config.server.runtime_dir,
        SchemaKey::new("server", "runtime_dir"),
        None,
        sink,
    );
    check_directory(
        &config.storage.backup_dir,
        SchemaKey::new("storage", "backup_dir"),
        None,
        sink,
    );
    check_directory(
        &config.storage.state_dir,
        SchemaKey::new("storage", "state_dir"),
        Some(PRIVATE_DIRECTORY_MODE),
        sink,
    );
    verify_physical_directory_layout(config, sink);
    verify_protected_material_locations(config, sink);
    for (key, path) in config.secret_paths() {
        if let Err(error) = protected_ancestors(&path) {
            sink.push(stage, key, error);
        }
    }
    for (key, path) in config.public_text_paths() {
        if let Err(error) = load_public_text(&path) {
            sink.push(stage, key, error);
        }
    }
    for (key, path) in config.trust_manifest_paths() {
        if let Err(error) = read_protected_text(&path, MAX_CONFIG_BYTES) {
            sink.push(stage, key, error);
        }
    }
    for (key, path) in config.certificate_paths() {
        if let Err(error) = read_protected_bytes(&path, MAX_CERTIFICATE_BYTES) {
            sink.push(stage, key, error);
        }
    }
    for (index, listener) in config.listeners.iter().enumerate() {
        if let ListenerBind::Unix(path) = &listener.bind {
            let key = SchemaKey::indexed("listeners.endpoint", index_u16(index), "bind");
            if let Err(error) = socket_place(path) {
                sink.push(stage, key, error);
            }
        }
    }
}

pub(crate) fn index_u16(index: usize) -> u16 {
    u16::try_from(index).unwrap_or(u16::MAX)
}

fn check_directory(path: &Path, key: SchemaKey, exact_mode: Option<u32>, sink: &mut IssueSink) {
    if let Err(error) = directory_metadata(path, exact_mode) {
        sink.push(ValidationStage::PathsAndFileTypes, key, error);
    }
}

fn directory_metadata(path: &Path, exact_mode: Option<u32>) -> Result<(), ConfigError> {
    if !path.is_absolute() || path.components().any(is_unsafe_component) {
        return Err(ConfigError::InvalidValue);
    }
    protected_ancestors(path)?;
    Ok(check_directory_itself(path, exact_mode)?)
}

/// Checks a directory that only the relay may use, but not those above it.
pub fn check_private_directory(path: &Path) -> Result<(), FileFault> {
    check_directory_itself(path, Some(PRIVATE_DIRECTORY_MODE))
}

/// Checks that the relay can make files in a directory in which nobody else can.
pub fn check_own_directory(path: &Path) -> Result<(), FileFault> {
    let metadata = fs::symlink_metadata(path).map_err(|error| FileFault::from_io(&error))?;
    check_owner(metadata.uid(), true)?;
    access(path, Access::WRITE_OK | Access::EXEC_OK)
        .map_err(|error| FileFault::from_io(&error.into()))
}

/// A directory with an exact mode is one that the relay writes to, so it has to belong to it.
fn check_directory_itself(path: &Path, exact_mode: Option<u32>) -> Result<(), FileFault> {
    let metadata = fs::symlink_metadata(path).map_err(|error| FileFault::from_io(&error))?;
    if !metadata.is_dir() {
        return Err(FileFault::WrongKind);
    }
    check_owner(metadata.uid(), exact_mode.is_some())?;
    let mode = metadata.permissions().mode() & 0o777;
    if let Some(expected) = exact_mode.filter(|expected| mode != *expected) {
        return Err(FileFault::WrongMode(expected));
    }
    if mode & 0o022 != 0 {
        return Err(FileFault::WritableByOthers);
    }
    Ok(())
}

#[derive(Debug)]
struct PhysicalDirectory {
    canonical: PathBuf,
    device: u64,
    inode: u64,
}

impl PhysicalDirectory {
    fn open(path: &Path) -> Result<Self, ConfigError> {
        let canonical = fs::canonicalize(path).map_err(|error| FileFault::from_io(&error))?;
        let metadata = fs::metadata(&canonical).map_err(|error| FileFault::from_io(&error))?;
        if !metadata.is_dir() {
            return Err(FileFault::WrongKind.into());
        }
        Ok(Self {
            canonical,
            device: metadata.dev(),
            inode: metadata.ino(),
        })
    }

    fn same_as(&self, other: &Self) -> bool {
        self.canonical == other.canonical
            || (self.device == other.device && self.inode == other.inode)
    }

    fn within(&self, other: &Self) -> Result<bool, ConfigError> {
        if self.same_as(other) {
            return Ok(true);
        }
        other.contains_path(&self.canonical)
    }

    fn overlaps(&self, other: &Self) -> Result<bool, ConfigError> {
        if self.within(other)? {
            return Ok(true);
        }
        other.within(self)
    }

    fn contains_path(&self, path: &Path) -> Result<bool, ConfigError> {
        if path.starts_with(&self.canonical) {
            return Ok(true);
        }
        let Some(parent) = path.parent() else {
            return Ok(false);
        };
        for ancestor in parent.ancestors() {
            let metadata = fs::metadata(ancestor).map_err(|error| FileFault::from_io(&error))?;
            if metadata.dev() == self.device && metadata.ino() == self.inode {
                return Ok(true);
            }
        }
        Ok(false)
    }
}

fn state_directory_layout_is_valid(
    state: &PhysicalDirectory,
    data: &PhysicalDirectory,
    runtime: &PhysicalDirectory,
    backup: &PhysicalDirectory,
) -> Result<bool, ConfigError> {
    Ok(state.within(data)?
        && !state.same_as(data)
        && !state.overlaps(runtime)?
        && !state.overlaps(backup)?)
}

fn backup_directory_layout_is_valid(
    backup: &PhysicalDirectory,
    data: &PhysicalDirectory,
    runtime: &PhysicalDirectory,
) -> Result<bool, ConfigError> {
    Ok(!backup.overlaps(runtime)? && !backup.same_as(data))
}

fn contained_by_any(path: &Path, roots: &[&PhysicalDirectory]) -> Result<bool, ConfigError> {
    for root in roots {
        if root.contains_path(path)? {
            return Ok(true);
        }
    }
    Ok(false)
}

fn verify_physical_directory_layout(config: &Config, sink: &mut IssueSink) {
    let directories = (
        PhysicalDirectory::open(&config.server.data_dir),
        PhysicalDirectory::open(&config.server.runtime_dir),
        PhysicalDirectory::open(&config.storage.state_dir),
        PhysicalDirectory::open(&config.storage.backup_dir),
    );
    let (Ok(data), Ok(runtime), Ok(state), Ok(backup)) = directories else {
        return;
    };
    let stage = ValidationStage::PathsAndFileTypes;
    match state_directory_layout_is_valid(&state, &data, &runtime, &backup) {
        Ok(true) => {}
        Ok(false) => sink.push(
            stage,
            SchemaKey::new("storage", "state_dir"),
            ConfigError::Conflict(STATE_DIR_RULE),
        ),
        Err(error) => sink.push(stage, SchemaKey::new("storage", "state_dir"), error),
    }
    match backup_directory_layout_is_valid(&backup, &data, &runtime) {
        Ok(true) => {}
        Ok(false) => sink.push(
            stage,
            SchemaKey::new("storage", "backup_dir"),
            ConfigError::Conflict(BACKUP_DIR_RULE),
        ),
        Err(error) => sink.push(stage, SchemaKey::new("storage", "backup_dir"), error),
    }
    if runtime.same_as(&data) {
        sink.push(
            stage,
            SchemaKey::new("server", "runtime_dir"),
            ConfigError::Conflict(RUNTIME_DIR_RULE),
        );
    }
}

fn verify_protected_material_locations(config: &Config, sink: &mut IssueSink) {
    let roots = (
        PhysicalDirectory::open(&config.server.runtime_dir),
        PhysicalDirectory::open(&config.storage.state_dir),
        PhysicalDirectory::open(&config.storage.backup_dir),
    );
    let (Ok(runtime), Ok(state), Ok(backup)) = roots else {
        return;
    };
    let roots = [&runtime, &state, &backup];
    for (key, path) in config
        .secret_paths()
        .into_iter()
        .chain(config.trust_manifest_paths())
        .chain(config.certificate_paths())
        .chain(config.public_text_paths())
    {
        let Ok(metadata) = fs::symlink_metadata(&path) else {
            continue;
        };
        if metadata.nlink() != 1 {
            sink.push(
                ValidationStage::PathsAndFileTypes,
                key,
                FileFault::SecondName.into(),
            );
            continue;
        }
        let Ok(canonical) = fs::canonicalize(&path) else {
            continue;
        };
        match contained_by_any(&canonical, &roots) {
            Ok(true) => sink.push(
                ValidationStage::PathsAndFileTypes,
                key,
                ConfigError::Conflict(FILE_LOCATION_RULE),
            ),
            Ok(false) => {}
            Err(error) => sink.push(ValidationStage::PathsAndFileTypes, key, error),
        }
    }
}

/// The one local account, beyond root and the caller itself, whose file
/// ownership an offline command trusts. It is set at
/// most once per process by the explicit `--service-user` option of an
/// offline command; `serve` never sets it.
static TRUSTED_SERVICE_UID: OnceLock<u32> = OnceLock::new();

const LOCAL_ACCOUNT_DATABASE: &str = "/etc/passwd";
const MAX_LOCAL_ACCOUNT_DATABASE_BYTES: u64 = 1_048_576;
const MAX_ACCOUNT_NAME_BYTES: usize = 32;

/// Trusts the file ownership of the local account `name` for the rest of
/// the process, resolving it from the local account database read as a
/// bounded protected file, never from a configuration key, an input file,
/// or directory ownership.
///
/// # Errors
///
/// Refused when the caller's effective UID is neither zero nor that
/// account's UID, when the name is malformed or unknown, when the database
/// cannot be read as a protected file, or when a different account was
/// already trusted by this process.
pub fn trust_service_account(name: &str) -> Result<u32, ConfigError> {
    let database = read_protected_bytes(
        Path::new(LOCAL_ACCOUNT_DATABASE),
        MAX_LOCAL_ACCOUNT_DATABASE_BYTES,
    )?;
    let uid = resolve_local_account(name, &database)?;
    let effective_uid = rustix::process::geteuid().as_raw();
    trust_service_uid(&TRUSTED_SERVICE_UID, uid, effective_uid)
}

fn trust_service_uid(
    trusted: &OnceLock<u32>,
    uid: u32,
    effective_uid: u32,
) -> Result<u32, ConfigError> {
    if effective_uid != 0 && effective_uid != uid {
        return Err(ConfigError::HostControl);
    }
    if trusted.set(uid).is_err() && trusted.get() != Some(&uid) {
        return Err(ConfigError::HostControl);
    }
    Ok(uid)
}

/// Resolves one `name:password:uid:...` record of the local account
/// database. The name is 1 through 32 portable account-name bytes and the
/// UID is a canonical decimal.
pub(crate) fn resolve_local_account(name: &str, database: &[u8]) -> Result<u32, ConfigError> {
    if !portable_account_name(name) {
        return Err(ConfigError::InvalidValue);
    }
    for record in database.split(|byte| *byte == b'\n') {
        let mut fields = record.split(|byte| *byte == b':');
        let (Some(account), Some(_password), Some(uid)) =
            (fields.next(), fields.next(), fields.next())
        else {
            continue;
        };
        if account == name.as_bytes() {
            return canonical_uid(uid);
        }
    }
    Err(ConfigError::InvalidValue)
}

/// A portable account name: 1 through 32 bytes of ASCII letters, digits,
/// `_`, `-`, or `.`, not starting with `-`.
fn portable_account_name(name: &str) -> bool {
    let portable = |byte: u8| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.');
    !name.is_empty()
        && name.len() <= MAX_ACCOUNT_NAME_BYTES
        && !name.starts_with('-')
        && name.bytes().all(portable)
}

/// A canonical decimal UID field: no sign, no leading zero, within `u32`.
fn canonical_uid(field: &[u8]) -> Result<u32, ConfigError> {
    let digits = !field.is_empty() && field.iter().all(u8::is_ascii_digit);
    if !digits || (field.len() > 1 && field.starts_with(b"0")) {
        return Err(ConfigError::InvalidValue);
    }
    std::str::from_utf8(field)
        .ok()
        .and_then(|text| text.parse::<u32>().ok())
        .ok_or(ConfigError::InvalidValue)
}

/// Checks the owner of a protected file or directory. It is the relay, or root, or the caller.
///
/// What `only_the_owner` can use has to belong to the relay itself. Root can use everything, so it
/// would not notice that the relay cannot.
pub(crate) fn check_owner(uid: u32, only_the_owner: bool) -> Result<(), FileFault> {
    owner_rule(uid, only_the_owner, caller(), relay_account())
}

fn caller() -> u32 {
    rustix::process::geteuid().as_raw()
}

/// The relay runs under the account that `--service-user` names, or else under that of the caller.
fn relay_account() -> u32 {
    TRUSTED_SERVICE_UID.get().copied().unwrap_or_else(caller)
}

const fn owner_rule(
    uid: u32,
    only_the_owner: bool,
    caller: u32,
    relay: u32,
) -> Result<(), FileFault> {
    if uid == relay {
        Ok(())
    } else if uid != 0 && uid != caller {
        Err(FileFault::ForeignOwner)
    } else if only_the_owner {
        Err(FileFault::OwnedByRoot)
    } else {
        Ok(())
    }
}

/// Whether the relay can enter a directory. Which groups it is in is not known here, so it counts
/// if any group can.
const fn can_enter(mode: u32, owner: u32, relay: u32) -> bool {
    mode & 0o011 != 0 || owner == relay || relay == 0
}

/// Rejects a directory on the path to a file if its group or others can write to it, or if the
/// relay cannot enter it.
pub(crate) fn protected_ancestors(path: &Path) -> Result<(), ConfigError> {
    let parent = path.parent().ok_or(ConfigError::InvalidValue)?;
    let mut cursor = PathBuf::new();
    for component in parent.components() {
        cursor.push(component);
        let metadata = fs::symlink_metadata(&cursor).map_err(|error| FileFault::from_io(&error))?;
        let mode = metadata.permissions().mode();
        if !metadata.is_dir() || mode & 0o022 != 0 {
            return Err(FileFault::OpenParent.into());
        }
        if !can_enter(mode, metadata.uid(), relay_account()) {
            return Err(FileFault::ClosedParent.into());
        }
    }
    Ok(())
}

/// The directory of a socket belongs to the relay. A start replaces an old socket, but nothing else.
fn socket_place(path: &Path) -> Result<(), ConfigError> {
    let parent = path.parent().ok_or(ConfigError::InvalidValue)?;
    directory_metadata(parent, Some(0o750))?;
    match fs::symlink_metadata(path) {
        Ok(existing) if !existing.file_type().is_socket() => Err(FileFault::NoSocket.into()),
        _ => Ok(()),
    }
}

/// Reads the message of the day or what the relay tells about itself: at most 64 KiB and 256 lines,
/// each of which can be sent to a client.
pub fn load_public_text(path: &Path) -> Result<String, ConfigError> {
    let bytes = read_protected_bytes(path, MAX_PUBLIC_TEXT_BYTES)?;
    let text = String::from_utf8(bytes).map_err(|error| {
        let readable = error
            .as_bytes()
            .iter()
            .take(error.utf8_error().valid_up_to());
        FileFault::BadLine(1 + readable.filter(|byte| **byte == b'\n').count())
    })?;
    let is_bad = |character: char| character.is_control() && character != '\t';
    if let Some(before) = text.lines().position(|line| line.contains(is_bad)) {
        return Err(FileFault::BadLine(before + 1).into());
    }
    if text.lines().count() > MAX_PUBLIC_TEXT_LINES {
        return Err(FileFault::TooManyLines(MAX_PUBLIC_TEXT_LINES).into());
    }
    Ok(text)
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::io;
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _, symlink};
    use std::path::{Path, PathBuf};
    use std::sync::OnceLock;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{Duration, SystemTime};

    use rustix::fs::fstat;

    use super::{
        PhysicalDirectory, absolute_path, can_enter, check_file_status, check_own_directory,
        check_private_directory, directory_metadata, load_public_text, owner_rule,
        protected_ancestors, read_opened_protected_bytes, read_protected_bytes,
        read_protected_bytes_with_hook, read_protected_text, resolve_local_account,
        trust_service_uid,
    };
    use crate::error::{ConfigError, FileFault};

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    static NEXT_TEST_DIRECTORY: AtomicU64 = AtomicU64::new(0);

    struct TestDirectory {
        root: PathBuf,
    }

    impl TestDirectory {
        fn create() -> io::Result<Self> {
            let base = protected_test_base()?;
            for _ in 0..32 {
                let sequence = NEXT_TEST_DIRECTORY.fetch_add(1, Ordering::Relaxed);
                let root = base.join(format!(
                    "agenc-protected-text-{}-{sequence}",
                    std::process::id()
                ));
                match fs::create_dir(&root) {
                    Ok(()) => {
                        fs::set_permissions(&root, fs::Permissions::from_mode(0o700))?;
                        return Ok(Self { root });
                    }
                    Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
                    Err(error) => return Err(error),
                }
            }
            Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "could not allocate a protected-text test directory",
            ))
        }

        fn path(&self, name: &str) -> PathBuf {
            self.root.join(name)
        }

        fn file(&self, name: &str, contents: &[u8], mode: u32) -> io::Result<PathBuf> {
            let path = self.path(name);
            fs::write(&path, contents)?;
            fs::set_permissions(&path, fs::Permissions::from_mode(mode))?;
            Ok(path)
        }
    }

    fn protected_test_base() -> io::Result<PathBuf> {
        let candidates = [
            std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from),
            std::env::var_os("CARGO_TARGET_TMPDIR").map(PathBuf::from),
            std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".cache")),
        ];
        for base in candidates.into_iter().flatten() {
            if fs::create_dir_all(&base).is_ok()
                && protected_ancestors(&base.join("agenc-test-entry")).is_ok()
            {
                return Ok(base);
            }
        }
        Err(io::Error::other(
            "no protected base is available for path tests",
        ))
    }

    impl Drop for TestDirectory {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    fn set_modified(path: &Path, seconds: u64) -> io::Result<()> {
        let file = fs::OpenOptions::new().write(true).open(path)?;
        let modified = SystemTime::UNIX_EPOCH + Duration::from_secs(seconds);
        file.set_times(fs::FileTimes::new().set_modified(modified))
    }

    #[test]
    fn opened_descriptor_never_reads_a_path_replacement() -> TestResult {
        let directory = TestDirectory::create()?;
        let path = directory.file("public.txt", b"original", 0o600)?;
        let displaced = directory.path("displaced.txt");
        let file = fs::File::open(&path)?;

        let result = read_opened_protected_bytes(file, 64, || {
            assert!(fs::rename(&path, &displaced).is_ok());
            assert!(fs::write(&path, b"replacement").is_ok());
            assert!(fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).is_ok());
        });

        match result {
            Ok(bytes) => assert_eq!(bytes, b"original"),
            Err(error) => assert_eq!(error, ConfigError::File(FileFault::Changed)),
        }
        Ok(())
    }

    #[test]
    fn protected_bytes_reject_a_final_symlink() -> TestResult {
        let directory = TestDirectory::create()?;
        let target = directory.file("target.txt", b"target", 0o600)?;
        let link = directory.path("link.txt");
        symlink(target, &link)?;

        assert_eq!(
            read_protected_bytes(&link, 64),
            Err(ConfigError::File(FileFault::WrongKind))
        );
        Ok(())
    }

    #[test]
    fn protected_bytes_reject_an_unprotected_ancestor() -> TestResult {
        let directory = TestDirectory::create()?;
        let loose = directory.path("loose");
        fs::create_dir(&loose)?;
        fs::set_permissions(&loose, fs::Permissions::from_mode(0o770))?;
        let path = loose.join("public.txt");
        fs::write(&path, b"public")?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;

        assert_eq!(
            read_protected_bytes(&path, 64),
            Err(ConfigError::File(FileFault::OpenParent))
        );
        Ok(())
    }

    #[test]
    fn protected_bytes_reject_a_hard_link() -> TestResult {
        let directory = TestDirectory::create()?;
        let path = directory.file("public.txt", b"public", 0o600)?;
        let alias = directory.path("public-alias.txt");
        fs::hard_link(&path, &alias)?;

        assert_eq!(
            read_protected_bytes(&path, 64),
            Err(ConfigError::File(FileFault::SecondName))
        );
        assert_eq!(
            read_protected_bytes(&alias, 64),
            Err(ConfigError::File(FileFault::SecondName))
        );
        Ok(())
    }

    #[test]
    fn physical_directories_recognize_a_canonical_alias() -> TestResult {
        let directory = TestDirectory::create()?;
        let physical = directory.path("physical");
        fs::create_dir(&physical)?;
        fs::set_permissions(&physical, fs::Permissions::from_mode(0o700))?;
        let material = physical.join("material");
        fs::write(&material, b"material")?;
        fs::set_permissions(&material, fs::Permissions::from_mode(0o600))?;
        let alias = directory.path("alias");
        symlink(&physical, &alias)?;

        let physical = PhysicalDirectory::open(&physical)?;
        let alias = PhysicalDirectory::open(&alias)?;
        assert!(physical.same_as(&alias));
        assert!(physical.overlaps(&alias)?);
        assert!(physical.contains_path(&fs::canonicalize(&material)?)?);
        let root_metadata = fs::metadata(&directory.root)?;
        let simulated_bind_alias = PhysicalDirectory {
            canonical: directory.path("simulated-bind-alias"),
            device: root_metadata.dev(),
            inode: root_metadata.ino(),
        };
        assert!(physical.within(&simulated_bind_alias)?);
        Ok(())
    }

    #[test]
    fn physical_directory_rejects_unreadable_or_changed_ancestry() -> TestResult {
        let directory = TestDirectory::create()?;
        let physical = directory.path("physical");
        fs::create_dir(&physical)?;
        fs::set_permissions(&physical, fs::Permissions::from_mode(0o700))?;
        let physical = PhysicalDirectory::open(&physical)?;
        let missing_path = directory.path("removed-ancestor/material");

        assert_eq!(
            physical.contains_path(&missing_path),
            Err(ConfigError::File(FileFault::Missing))
        );
        Ok(())
    }

    #[test]
    fn protected_bytes_admit_exactly_the_maximum_and_reject_a_sparse_oversize() -> TestResult {
        let directory = TestDirectory::create()?;
        let exact = directory.file("exact.bin", &[0x5a; 64], 0o600)?;
        assert_eq!(read_protected_bytes(&exact, 64)?, vec![0x5a; 64]);

        // A sparse file has the oversize length on its descriptor status
        // before a single byte is allocated or read.
        let sparse = directory.file("sparse.bin", b"", 0o600)?;
        fs::OpenOptions::new()
            .write(true)
            .open(&sparse)?
            .set_len(65)?;
        let mut hook_fired = false;
        assert_eq!(
            read_protected_bytes_with_hook(&sparse, 64, || hook_fired = true),
            Err(ConfigError::File(FileFault::TooLong(64)))
        );
        assert!(!hook_fired, "an oversize file is refused before the read");
        Ok(())
    }

    #[test]
    fn protected_bytes_reject_growth_through_the_public_hook() -> TestResult {
        let directory = TestDirectory::create()?;
        let path = directory.file("growing.bin", b"1234", 0o600)?;
        let result = read_protected_bytes_with_hook(&path, 8, || {
            assert!(fs::write(&path, b"12345678").is_ok());
        });
        assert_eq!(result, Err(ConfigError::File(FileFault::Changed)));
        assert_eq!(read_protected_bytes(&path, 8)?, b"12345678".to_vec());
        Ok(())
    }

    #[test]
    fn local_account_resolution_is_exact_and_bounded() {
        let database = b"root:x:0:0:root:/root:/bin/bash\narcd:x:987:987::/var/lib/arcd:/usr/sbin/nologin\nbroken:x:07:1::/:/bin/false\nempty:x::1::/:/bin/false\nsigned:x:+5:1::/:/bin/false\nhuge:x:4294967296:1::/:/bin/false\n";
        assert_eq!(resolve_local_account("root", database), Ok(0));
        assert_eq!(resolve_local_account("arcd", database), Ok(987));
        assert_eq!(
            resolve_local_account("agenc", database),
            Err(ConfigError::InvalidValue)
        );
        assert_eq!(
            resolve_local_account("broken", database),
            Err(ConfigError::InvalidValue)
        );
        assert_eq!(
            resolve_local_account("empty", database),
            Err(ConfigError::InvalidValue)
        );
        // `u32::from_str` accepts a leading `+`; a canonical UID field does not.
        assert_eq!(
            resolve_local_account("signed", database),
            Err(ConfigError::InvalidValue)
        );
        assert_eq!(
            resolve_local_account("huge", database),
            Err(ConfigError::InvalidValue)
        );
        assert_eq!(
            resolve_local_account("", database),
            Err(ConfigError::InvalidValue)
        );
        assert_eq!(
            resolve_local_account("-root", database),
            Err(ConfigError::InvalidValue)
        );
        assert_eq!(
            resolve_local_account("ro ot", database),
            Err(ConfigError::InvalidValue)
        );
        assert_eq!(
            resolve_local_account(&"a".repeat(33), database),
            Err(ConfigError::InvalidValue)
        );
        assert_eq!(
            resolve_local_account("root", b""),
            Err(ConfigError::InvalidValue)
        );
    }

    #[test]
    fn a_file_belongs_to_the_relay_or_to_root_if_the_relay_can_use_it_then() {
        // Owner, caller and the named service account, and whether a file of this owner is
        // accepted if others can read it, and if only the owner can.
        let (foreign, of_root) = (Err(FileFault::ForeignOwner), Err(FileFault::OwnedByRoot));
        for (owner, caller, service, open, closed) in [
            (1000, 1000, None, Ok(()), Ok(())),
            (0, 1000, None, Ok(()), of_root),
            (987, 1000, None, foreign, foreign),
            (0, 0, None, Ok(()), Ok(())),
            (987, 0, None, foreign, foreign),
            (987, 0, Some(987), Ok(()), Ok(())),
            (0, 0, Some(987), Ok(()), of_root),
            (988, 0, Some(987), foreign, foreign),
        ] {
            let relay = service.unwrap_or(caller);
            let rule = |only_the_owner| owner_rule(owner, only_the_owner, caller, relay);
            assert_eq!(
                (rule(false), rule(true)),
                (open, closed),
                "{owner} {caller}"
            );
        }
    }

    #[test]
    fn what_only_root_can_use_is_refused() -> TestResult {
        if rustix::process::geteuid().is_root() {
            return Ok(());
        }
        let etc = Path::new("/etc");
        assert_eq!(check_private_directory(etc), Err(FileFault::OwnedByRoot));
        assert_eq!(check_own_directory(etc), Err(FileFault::OwnedByRoot));
        assert_eq!(directory_metadata(etc, None), Ok(()));

        let mut status = fstat(fs::File::open("/etc/passwd")?)?;
        assert!(check_file_status(&status, u64::MAX).is_ok());
        status.st_mode &= !0o044;
        let refused = check_file_status(&status, u64::MAX).err();
        assert_eq!(refused, Some(FileFault::OwnedByRoot.into()));
        Ok(())
    }

    #[test]
    fn the_relay_has_to_be_able_to_enter_every_directory_on_the_way_to_a_file() {
        for (mode, owner, relay, enters) in [
            (0o755, 0, 987, true),
            // The relay may be in the group.
            (0o750, 0, 987, true),
            (0o701, 0, 987, true),
            (0o700, 0, 987, false),
            (0o744, 0, 987, false),
            (0o700, 987, 987, true),
            // Root can enter every directory.
            (0o700, 987, 0, true),
        ] {
            assert_eq!(can_enter(mode, owner, relay), enters, "{mode:o} {owner}");
        }
        // The home of root is such a directory on most systems.
        let home = Path::new("/root");
        let closed = fs::metadata(home).is_ok_and(|home| home.permissions().mode() & 0o011 == 0);
        if closed && !rustix::process::geteuid().is_root() {
            assert_eq!(
                protected_ancestors(&home.join("certificate.pem")),
                Err(FileFault::ClosedParent.into())
            );
        }
    }

    #[test]
    fn service_account_trust_requires_root_or_the_account_and_is_set_once() {
        let trusted = OnceLock::new();
        let trust = |uid, effective_uid| trust_service_uid(&trusted, uid, effective_uid);
        // A caller that is neither root nor the account cannot widen trust.
        assert_eq!(trust(987, 1000), Err(ConfigError::HostControl));
        assert_eq!(trust(0, 1000), Err(ConfigError::HostControl));
        // Root trusts the named account once; a different account is refused
        // for the rest of the process and the first choice stays in force.
        assert_eq!(trust(987, 0), Ok(987));
        assert_eq!(trust(987, 987), Ok(987));
        assert_eq!(trust(988, 0), Err(ConfigError::HostControl));
        assert_eq!(trusted.get(), Some(&987));
    }

    #[test]
    fn protected_bytes_reject_growth_after_initial_status() -> TestResult {
        let directory = TestDirectory::create()?;
        let path = directory.file("growing.txt", b"1234", 0o600)?;
        let file = fs::File::open(&path)?;

        let result = read_opened_protected_bytes(file, 4, || {
            assert!(fs::write(&path, b"12345").is_ok());
        });

        assert_eq!(result, Err(ConfigError::File(FileFault::TooLong(4))));
        Ok(())
    }

    #[test]
    fn protected_bytes_reject_mode_change_after_initial_status() -> TestResult {
        let directory = TestDirectory::create()?;
        let path = directory.file("mode.txt", b"protected", 0o600)?;
        let file = fs::File::open(&path)?;

        let result = read_opened_protected_bytes(file, 64, || {
            assert!(fs::set_permissions(&path, fs::Permissions::from_mode(0o620)).is_ok());
        });

        assert_eq!(result, Err(ConfigError::File(FileFault::WritableByOthers)));
        Ok(())
    }

    #[test]
    fn protected_bytes_reject_same_size_content_mutation() -> TestResult {
        let directory = TestDirectory::create()?;
        let path = directory.file("mutable.txt", b"1234", 0o600)?;
        set_modified(&path, 1_000_000)?;
        let file = fs::File::open(&path)?;

        let result = read_opened_protected_bytes(file, 4, || {
            assert!(fs::write(&path, b"5678").is_ok());
            assert!(set_modified(&path, 2_000_000).is_ok());
        });

        assert_eq!(result, Err(ConfigError::File(FileFault::Changed)));
        Ok(())
    }

    #[test]
    fn protected_bytes_reject_maximum_plus_one_bytes() -> TestResult {
        let directory = TestDirectory::create()?;
        let path = directory.file("large.txt", b"12345", 0o600)?;

        assert_eq!(
            read_protected_bytes(&path, 4),
            Err(ConfigError::File(FileFault::TooLong(4)))
        );
        Ok(())
    }

    #[test]
    fn protected_bytes_preserve_non_utf8_while_text_rejects_it() -> TestResult {
        let directory = TestDirectory::create()?;
        let path = directory.file("binary.data", &[0xff, 0x00], 0o600)?;

        assert_eq!(read_protected_bytes(&path, 2)?, [0xff, 0x00]);
        assert_eq!(
            read_protected_text(&path, 2),
            Err(ConfigError::File(FileFault::NotText))
        );
        Ok(())
    }

    #[test]
    fn a_text_for_clients_has_only_lines_that_can_be_sent() -> TestResult {
        let directory = TestDirectory::create()?;
        let load = |contents: &[u8]| -> io::Result<Result<String, ConfigError>> {
            Ok(load_public_text(&directory.file("motd", contents, 0o644)?))
        };
        let most_lines = "x\n".repeat(256);
        for good in ["", "one", "Hé\r\n\r\n\tyou\r\n", "\n\n", &most_lines] {
            assert_eq!(load(good.as_bytes())?, Ok(good.to_owned()));
        }
        let too_many_lines = "x\n".repeat(257);
        let too_long = "x".repeat(65_537);
        for (bad, fault) in [
            (b"\xff".as_slice(), FileFault::BadLine(1)),
            (b"one\ntwo\nthr\xffee\nfour", FileFault::BadLine(3)),
            (b"one\r\n\0", FileFault::BadLine(2)),
            (b"\x1b[1mone\n", FileFault::BadLine(1)),
            (b"one\ntwo\r", FileFault::BadLine(2)),
            (b"one\rtwo\n", FileFault::BadLine(1)),
            (too_many_lines.as_bytes(), FileFault::TooManyLines(256)),
            (too_long.as_bytes(), FileFault::TooLong(65_536)),
        ] {
            assert_eq!(load(bad)?, Err(fault.into()));
        }
        Ok(())
    }

    #[test]
    fn an_absolute_path_has_no_relative_or_parent_components() {
        assert_eq!(
            absolute_path("relative/state").err(),
            Some(ConfigError::InvalidValue)
        );
        assert_eq!(
            absolute_path("/var/lib/../agenc").err(),
            Some(ConfigError::InvalidValue)
        );
        assert!(absolute_path("/var/lib/arcd").is_ok());
    }

    #[test]
    fn a_directory_must_be_absolute_a_real_directory_and_closed_to_group_and_world() -> TestResult {
        let directory = TestDirectory::create()?;
        assert_eq!(
            directory_metadata(Path::new("relative"), None).err(),
            Some(ConfigError::InvalidValue)
        );
        let file = directory.file("plain", b"x", 0o600)?;
        assert_eq!(
            directory_metadata(&file, None).err(),
            Some(ConfigError::File(FileFault::WrongKind)),
            "a regular file is not a directory"
        );
        let open = directory.path("open");
        fs::create_dir(&open)?;
        fs::set_permissions(&open, fs::Permissions::from_mode(0o770))?;
        assert_eq!(
            directory_metadata(&open, None).err(),
            Some(ConfigError::File(FileFault::WritableByOthers)),
            "group write is refused"
        );
        let closed = directory.path("closed");
        fs::create_dir(&closed)?;
        fs::set_permissions(&closed, fs::Permissions::from_mode(0o750))?;
        assert_eq!(
            directory_metadata(&closed, Some(0o700)).err(),
            Some(ConfigError::File(FileFault::WrongMode(0o700))),
            "an exact mode is enforced"
        );
        assert!(directory_metadata(&closed, Some(0o750)).is_ok());
        assert!(directory_metadata(&closed, None).is_ok());
        Ok(())
    }

    #[test]
    fn directory_metadata_refuses_relative_unsafe_symlinked_file_and_loose_paths() -> TestResult {
        let directory = TestDirectory::create()?;
        assert!(directory_metadata(Path::new("relative/state"), None).is_err());
        let unsafe_path = directory.root.join("..").join("state");
        assert!(directory_metadata(&unsafe_path, None).is_err());
        let file = directory.file("plain", b"x", 0o600)?;
        assert!(directory_metadata(&file, None).is_err(), "a regular file");
        let real = directory.path("real");
        fs::create_dir(&real)?;
        fs::set_permissions(&real, fs::Permissions::from_mode(0o700))?;
        let link = directory.path("link");
        symlink(&real, &link)?;
        assert!(
            directory_metadata(&link, None).is_err(),
            "a symlink to a directory"
        );
        assert!(directory_metadata(&real, None).is_ok());
        assert!(
            directory_metadata(&real, Some(0o750)).is_err(),
            "an exact mode that differs"
        );
        let loose = directory.path("loose");
        fs::create_dir(&loose)?;
        fs::set_permissions(&loose, fs::Permissions::from_mode(0o770))?;
        assert!(
            directory_metadata(&loose, None).is_err(),
            "a group-writable directory"
        );
        Ok(())
    }
}
