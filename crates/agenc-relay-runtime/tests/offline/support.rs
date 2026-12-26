//! A place where a relay accepts its files, and requests for new relays in it.

use std::collections::BTreeMap;
use std::error::Error;
use std::fs;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use agenc_relay_config::{Config, DisplayLabel, DnsName, SecretSet, ValidationDepth, load_config};
use agenc_relay_runtime::offline::{
    InitRequest, InitRole, OfflineError, Outcome, PublicEndpoint, initialize_node,
    render_onboarding,
};
use agenc_relay_storage::{
    BackupDestination, StateDirectory, StorageEngineLimits, StorageOpenConfig, StorageOwner,
};
use agenc_relay_types::{RecoveryEpoch, ServerName};

pub(crate) type TestResult<T = ()> = Result<T, Box<dyn Error>>;

static NEXT_ROOT: AtomicU64 = AtomicU64::new(0);

/// A private directory, removed when it is dropped.
pub(crate) struct TestRoot(PathBuf);

impl TestRoot {
    pub(crate) fn create() -> TestResult<Self> {
        let sequence = NEXT_ROOT.fetch_add(1, Ordering::Relaxed);
        let name = format!("arcd-offline-{}-{sequence}", std::process::id());
        let root = Self(protected_base()?.join(name));
        directory(&root.0, 0o700)?;
        Ok(root)
    }

    pub(crate) fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for TestRoot {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// The relay refuses its files below a directory that its group or others can write, such as `/tmp`.
fn protected_base() -> TestResult<PathBuf> {
    [
        Some(std::env::temp_dir()),
        std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from),
        std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".cache")),
    ]
    .into_iter()
    .flatten()
    .filter_map(|base| base.canonicalize().ok())
    .find(|base| {
        base.ancestors()
            .all(|above| fs::metadata(above).is_ok_and(|metadata| metadata.mode() & 0o022 == 0))
    })
    .ok_or_else(|| "no directory with protected ancestors is available".into())
}

pub(crate) fn directory(path: &Path, mode: u32) -> TestResult {
    fs::create_dir(path)?;
    set_mode(path, mode)
}

pub(crate) fn file(path: &Path, bytes: &[u8], mode: u32) -> TestResult {
    fs::write(path, bytes)?;
    set_mode(path, mode)
}

pub(crate) fn set_mode(path: &Path, mode: u32) -> TestResult {
    Ok(fs::set_permissions(path, fs::Permissions::from_mode(mode))?)
}

/// Every path below `root` with its mode and, for a file, its content.
pub(crate) fn snapshot(root: &Path) -> TestResult<BTreeMap<PathBuf, (u32, Vec<u8>)>> {
    let mut found = BTreeMap::new();
    let mut open = vec![root.to_path_buf()];
    while let Some(path) = open.pop() {
        let metadata = fs::symlink_metadata(&path)?;
        let content = if metadata.is_dir() {
            for entry in fs::read_dir(&path)? {
                open.push(entry?.path());
            }
            Vec::new()
        } else if metadata.is_symlink() {
            fs::read_link(&path)?.into_os_string().into_encoded_bytes()
        } else {
            fs::read(&path)?
        };
        found.insert(path, (metadata.mode() & 0o7777, content));
    }
    Ok(found)
}

/// Asks for a coordinator with all files in the directory `name`, which clients reach at an
/// address of this machine.
pub(crate) fn coordinator(root: &TestRoot, name: &str) -> TestResult<InitRequest> {
    let home = root.path(name);
    if !home.exists() {
        directory(&home, 0o700)?;
    }
    Ok(InitRequest {
        config_file: home.join("config.toml"),
        data_dir: home.join("data"),
        runtime_dir: home.join("run"),
        operator_key_file: home.join("operator.key"),
        role: InitRole::Coordinator,
        server_name: ServerName::parse(&format!("{name}.example"))?,
        display_name: DisplayLabel::parse("Example")?,
        public: Some(PublicEndpoint {
            dns_name: DnsName::parse(&format!("{name}.example"))?,
            listen: "192.0.2.7:6697".parse()?,
        }),
        onion: false,
    })
}

/// Asks for an edge of the coordinator with this configuration.
pub(crate) fn edge(
    root: &TestRoot,
    name: &str,
    coordinator_file: &Path,
) -> TestResult<InitRequest> {
    let descriptor = coordinator_file.with_file_name(format!("descriptor-for-{name}"));
    file(
        &descriptor,
        render_onboarding(coordinator_file)?.as_bytes(),
        0o600,
    )?;
    Ok(InitRequest {
        role: InitRole::Edge {
            coordinator_descriptor: descriptor,
            coordinator_server_id: config(coordinator_file)?.server.server_id,
        },
        ..coordinator(root, name)?
    })
}

/// Makes a coordinator and returns its configuration file.
pub(crate) fn new_coordinator(root: &TestRoot, name: &str) -> TestResult<PathBuf> {
    let request = coordinator(root, name)?;
    initialize_node(&request)?;
    Ok(request.config_file)
}

pub(crate) fn config(config_file: &Path) -> TestResult<Config> {
    Ok(load_config(config_file, ValidationDepth::Document)?)
}

/// The recovery epoch of a stopped relay.
pub(crate) fn recovery_epoch(config_file: &Path) -> TestResult<RecoveryEpoch> {
    let relay = run_database(config_file)?;
    let epoch = relay.recovered_state().recovery_epoch();
    relay.shutdown()?;
    Ok(epoch)
}

/// Replaces the one occurrence of `old` in the configuration.
pub(crate) fn edit(config_file: &Path, old: &str, new: &str) -> TestResult {
    let document = fs::read_to_string(config_file)?;
    if document.matches(old).count() != 1 {
        return Err(format!("{old:?} is not there exactly once").into());
    }
    Ok(fs::write(config_file, document.replacen(old, new, 1))?)
}

/// Opens the database as a running relay does. Nobody else can use it meanwhile.
pub(crate) fn run_database(config_file: &Path) -> TestResult<StorageOwner> {
    let config = config(config_file)?;
    let secrets = SecretSet::load(&config)?;
    Ok(StorageOwner::start(StorageOpenConfig {
        expected_network_id: config.network.network_id,
        expected_server_id: config.server.server_id,
        state_directory: StateDirectory::open(&config.storage.state_dir)?,
        storage_master_key: secrets.storage_master(),
        rollback_guard_root_key: secrets.rollback_guard_root(),
        login_index_key: secrets.login_index(),
        previous_login_index_key: secrets.login_index_previous(),
        limits: StorageEngineLimits {
            redb_cache_bytes: 8 * 1_024 * 1_024,
            fixed_reserve_bytes: config.storage.disk_reserve_bytes,
            reserve_percent: config.storage.disk_reserve_percent,
            database_max_bytes: config.storage.database_max_bytes,
            backup_max_bytes: config.storage.backup_max_bytes,
            integrity_checkpoint_manifests: config.storage.integrity_checkpoint_manifests,
        },
    })?)
}

/// Makes a backup as the running relay does, and stops the relay.
pub(crate) fn back_up(config_file: &Path, created_at: u64) -> TestResult<PathBuf> {
    let config = config(config_file)?;
    let owner = run_database(config_file)?;
    let directory = &config.storage.backup_dir;
    let name = format!("{created_at}.backup");
    owner
        .port()
        .try_backup(
            BackupDestination::new(directory, &name)?,
            SecretSet::load(&config)?.backup_signing(),
            created_at,
            [5; 16],
        )?
        .wait()?;
    owner.shutdown()?;
    Ok(directory.join(name))
}

/// The message of a command that has to fail before it writes anything.
pub(crate) fn refusal<T>(result: Result<T, OfflineError>) -> TestResult<String> {
    match result {
        Ok(_) => Err("the command was not refused".into()),
        Err(error) if error.outcome() == Outcome::NothingWritten => Ok(error.to_string()),
        Err(error) => Err(format!("{:?}: {error}", error.outcome()).into()),
    }
}
