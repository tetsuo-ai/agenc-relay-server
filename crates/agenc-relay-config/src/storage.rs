//! The `[storage]` table.

use std::path::PathBuf;

use toml::Table;

use crate::bounds::{
    BACKUP_MAX_BYTES, DATABASE_MAX_BYTES, DISK_RESERVE_BYTES, DISK_RESERVE_PERCENT,
    INTEGRITY_CHECKPOINT_MANIFESTS,
};
use crate::document::{check_keys, optional_unsigned};
use crate::error::{ConfigError, IssueSink, SchemaKey};
use crate::paths::{PathResolver, optional_path, path};

pub(crate) const STORAGE_KEYS: &[&str] = &[
    "backup_dir",
    "backup_max_bytes",
    "backup_signing_private_key_file",
    "backup_trust_manifest_file",
    "database_max_bytes",
    "disk_reserve_bytes",
    "disk_reserve_percent",
    "integrity_checkpoint_manifests",
    "login_index_key_file",
    "login_index_previous_key_file",
    "master_key_file",
    "rollback_guard_key_file",
    "state_dir",
];

/// The table `[storage]`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StorageConfig {
    /// The directory of the database.
    pub state_dir: PathBuf,
    /// File with the 32-byte key that encrypts the database and the backups.
    pub master_key_file: PathBuf,
    /// File with the 32-byte key that shows if the database is an old copy.
    pub rollback_guard_key_file: PathBuf,
    /// File with the 32-byte key under which logins are stored.
    pub login_index_key_file: PathBuf,
    /// File with the key before it, only while that is replaced.
    pub login_index_previous_key_file: Option<PathBuf>,
    /// The directory for backups.
    pub backup_dir: PathBuf,
    /// File with the 64-byte key that signs backups.
    pub backup_signing_private_key_file: PathBuf,
    /// The public keys that may have signed a backup.
    pub backup_trust_manifest_file: PathBuf,
    /// Most bytes that the database may hold.
    pub database_max_bytes: u64,
    /// The largest backup.
    pub backup_max_bytes: u64,
    /// So many bytes of the file system stay free.
    pub disk_reserve_bytes: u64,
    /// So many hundredths of it stay free, if that is more.
    pub disk_reserve_percent: u8,
    /// After so many changes the relay checks the whole database.
    pub integrity_checkpoint_manifests: u64,
}

const TABLE: &str = "storage";

pub(crate) fn parse(
    table: &Table,
    resolver: &PathResolver,
    sink: &mut IssueSink,
) -> Option<StorageConfig> {
    let key = |field| SchemaKey::new(TABLE, field);
    sink.field(key(""), check_keys(table, STORAGE_KEYS))?;
    let paths = parse_paths(table, resolver, sink);
    let database_max_bytes = bounded(table, "database_max_bytes", DATABASE_MAX_BYTES, sink);
    let backup_max_bytes = bounded(table, "backup_max_bytes", BACKUP_MAX_BYTES, sink);
    let disk_reserve_bytes = bounded(table, "disk_reserve_bytes", DISK_RESERVE_BYTES, sink);
    let disk_reserve_percent = bounded(table, "disk_reserve_percent", DISK_RESERVE_PERCENT, sink)
        .and_then(|value| sink.field(key("disk_reserve_percent"), u8_value(value)));
    let integrity_checkpoint_manifests = bounded(
        table,
        "integrity_checkpoint_manifests",
        INTEGRITY_CHECKPOINT_MANIFESTS,
        sink,
    );
    let paths = paths?;
    Some(StorageConfig {
        state_dir: paths.state_dir,
        master_key_file: paths.master_key_file,
        rollback_guard_key_file: paths.rollback_guard_key_file,
        login_index_key_file: paths.login_index_key_file,
        login_index_previous_key_file: paths.login_index_previous_key_file,
        backup_dir: paths.backup_dir,
        backup_signing_private_key_file: paths.backup_signing_private_key_file,
        backup_trust_manifest_file: paths.backup_trust_manifest_file,
        database_max_bytes: database_max_bytes?,
        backup_max_bytes: backup_max_bytes?,
        disk_reserve_bytes: disk_reserve_bytes?,
        disk_reserve_percent: disk_reserve_percent?,
        integrity_checkpoint_manifests: integrity_checkpoint_manifests?,
    })
}

fn u8_value(value: u64) -> Result<u8, ConfigError> {
    u8::try_from(value).map_err(|_| ConfigError::InvalidValue)
}

struct StoragePaths {
    state_dir: PathBuf,
    master_key_file: PathBuf,
    rollback_guard_key_file: PathBuf,
    login_index_key_file: PathBuf,
    login_index_previous_key_file: Option<PathBuf>,
    backup_dir: PathBuf,
    backup_signing_private_key_file: PathBuf,
    backup_trust_manifest_file: PathBuf,
}

fn parse_paths(
    table: &Table,
    resolver: &PathResolver,
    sink: &mut IssueSink,
) -> Option<StoragePaths> {
    let mut required = |field: &'static str| {
        sink.field(SchemaKey::new(TABLE, field), path(table, field, resolver))
    };
    let state_dir = required("state_dir");
    let master_key_file = required("master_key_file");
    let rollback_guard_key_file = required("rollback_guard_key_file");
    let login_index_key_file = required("login_index_key_file");
    let backup_dir = required("backup_dir");
    let backup_signing_private_key_file = required("backup_signing_private_key_file");
    let backup_trust_manifest_file = required("backup_trust_manifest_file");
    let login_index_previous_key_file = sink.field(
        SchemaKey::new(TABLE, "login_index_previous_key_file"),
        optional_path(table, "login_index_previous_key_file", resolver),
    );
    Some(StoragePaths {
        state_dir: state_dir?,
        master_key_file: master_key_file?,
        rollback_guard_key_file: rollback_guard_key_file?,
        login_index_key_file: login_index_key_file?,
        login_index_previous_key_file: login_index_previous_key_file?,
        backup_dir: backup_dir?,
        backup_signing_private_key_file: backup_signing_private_key_file?,
        backup_trust_manifest_file: backup_trust_manifest_file?,
    })
}

fn bounded(
    table: &Table,
    field: &'static str,
    bound: crate::scalar::Bound,
    sink: &mut IssueSink,
) -> Option<u64> {
    sink.field(
        SchemaKey::new(TABLE, field),
        optional_unsigned(table, field).and_then(|value| bound.resolve(value)),
    )
}
