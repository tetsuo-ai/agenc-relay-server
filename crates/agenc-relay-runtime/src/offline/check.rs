//! Reading the configuration of a stopped relay, and `arcd check-config`.

use std::path::Path;

use agenc_relay_config::{
    Config, SecretSet, SystemHostReader, ValidationDepth, check_ports, load_config,
};
use rustix::process::geteuid;

use super::OfflineError;
use super::database::inspect_database;
use crate::daemon::{check_audit_log, check_configuration, check_conversations, check_history};

/// A stopped relay that would start.
pub struct CheckedRelay {
    /// Its configuration.
    pub config: Config,
    /// Whether the start has to repair the database, because the relay or a command was interrupted
    /// while it used it. Then nothing in the database was checked.
    pub needs_repair: bool,
}

/// Checks the configuration, the files that it names and the database, as a start does. Nothing
/// is changed.
pub fn check_relay(config_file: &Path) -> Result<CheckedRelay, OfflineError> {
    let config = load(config_file, ValidationDepth::Host)?;
    let secrets = load_secrets(config_file, &config)?;
    check_ports(&config, &SystemHostReader)
        .map_err(|report| OfflineError::configuration(config_file, &report))?;
    check_configuration(&config, &secrets)
        .map_err(|error| OfflineError::daemon(config_file, &error))?;
    let database = inspect_database(&config, &secrets)?;
    let needs_repair = database.is_none();
    if let Some(database) = database {
        check_history(&config, &database)
            .map_err(|error| OfflineError::daemon(config_file, &error))?;
        check_conversations(&database)
            .map_err(|error| OfflineError::daemon(config_file, &error))?;
        check_audit_log(&config, &secrets, database)
            .map_err(|error| OfflineError::daemon(config_file, &error))?;
    }
    Ok(CheckedRelay {
        config,
        needs_repair,
    })
}

/// Refuses root for a command that writes into the state directory. The relay runs under another
/// account, which could not open the new files.
pub fn refuse_root() -> Result<(), OfflineError> {
    if !geteuid().is_root() {
        return Ok(());
    }
    Err(OfflineError::refused(
        "run this command as the account of the relay, for example with runuser -u arcd -- arcd ...: \
         the relay could not open files that belong to root",
    ))
}

pub(super) fn load(config_file: &Path, depth: ValidationDepth) -> Result<Config, OfflineError> {
    load_config(config_file, depth)
        .map_err(|report| OfflineError::configuration(config_file, &report))
}

pub(super) fn load_secrets(config_file: &Path, config: &Config) -> Result<SecretSet, OfflineError> {
    SecretSet::load(config).map_err(|report| OfflineError::configuration(config_file, &report))
}
