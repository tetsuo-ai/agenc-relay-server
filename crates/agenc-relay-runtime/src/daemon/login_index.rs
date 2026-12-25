//! Changes the key of the login index while the server does not run.
//!
//! The index finds an account by a keyed hash of its login, and nothing in the database holds the
//! login itself. An entry can therefore move to a new key only when its owner proves the password.
//! A rotation takes two steps: the first makes the new key current and keeps the old one for the
//! entries that it made, the second drops the old key once no entry needs it. Each step is one
//! commit together with its signed audit event.

use std::error::Error;
use std::fmt;
use std::path::Path;

use agenc_relay_admin::{
    MaintenanceAuditEvent, MaintenanceKeyState, MaintenanceOperation, MaintenanceTransition,
};
use agenc_relay_config::{Config, SecretSet, ValidationDepth, load_config};
use agenc_relay_crypto::LoginIndexKeyId;
use agenc_relay_storage::{
    CommitOutcome, CommitReceipt, LOGIN_INDEX_KEY_STATE_KEY, LoginIndexKeyState,
    LoginIndexTransitionBatch, StorageError, StorageMutationBatch, StorageMutationHead, StoredKey,
    TableId,
};
use agenc_relay_types::WallClock as _;

use super::prepare::require_coordinator;
use super::recovery::{LiveStorage, accounting_ceilings, startup_transaction_id};
use super::{DaemonError, harden_process};
use crate::RuntimeError;
use crate::clock::{SystemMonotonicClock, SystemWallClock};

#[cfg(test)]
mod tests;

/// What a finished step wrote.
pub struct LoginIndexRotationReceipt {
    /// The keys of the index, and how many entries need the old one.
    pub key_state: LoginIndexKeyState,
    /// The commit.
    pub storage: CommitReceipt,
    /// The audit event of the same commit.
    pub audit: MaintenanceAuditEvent,
}

/// Why a step did not end in order.
#[derive(Debug)]
pub enum LoginIndexRotationError {
    /// The configuration, a key or the storage cannot be used. Nothing was written.
    Refused(DaemonError),
    /// The index has two keys already. Nothing was written.
    AlreadyStarted,
    /// The index has only one key. Nothing was written.
    NotStarted,
    /// So many entries need the old key. Nothing was written.
    EntriesLeft(u64),
    /// The last command of an operator has no outcome yet. Nothing was written.
    CommandPending,
    /// The step may have been written.
    Indeterminate,
    /// The step was written, but the storage did not close in order.
    NotClosed(StorageError),
}

impl fmt::Display for LoginIndexRotationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Refused(error) => fmt::Display::fmt(error, formatter),
            Self::AlreadyStarted => {
                formatter.write_str("the login index has two keys: finish the last rotation first")
            }
            Self::NotStarted => {
                formatter.write_str("the login index has one key: there is no rotation to finish")
            }
            Self::EntriesLeft(count) => write!(
                formatter,
                "{count} entries of the login index still need the old key"
            ),
            Self::CommandPending => formatter.write_str(
                "the last command of an operator has no outcome yet: start the server once",
            ),
            Self::Indeterminate => formatter.write_str(
                "the storage failed during the commit: the change may have been written",
            ),
            Self::NotClosed(error) => write!(
                formatter,
                "the change was written, but the storage did not close: {error}"
            ),
        }
    }
}

impl Error for LoginIndexRotationError {}

impl<E> From<E> for LoginIndexRotationError
where
    DaemonError: From<E>,
{
    fn from(error: E) -> Self {
        Self::Refused(error.into())
    }
}

/// Makes the key in `new_key_file` the current one, and keeps the old key for the entries that it
/// made.
pub fn execute_login_index_start(
    config_path: &Path,
    new_key_file: &Path,
) -> Result<LoginIndexRotationReceipt, LoginIndexRotationError> {
    let config = load(config_path)?;
    let (secrets, new_key) = SecretSet::load_for_login_index_start(&config, new_key_file)?;
    let new_key = new_key.key_id(config.network.network_id);
    execute(&config, &secrets, Some(new_key))
}

/// Drops the old key.
pub fn execute_login_index_finish(
    config_path: &Path,
) -> Result<LoginIndexRotationReceipt, LoginIndexRotationError> {
    let config = load(config_path)?;
    let secrets = SecretSet::load(&config)?;
    execute(&config, &secrets, None)
}

fn load(config_path: &Path) -> Result<Config, DaemonError> {
    let config = load_config(config_path, ValidationDepth::Host)?;
    require_coordinator(&config)?;
    harden_process(&config)?;
    Ok(config)
}

fn execute(
    config: &Config,
    secrets: &SecretSet,
    new_key: Option<LoginIndexKeyId>,
) -> Result<LoginIndexRotationReceipt, LoginIndexRotationError> {
    let live = LiveStorage::open(config, secrets, SystemMonotonicClock::start())?;
    rotate_and_close(live, config, new_key)
}

fn rotate_and_close(
    live: LiveStorage,
    config: &Config,
    new_key: Option<LoginIndexKeyId>,
) -> Result<LoginIndexRotationReceipt, LoginIndexRotationError> {
    let now = SystemWallClock
        .utc_now()
        .map_err(|_| RuntimeError::InvalidValue)?;
    let result = rotate(&live, config, new_key, now.get());
    conclude(result, live.owner.shutdown())
}

/// What the command reports in the end. That the storage did not close is worth telling only about
/// a step that was written.
fn conclude(
    result: Result<LoginIndexRotationReceipt, LoginIndexRotationError>,
    closed: Result<(), StorageError>,
) -> Result<LoginIndexRotationReceipt, LoginIndexRotationError> {
    let receipt = result?;
    closed.map_err(LoginIndexRotationError::NotClosed)?;
    Ok(receipt)
}

fn rotate(
    live: &LiveStorage,
    config: &Config,
    new_key: Option<LoginIndexKeyId>,
    now: u64,
) -> Result<LoginIndexRotationReceipt, LoginIndexRotationError> {
    if live.audit.unfinished().is_some() {
        return Err(LoginIndexRotationError::CommandPending);
    }
    let logins = &live.reconstruction.account_service;
    let before = logins.login_index_key_state;
    let after = match (new_key, before.previous()) {
        (Some(new_key), None) => before.start_rotation(new_key, logins.current_login_entries)?,
        (Some(_), Some(_)) => return Err(LoginIndexRotationError::AlreadyStarted),
        (None, None) => return Err(LoginIndexRotationError::NotStarted),
        (None, Some((_, 0))) => before.finish()?,
        (None, Some((_, left))) => return Err(LoginIndexRotationError::EntriesLeft(left)),
    };
    let (batch, audit) = prepare(live, config, before, after, now)?;
    let commit = live.owner.port().try_commit(batch)?;
    match commit.wait() {
        Ok(CommitOutcome::Committed(storage)) => Ok(LoginIndexRotationReceipt {
            key_state: after,
            storage,
            audit,
        }),
        Ok(CommitOutcome::Rejected(error)) => Err(error.into()),
        Ok(CommitOutcome::Indeterminate) | Err(_) => Err(LoginIndexRotationError::Indeterminate),
    }
}

/// Puts the new state of the keys and its audit event into one batch.
fn prepare(
    live: &LiveStorage,
    config: &Config,
    before: LoginIndexKeyState,
    after: LoginIndexKeyState,
    now: u64,
) -> Result<(StorageMutationBatch, MaintenanceAuditEvent), DaemonError> {
    let operation = match after {
        LoginIndexKeyState::Transition { .. } => MaintenanceOperation::LoginIndexRotateStart,
        LoginIndexKeyState::Stable { .. } => MaintenanceOperation::LoginIndexRotateFinish,
    };
    let transition = MaintenanceTransition::new(operation, audited(before)?, audited(after)?)
        .map_err(|_| RuntimeError::InvalidValue)?;
    let counters = live.reconstruction.head;
    let (event, audit_row) =
        live.audit
            .maintenance_event(transition, counters.state_generation, now)?;
    let head = StorageMutationHead {
        transaction_id: startup_transaction_id()?,
        expected_storage_commit_sequence: counters.storage_commit_sequence,
        expected_state_generation: counters.state_generation,
        advances_state: true,
    };
    let accounting = counters.accounting(accounting_ceilings(config));
    let existing = live
        .reconstruction
        .index
        .existing(
            TableId::LoginIndexKeyState,
            &StoredKey::new(LOGIN_INDEX_KEY_STATE_KEY.to_vec())?,
        )
        .ok_or(StorageError::StaleState)?;
    let batch = match after.previous() {
        Some((_, entries)) => LoginIndexTransitionBatch::start(
            head,
            accounting,
            before,
            after.current_key_id(),
            entries,
            existing,
            audit_row,
        ),
        None => LoginIndexTransitionBatch::finalize(head, accounting, before, existing, audit_row),
    }?;
    Ok((batch, event))
}

/// The state of the keys as the audit log records it.
fn audited(state: LoginIndexKeyState) -> Result<MaintenanceKeyState, RuntimeError> {
    let (generation, key_id, entries) = match state {
        LoginIndexKeyState::Stable { .. } => (0, [0; 32], 0),
        LoginIndexKeyState::Transition {
            previous_generation,
            previous_key_id,
            previous_entry_count,
            ..
        } => (
            previous_generation,
            *previous_key_id.as_bytes(),
            previous_entry_count,
        ),
    };
    MaintenanceKeyState::new(
        state.current_generation(),
        *state.current_key_id().as_bytes(),
        generation,
        key_id,
        entries,
    )
    .map_err(|_| RuntimeError::InvalidValue)
}
