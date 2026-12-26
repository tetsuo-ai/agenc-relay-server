//! What operators do with a running relay.
//!
//! Operators connect to a listener of their own, log in with a signature and sign every command.
//! `agenc-relay-admin` defines the lines and checks them, and this module carries the commands
//! out. One [`AdminOwner`] serves all operators, one command after the other, and records what it
//! does in the audit log. Every connection is a task of its listener that carries lines to the
//! owner and answers back.
//!
//! When the relay stops, it gives up the command that is running. If the command was an action
//! outside the database, the log announces it without saying how it went. The next start finds out
//! and completes the log. If the database takes no events, because the disk is full, the outcome of
//! an action waits and is stored before anything else.

mod audit;
mod backup;
mod commands;
mod connection;
mod lifecycle;
mod owner;
mod show;

use agenc_relay_storage::StorageError;

pub(crate) use audit::{AuditAuthority, check_stored_log};
pub(crate) use backup::AdminBackups;
pub(crate) use connection::{
    AdminConnectionStart, AdminInbox, AdminTransportPort, admin_transport_channel,
    run_admin_connection,
};
pub(crate) use lifecycle::{
    AdminLifecycleControl, AdminProcessAction, AdminProcessInbox, admin_lifecycle_channel,
    admin_process_channel,
};
pub(crate) use owner::{AdminOwner, AdminServices};

use crate::RuntimeError;

/// Runs work that waits for the disk on a thread for such work.
async fn blocking<T: Send + 'static>(
    work: impl FnOnce() -> Result<T, RuntimeError> + Send + 'static,
) -> Result<T, RuntimeError> {
    tokio::task::spawn_blocking(work)
        .await
        .unwrap_or(Err(RuntimeError::Cancelled))
}

/// Whether the storage only had too much to do.
const fn is_busy(error: RuntimeError) -> bool {
    matches!(
        error,
        RuntimeError::Storage(StorageError::QueueFull | StorageError::AllocationFailed)
    )
}

#[cfg(test)]
mod tests;
