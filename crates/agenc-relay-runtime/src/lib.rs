#![forbid(unsafe_code)]

//! The relay as a process: its connections, its state, its links to other relays, its operators and
//! its log. `docs/architecture.md` describes how the parts work together.

mod accounts;
mod admin;
pub mod admission;
pub mod bridge;
pub mod budget;
pub mod cancel;
pub mod channels;
mod client_render;
pub mod clock;
mod command_convert;
pub mod connection;
mod conversations;
pub mod daemon;
mod error;
pub mod federation;
mod history_render;
pub mod listener;
mod mutation_render;
pub mod observe;
pub mod offline;
pub mod purpose;
mod query_pages;
mod query_render;
pub mod registration;
mod rosters;
pub mod runtime_config;
mod settings_render;
pub mod state_core;
pub mod supervisor;
mod sync;
#[cfg(test)]
pub(crate) mod test_support;
pub mod tls;
mod wss;

pub use error::RuntimeError;

use agenc_relay_storage::{RecoveredStorageState, StorageError, StorageOwner, TableId};

/// What the storage tells when it has been opened and has the state of a relay.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StateCoreSeed {
    storage: RecoveredStorageState,
}

impl StateCoreSeed {
    /// Refuses a database that was never filled, or whose restore is not finished.
    pub fn from_storage(owner: &StorageOwner) -> Result<Self, StorageError> {
        let storage = *owner.recovered_state();
        if storage.table_record_count(TableId::KeyCheck) != 1
            || storage.table_record_count(TableId::StateMeta) != 1
            || storage.table_record_count(TableId::LoginIndexKeyState) != 1
            || storage.table_record_count(TableId::StorageConstruction) != 0
        {
            return Err(StorageError::StaleState);
        }
        Ok(Self { storage })
    }

    /// Everything that the storage tells.
    #[must_use]
    pub const fn storage(&self) -> &RecoveredStorageState {
        &self.storage
    }
}
