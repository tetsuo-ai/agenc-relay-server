//! The commands for a stopped relay: making a new one, checking it, saying who it is, inviting
//! people and restoring a backup.
//!
//! Nothing here starts a runtime, opens a socket or talks to another machine.

mod check;
mod database;
mod directory;
mod document;
mod error;
mod files;
mod identity;
mod init;
mod keys;
mod onboarding;
mod restore;
mod staging;
mod targets;
#[cfg(test)]
pub(crate) mod test_places;
mod trust;

pub use crate::daemon::login_index::{
    LoginIndexRotationError, LoginIndexRotationReceipt, execute_login_index_finish,
    execute_login_index_start,
};
pub use check::{CheckedRelay, check_relay, refuse_root};
pub(crate) use database::describe_storage_error;
pub(crate) use error::report_lines;
pub use error::{OfflineError, Outcome, describe_daemon_error, describe_report};
pub use identity::{RelayDescription, describe_key_file, describe_relay};
pub use init::{InitRequest, InitRole, PublicEndpoint, initialize_node};
pub use onboarding::{MAX_INVITATION_LIFETIME, create_invitation, render_onboarding};
pub use restore::{RestoreRequest, restore_backup};
