//! How many files this process may open.

use agenc_relay_config::Config;
use rustix::process::{Resource, Rlimit, getrlimit, setrlimit};

use super::DaemonError;

/// What the relay opens besides the connections of its listeners: the database, the log, and the
/// links to other relays.
const OTHER_FILES: u64 = 1_024;

/// Lets this process open as many files as it may at most, and requires that this is enough for
/// all connections that the listeners accept.
///
/// Every connection is an open file. With none left the database could not be written any more and
/// the relay would have to stop, so strangers must not be able to use them up. The limit that a
/// process starts with is usually 1,024.
pub(super) fn allow_open_files(config: &Config) -> Result<(), DaemonError> {
    let needed = config
        .listeners
        .iter()
        .filter(|listener| listener.enabled)
        .fold(OTHER_FILES, |files, listener| {
            files.saturating_add(listener.max_connections)
        });
    let Rlimit { maximum, .. } = getrlimit(Resource::Nofile);
    let raised = Rlimit {
        current: maximum,
        maximum,
    };
    // A process may always do this. What counts is the limit afterwards.
    let _outcome = setrlimit(Resource::Nofile, raised);
    match getrlimit(Resource::Nofile).current {
        Some(allowed) if allowed < needed => Err(DaemonError::OpenFiles { allowed, needed }),
        _ => Ok(()),
    }
}
