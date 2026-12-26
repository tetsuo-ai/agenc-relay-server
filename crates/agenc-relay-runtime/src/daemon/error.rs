//! Why the daemon did not start, or stopped.

use std::error::Error;
use std::fmt;
use std::path::PathBuf;

use agenc_relay_config::{ConfigError, ConfigReport};
use agenc_relay_crypto::CryptoError;
use agenc_relay_storage::{StorageError, TableId};
use agenc_relay_transport::TlsConfigError;

use crate::RuntimeError;
use crate::federation::coordinator::CoordinatorRestoreRefusal;
use crate::federation::edge::{EdgeRestoreCause, EdgeRestoreRefusal, EdgeRestoreStep};
use crate::listener::ListenerError;
use crate::state_core::StateCoreExit;
use crate::supervisor::{Part, ShutdownProblem};

/// Why the daemon did not start, or stopped. The text is one line for the operator and holds no
/// secret.
pub enum DaemonError {
    /// The configuration or a secret file is wrong.
    Configuration(ConfigReport),
    /// The operating system does not let the relay forbid copies of its memory.
    CoreDumps,
    /// The configuration requires locked memory, and the operating system limits it.
    UnlockedMemory,
    /// The listeners accept more connections than this process may open files.
    OpenFiles {
        /// How many files the process may open.
        allowed: u64,
        /// How many it may need.
        needed: u64,
    },
    /// The memory has too little room for the messages that the channels keep.
    HistoryMemory,
    /// A file that the configuration names cannot be used.
    File(PathBuf, ConfigError),
    /// The configuration names no file for a key that this node needs.
    MissingKey(&'static str),
    /// An edge that knows no coordinator.
    NoCoordinator,
    /// The operating system gave no random bytes, or a key could not be derived.
    Cryptography(CryptoError),
    /// The TLS files of the named endpoint cannot be used.
    Tls(String, TlsConfigError),
    /// The storage did not open or did not close.
    Storage(StorageError),
    /// A clock before 1970, or something else that the relay cannot work with.
    Runtime(RuntimeError),
    /// A listener did not open. The error names the address and what the operating system says.
    Listener(ListenerError),
    /// The threads of the relay could not be started.
    RuntimeStart,
    /// This part of the relay ended, although nobody had told it to.
    Ended(Part),
    /// The trust manifest does not allow the signing key of this setting to sign today.
    UntrustedSigner(&'static str, PathBuf),
    /// The administration could not go on.
    Administration(RuntimeError),
    /// The state owner stopped on its own.
    StateCore(StateCoreExit),
    /// The relay did not stop in order. Each phase waits for something else, so the phase tells the
    /// operator where to look.
    Shutdown(ShutdownProblem),
    /// A part of the start refused the state that the storage holds.
    Reconstruction(ReconstructionSurface, RuntimeError),
}

/// What a start read from the database when it could not go on.
///
/// "Storage state is stale or inconsistent" alone would tell nobody where to look.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReconstructionSurface {
    /// Reading accounts, channels, sessions and the logins.
    DurableState,
    /// Restoring what an edge knows of its coordinator, with the step and the cause.
    EdgeFederation(EdgeRestoreStep, EdgeRestoreCause),
    /// Restoring what a coordinator knows of its edges, with the table that was read.
    CoordinatorFederation(TableId),
    /// Loading the message history.
    History,
    /// Checking the audit log.
    AuditLog,
}

impl fmt::Display for ReconstructionSurface {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DurableState => formatter.write_str("the accounts, channels and sessions"),
            Self::EdgeFederation(step, EdgeRestoreCause::Unclassified) => {
                write!(formatter, "the copy of an edge, at {}", step.label())
            }
            Self::EdgeFederation(step, cause) => {
                write!(
                    formatter,
                    "the copy of an edge, at {} ({cause})",
                    step.label()
                )
            }
            Self::CoordinatorFederation(table) => write!(formatter, "the table {}", table.name()),
            Self::History => formatter.write_str("the message history"),
            Self::AuditLog => formatter.write_str("the audit log"),
        }
    }
}

impl fmt::Display for DaemonError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Configuration(report) => fmt::Display::fmt(report, formatter),
            Self::CoreDumps => formatter.write_str(
                "the operating system does not let the relay switch off core dumps, which would \
                 hold its keys",
            ),
            Self::UnlockedMemory => formatter.write_str(
                "server.require_locked_secrets: the operating system limits the memory that this \
                 process may lock; allow it without a limit (LimitMEMLOCK=infinity of the service)",
            ),
            Self::OpenFiles { allowed, needed } => write!(
                formatter,
                "the relay may need {needed} open files, one for every connection, and this \
                 process may open {allowed}; lower max_connections of the listeners, or allow \
                 more files (LimitNOFILE of the service)"
            ),
            Self::HistoryMemory => formatter.write_str(
                "server.memory_budget_bytes: the messages that the channels keep need more memory; \
                 raise it",
            ),
            Self::File(path, error) => write!(formatter, "cannot use {}: {error}", path.display()),
            Self::MissingKey(key) => write!(formatter, "the configuration does not set {key}"),
            Self::NoCoordinator => formatter.write_str(
                "this edge has no coordinator: name it in [[federation.peer]] and set federation.enabled = true",
            ),
            Self::Cryptography(error) => {
                write!(formatter, "the cryptography did not start: {error}")
            }
            Self::Tls(endpoint, error) => write!(
                formatter,
                "the TLS files of \"{endpoint}\" cannot be used: {error}"
            ),
            Self::Storage(error) => write!(formatter, "the storage has failed: {error}"),
            Self::Runtime(error) => write!(formatter, "the relay cannot start: {error}"),
            Self::Listener(error) => write!(formatter, "the listeners did not open: {error}"),
            Self::RuntimeStart => {
                formatter.write_str("the operating system did not start the threads of the relay")
            }
            Self::Ended(part) => {
                write!(formatter, "a part of the relay has ended by itself: {part}")
            }
            Self::UntrustedSigner(setting, manifest) => write!(
                formatter,
                "{setting}: {} does not allow this key to sign today; add a [[key]] with the \
                 public key that arcd identity --key-file prints",
                manifest.display()
            ),
            Self::Administration(error) => write!(formatter, "the administration stopped: {error}"),
            Self::StateCore(exit) => write!(formatter, "the state owner stopped: {exit}"),
            Self::Shutdown(ShutdownProblem::TookTooLong(phase)) => write!(
                formatter,
                "the relay did not stop in time: {}_seconds in [server] were not enough",
                phase.label(),
            ),
            Self::Shutdown(ShutdownProblem::Failed(phase, part)) => write!(
                formatter,
                "the relay did not stop in order: {part} failed in the phase {}",
                phase.label(),
            ),
            Self::Reconstruction(surface, error) => write!(
                formatter,
                "the relay cannot use what its database holds: {surface}: {error}",
            ),
        }
    }
}

impl fmt::Debug for DaemonError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, formatter)
    }
}

impl Error for DaemonError {}

impl From<ConfigReport> for DaemonError {
    fn from(report: ConfigReport) -> Self {
        Self::Configuration(report)
    }
}

impl From<CryptoError> for DaemonError {
    fn from(error: CryptoError) -> Self {
        Self::Cryptography(error)
    }
}

impl From<StorageError> for DaemonError {
    fn from(error: StorageError) -> Self {
        match error {
            // The database has nothing to do with it, so the operator hears the same as for every
            // other thread.
            StorageError::NoThread => Self::RuntimeStart,
            error => Self::Storage(error),
        }
    }
}

impl From<RuntimeError> for DaemonError {
    fn from(error: RuntimeError) -> Self {
        Self::Runtime(error)
    }
}

impl From<ListenerError> for DaemonError {
    fn from(error: ListenerError) -> Self {
        Self::Listener(error)
    }
}

impl From<CoordinatorRestoreRefusal> for DaemonError {
    fn from(refusal: CoordinatorRestoreRefusal) -> Self {
        Self::Reconstruction(
            ReconstructionSurface::CoordinatorFederation(refusal.table),
            refusal.error,
        )
    }
}

impl From<EdgeRestoreRefusal> for DaemonError {
    fn from(refusal: EdgeRestoreRefusal) -> Self {
        Self::Reconstruction(
            ReconstructionSurface::EdgeFederation(refusal.step, refusal.cause),
            refusal.error,
        )
    }
}
