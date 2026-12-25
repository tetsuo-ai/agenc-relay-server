//! Why a command for a stopped relay failed.

use std::error::Error;
use std::fmt;
use std::io;
use std::path::Path;

use agenc_relay_config::{ConfigError, ConfigIssue, ConfigReport, FileFault};
use agenc_relay_storage::StorageError;
use rustix::process::geteuid;

use super::database::describe_storage_error;
use crate::RuntimeError;
use crate::daemon::{DaemonError, ReconstructionSurface};

/// What a failed command left behind.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Outcome {
    /// Nothing.
    NothingWritten,
    /// A part of what the command makes. The text says what to do about it.
    Incomplete,
}

/// Why a command for a stopped relay failed.
///
/// The text names the option, the file or the value that is wrong and says what to do. It holds no
/// secret and nothing that a file contains.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OfflineError {
    outcome: Outcome,
    text: String,
}

impl OfflineError {
    pub(super) fn new(outcome: Outcome, text: impl Into<String>) -> Self {
        Self {
            outcome,
            text: text.into(),
        }
    }

    /// The command was refused, or nothing remains of what it has written.
    pub(super) fn refused(text: impl Into<String>) -> Self {
        Self::new(Outcome::NothingWritten, text)
    }

    /// The operating system refused something.
    pub(super) fn file(action: &str, path: &Path, error: &io::Error) -> Self {
        Self::refused(format!("cannot {action} {}: {error}", path.display()))
    }

    pub(super) fn no_entropy() -> Self {
        Self::refused("the operating system gave no random bytes")
    }

    /// The configuration file, or a file that it names, cannot be used.
    pub(super) fn configuration(path: &Path, report: &ConfigReport) -> Self {
        Self::refused(describe_report(path, report))
    }

    /// The relay would not start with this configuration file.
    pub(super) fn daemon(path: &Path, error: &DaemonError) -> Self {
        Self::refused(describe_daemon_error(path, error))
    }

    /// What the command left behind.
    #[must_use]
    pub const fn outcome(&self) -> Outcome {
        self.outcome
    }
}

impl fmt::Display for OfflineError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.text)
    }
}

impl Error for OfflineError {}

/// Says why the relay does not start, or stopped, with a configuration file.
#[must_use]
pub fn describe_daemon_error(config_file: &Path, error: &DaemonError) -> String {
    match error {
        DaemonError::Configuration(report) => describe_report(config_file, report),
        DaemonError::Storage(error)
        | DaemonError::Reconstruction(
            ReconstructionSurface::DurableState,
            RuntimeError::Storage(error @ StorageError::InvalidEncoding),
        ) => format!(
            "cannot use the database of the relay with {}: {}",
            config_file.display(),
            describe_storage_error(*error)
        ),
        DaemonError::Reconstruction(
            ReconstructionSurface::AuditLog,
            RuntimeError::Storage(StorageError::StaleState),
        ) => format!(
            "the audit log in the database does not verify; the file that {} names in \
             moderation.audit_trust_manifest_file has to keep a [[key]] for every key that signed \
             a part of it",
            config_file.display()
        ),
        other => other.to_string(),
    }
}

/// The mistakes in a configuration, one line for each.
pub(crate) fn report_lines(report: &ConfigReport) -> Vec<String> {
    let mistakes = report.issues().iter().map(|issue| {
        let key = issue.key.to_string();
        if key.is_empty() {
            issue.error.to_string()
        } else {
            format!("{key}: {}", issue.error)
        }
    });
    let more = report.is_truncated().then(|| "and more".to_owned());
    mistakes.chain(more).collect()
}

/// Says what is wrong with a configuration file, one line for every key.
#[must_use]
pub fn describe_report(config_file: &Path, report: &ConfigReport) -> String {
    let mut lines = vec![format!("cannot use {}:", config_file.display())];
    lines.extend(
        report_lines(report)
            .into_iter()
            .map(|line| format!("  {line}")),
    );
    let is_foreign =
        |issue: &ConfigIssue| issue.error == ConfigError::File(FileFault::ForeignOwner);
    if geteuid().is_root() && report.issues().iter().any(is_foreign) {
        lines.push("name the account of the relay with --service-user".to_owned());
    }
    lines.join("\n")
}
