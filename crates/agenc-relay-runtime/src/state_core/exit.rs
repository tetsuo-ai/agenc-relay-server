//! Why the state owner has ended.

use std::fmt;

/// Why the state owner stopped.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StateCoreExit {
    /// Its token was cancelled.
    Cancelled,
    /// Nobody can send it anything any more.
    InboxClosed,
    /// It was asked to stop, and has done so.
    Stopped,
    /// Nobody can tell whether the last change is stored. The next start finds out.
    Indeterminate(IndeterminateCause),
    /// A fault in the program: the memory may not fit the database any more. The next start reads
    /// everything back.
    Corrupt(CorruptionCause),
}

impl StateCoreExit {
    /// Whether the state owner has ended because it was told to.
    #[must_use]
    pub const fn is_in_order(self) -> bool {
        matches!(self, Self::Cancelled | Self::Stopped)
    }
}

impl fmt::Display for StateCoreExit {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Cancelled | Self::Stopped => formatter.write_str("it was told to"),
            Self::InboxClosed => formatter.write_str("nobody can send it anything any more"),
            Self::Indeterminate(cause) => write!(
                formatter,
                "the last change is perhaps not stored: {}",
                cause.label()
            ),
            Self::Corrupt(cause) => write!(
                formatter,
                "a fault in the program, please report it: {}",
                cause.label()
            ),
        }
    }
}

/// Why nobody can tell whether a change is stored.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IndeterminateCause {
    /// The storage cannot tell either.
    StorageIndeterminate,
    /// The storage has answered about another change than the one that it has.
    TransactionMismatch,
    /// The storage has answered although it had nothing to store.
    UnexpectedCompletion,
    /// The storage has ended without an answer.
    CompletionChannelClosed,
}

impl IndeterminateCause {
    const fn label(self) -> &'static str {
        match self {
            Self::StorageIndeterminate => "the disk has failed",
            Self::TransactionMismatch => "the storage has answered about another change",
            Self::UnexpectedCompletion => "the storage has answered without being asked",
            Self::CompletionChannelClosed => "the storage has ended without an answer",
        }
    }
}

/// Why the state owner cannot go on with what it has in memory.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CorruptionCause {
    /// A change was stored, but does not fit what is in memory.
    ApplyFailed,
    /// The rows of a change could not be written, and no limit of the storage was the reason.
    ProjectionFailed,
    /// A connection has ended that the state owner does not know.
    ConnectionStateFailed,
}

impl CorruptionCause {
    const fn label(self) -> &'static str {
        match self {
            Self::ApplyFailed => "a stored change does not fit the memory",
            Self::ProjectionFailed => "a change cannot be written for the storage",
            Self::ConnectionStateFailed => "an unknown connection has ended",
        }
    }
}
