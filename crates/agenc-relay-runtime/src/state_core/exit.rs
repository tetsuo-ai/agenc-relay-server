//! Why the state owner has ended.

use std::fmt;

/// Why the state owner stopped.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StateCoreExit {
    /// The owning token was cancelled.
    Cancelled,
    /// Every inbox sender was dropped.
    InboxClosed,
    /// The lifecycle driver completed the ordered stop request.
    Stopped,
    /// Durable state may or may not have changed; the supervisor restarts
    /// into offline recovery.
    Indeterminate(IndeterminateCause),
    /// Applying an already committed plan failed; the process terminates
    /// and startup reconstructs authoritative state.
    Corrupt(CorruptionCause),
}

impl fmt::Display for StateCoreExit {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Cancelled => formatter.write_str("state core cancelled"),
            Self::InboxClosed => formatter.write_str("state core inbox closed"),
            Self::Stopped => formatter.write_str("state core stopped"),
            Self::Indeterminate(cause) => write!(
                formatter,
                "state core durable outcome indeterminate: {}",
                cause.label()
            ),
            Self::Corrupt(cause) => write!(
                formatter,
                "state core committed state unusable: {}",
                cause.label()
            ),
        }
    }
}

/// The exact reason a durable outcome is unknowable.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IndeterminateCause {
    /// The storage owner reported `Indeterminate`.
    StorageIndeterminate,
    /// The receipt named a different transaction than the one in flight.
    TransactionMismatch,
    /// A receipt arrived while nothing was in flight.
    UnexpectedCompletion,
    /// The completion channel closed while a batch was pending.
    CompletionChannelClosed,
}

impl IndeterminateCause {
    /// The closed label an operator sees for this cause.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::StorageIndeterminate => "storage reported an indeterminate commit",
            Self::TransactionMismatch => "a receipt named another transaction",
            Self::UnexpectedCompletion => "a receipt arrived with nothing in flight",
            Self::CompletionChannelClosed => "the completion channel closed with a batch pending",
        }
    }
}

/// The exact reason committed state could not be applied.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CorruptionCause {
    /// A plan could not be applied after the storage owner had committed it.
    ApplyFailed,
    /// A plan projection failed for a reason other than a storage ceiling.
    ProjectionFailed,
    /// A physical close named a generation StateCore had not admitted.
    ConnectionStateFailed,
}

impl CorruptionCause {
    /// The closed label an operator sees for this cause.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::ApplyFailed => "committed rows could not be applied",
            Self::ProjectionFailed => "a plan projection failed",
            Self::ConnectionStateFailed => "a physical close named an unknown connection",
        }
    }
}
