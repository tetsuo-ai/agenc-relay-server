//! What can go wrong inside of the relay.

use std::error::Error;
use std::fmt;

use agenc_relay_storage::StorageError;

/// What went wrong inside of the relay.
///
/// Every text is fixed, so none can hold an address, a name or a secret.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RuntimeError {
    /// A size, a count or a time does not fit its type.
    Overflow,
    /// There would be more of something than its limit allows.
    LimitExceeded,
    /// A value is not one that its type may have.
    InvalidValue,
    /// A command of a client is well-formed, but refused before the state is looked at.
    CommandRefused(agenc_relay_domain::DomainError),
    /// The memory budget has no room left.
    MemoryExhausted,
    /// The work was given up before it was done.
    Cancelled,
    /// The storage has refused or failed.
    Storage(StorageError),
}

impl fmt::Display for RuntimeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Overflow => formatter.write_str("a number is too large"),
            Self::LimitExceeded => formatter.write_str("a limit is exceeded"),
            Self::InvalidValue => formatter.write_str("a value is not allowed"),
            Self::CommandRefused(_) => formatter.write_str("the command was refused"),
            Self::MemoryExhausted => formatter.write_str("the memory budget is used up"),
            Self::Cancelled => formatter.write_str("the work was given up"),
            Self::Storage(error) => fmt::Display::fmt(error, formatter),
        }
    }
}

impl Error for RuntimeError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Storage(error) => Some(error),
            _ => None,
        }
    }
}

impl From<StorageError> for RuntimeError {
    fn from(error: StorageError) -> Self {
        Self::Storage(error)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALL: [RuntimeError; 7] = [
        RuntimeError::Overflow,
        RuntimeError::LimitExceeded,
        RuntimeError::InvalidValue,
        RuntimeError::CommandRefused(agenc_relay_domain::DomainError::Forbidden),
        RuntimeError::MemoryExhausted,
        RuntimeError::Cancelled,
        RuntimeError::Storage(StorageError::Unavailable),
    ];

    #[test]
    fn every_variant_renders_a_fixed_ascii_message_and_only_storage_has_a_source() {
        for error in ALL {
            let text = error.to_string();
            assert!(!text.is_empty());
            assert!(text.is_ascii());
            assert_eq!(
                error.source().is_some(),
                matches!(error, RuntimeError::Storage(_))
            );
        }
        assert_eq!(
            RuntimeError::from(StorageError::QueueFull),
            RuntimeError::Storage(StorageError::QueueFull)
        );
    }
}
