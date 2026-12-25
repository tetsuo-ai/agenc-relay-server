//! Closed, public-safe domain failures.

use std::error::Error;
use std::fmt;

use agenc_relay_types::ValidationError;

/// A closed domain rejection that carries no peer-controlled text.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DomainError {
    /// A bounded value failed construction.
    InvalidArgument,
    /// A command included duplicate canonical targets.
    DuplicateTarget,
    /// The referenced session, user, account, or channel does not exist.
    NotFound,
    /// A secret target is unavailable to this principal.
    SecretUnavailable,
    /// The current principal is not allowed to perform the operation.
    Forbidden,
    /// The operation requires an authenticated account.
    RegistrationRequired,
    /// The named session or session generation is not the current one.
    StaleGeneration,
    /// The caller or plan no longer matches the current revision.
    StaleRevision,
    /// A resource or protocol collection reached its fixed limit.
    LimitExceeded,
    /// Required rate or resource credit is unavailable.
    ServerBusy,
    /// Current protocol state does not admit this transition.
    BadState,
    /// A message attempted to carry an unsafe CTCP DCC command.
    UnsafeCtcp,
    /// The relay does not know a requested mode.
    UnknownMode,
    /// A mode that is always on cannot be removed.
    PermanentMode,
    /// A mask is malformed or does not belong in the list.
    InvalidMask,
    /// A role to remove is not the member's highest role.
    RoleNotHeld,
    /// A matching ban keeps the requester out of the channel.
    Banned,
    /// The channel admits only invited users.
    InviteOnly,
    /// The channel key is absent or wrong.
    WrongKey,
    /// The channel has reached its member limit.
    ChannelFull,
    /// The requester has reached its channel limit.
    TooManyChannels,
    /// The account has as many contacts as it can have.
    TooManyContacts,
    /// The account has reserved as many nicknames as it can.
    TooManyNicknames,
    /// An encrypted channel has the name. The base chat has no such channel.
    EncryptedChannel,
    /// A required UTC input was unavailable or untrusted.
    WallClockUnavailable,
    /// Explicit external inputs did not match the plan request.
    ExternalInputMismatch,
    /// Checked revision, sequence, or accounting arithmetic overflowed.
    Overflow,
    /// A bounded allocation could not be admitted.
    AllocationFailed,
    /// An internal state invariant is inconsistent.
    InvariantViolation,
}

impl From<ValidationError> for DomainError {
    fn from(error: ValidationError) -> Self {
        match error {
            ValidationError::AllocationFailed => Self::AllocationFailed,
            ValidationError::Overflow | ValidationError::Underflow => Self::Overflow,
            _ => Self::InvalidArgument,
        }
    }
}

impl fmt::Display for DomainError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::InvalidArgument => "invalid argument",
            Self::DuplicateTarget => "duplicate target",
            Self::NotFound => "target not found",
            Self::SecretUnavailable => "channel is unavailable",
            Self::Forbidden => "operation is not authorized",
            Self::RegistrationRequired => "account registration is required",
            Self::StaleGeneration => "session generation is stale",
            Self::StaleRevision => "state revision is stale",
            Self::LimitExceeded => "protocol limit exceeded",
            Self::ServerBusy => "resource admission failed",
            Self::BadState => "operation is not valid in the current state",
            Self::UnsafeCtcp => "unsafe CTCP command refused",
            Self::UnknownMode => "mode is unknown",
            Self::PermanentMode => "mode cannot be removed",
            Self::InvalidMask => "mask is malformed or does not belong in the list",
            Self::RoleNotHeld => "role is not the member's highest role",
            Self::Banned => "requester is banned from the channel",
            Self::InviteOnly => "channel admits only invited users",
            Self::WrongKey => "channel key is absent or wrong",
            Self::ChannelFull => "channel member limit reached",
            Self::TooManyChannels => "requester channel limit reached",
            Self::TooManyContacts => "account contact limit reached",
            Self::TooManyNicknames => "account nickname limit reached",
            Self::EncryptedChannel => "an encrypted channel has the name",
            Self::WallClockUnavailable => "wall clock is unavailable",
            Self::ExternalInputMismatch => "external input does not match the request",
            Self::Overflow => "checked domain arithmetic overflowed",
            Self::AllocationFailed => "bounded allocation failed",
            Self::InvariantViolation => "domain invariant violation",
        };
        formatter.write_str(message)
    }
}

impl Error for DomainError {}
