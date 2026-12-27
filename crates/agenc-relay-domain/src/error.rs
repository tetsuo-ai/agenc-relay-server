//! The reasons for which something is refused.

use std::error::Error;
use std::fmt;

use agenc_relay_types::ValidationError;

/// Why something is refused. No text from outside is in it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DomainError {
    /// A value has a wrong form or length.
    InvalidArgument,
    /// A command names somebody or something twice.
    DuplicateTarget,
    /// There is no such session, person, account or channel.
    NotFound,
    /// There is no such channel, or it is hidden from whoever asks.
    SecretUnavailable,
    /// Whoever asks may not do this.
    Forbidden,
    /// Only somebody with an account may do this.
    RegistrationRequired,
    /// The login is from before the last change of the password, or the session has ended.
    StaleGeneration,
    /// The state has changed in the meantime.
    StaleRevision,
    /// There is no room for one more.
    LimitExceeded,
    /// The relay cannot do this now.
    ServerBusy,
    /// The person, account or channel is not in a state in which this can be done.
    BadState,
    /// The message offers a direct connection (CTCP DCC).
    UnsafeCtcp,
    /// The relay does not know the mode.
    UnknownMode,
    /// The mode is always on.
    PermanentMode,
    /// The mask has a wrong form or does not belong in the list.
    InvalidMask,
    /// The role to take away is not the highest one of the member.
    RoleNotHeld,
    /// A ban keeps the person out of the channel.
    Banned,
    /// Only somebody who is invited can join.
    InviteOnly,
    /// The key of the channel is missing or wrong.
    WrongKey,
    /// The channel has as many members as it can have.
    ChannelFull,
    /// The person is in as many channels as they can be.
    TooManyChannels,
    /// The account has as many contacts as it can have.
    TooManyContacts,
    /// The account has reserved as many nicknames as it can.
    TooManyNicknames,
    /// An encrypted channel has the name. Plain chat has no such channel.
    EncryptedChannel,
    /// The clock cannot be read.
    WallClockUnavailable,
    /// Something else came back than the plan had asked for.
    ExternalInputMismatch,
    /// A number would become too large.
    Overflow,
    /// There is not enough memory.
    AllocationFailed,
    /// The state contradicts itself. This is a fault of the relay.
    InvariantViolation,
}

impl From<ValidationError> for DomainError {
    fn from(error: ValidationError) -> Self {
        match error {
            ValidationError::AllocationFailed => Self::AllocationFailed,
            ValidationError::Overflow => Self::Overflow,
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
