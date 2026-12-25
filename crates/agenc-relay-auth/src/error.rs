//! What can go wrong with accounts, invitations and passwords. No error carries a secret.

use std::error::Error;
use std::fmt;

use agenc_relay_crypto::CryptoError;

/// Why an operation of this crate failed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AuthError {
    /// A message is malformed or was not made for this recipient, network and step.
    InvalidEncoding,
    /// The login is unknown or the password wrong.
    AuthenticationFailed,
    /// The invitation is not genuine, not for this network or not valid now.
    InvitationRejected,
    /// The password is too short or too long.
    InvalidPassword,
    /// The operating system gave no random numbers.
    EntropyUnavailable,
    /// A cryptographic library failed.
    Internal,
}

impl fmt::Display for AuthError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::InvalidEncoding => "the account message is malformed",
            Self::AuthenticationFailed => "the login is unknown or the password is wrong",
            Self::InvitationRejected => "the invitation is not valid",
            Self::InvalidPassword => "the password is too short or too long",
            Self::EntropyUnavailable => "the operating system gave no random numbers",
            Self::Internal => "a cryptographic library failed",
        })
    }
}

impl Error for AuthError {}

impl From<CryptoError> for AuthError {
    fn from(error: CryptoError) -> Self {
        match error {
            CryptoError::EntropyUnavailable => Self::EntropyUnavailable,
            CryptoError::InvalidEncoding
            | CryptoError::AuthenticationFailed
            | CryptoError::LimitExceeded => Self::InvalidEncoding,
            CryptoError::Overflow | CryptoError::AllocationFailed => Self::Internal,
        }
    }
}
