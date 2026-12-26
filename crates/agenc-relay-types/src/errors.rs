//! The errors of the values in this crate.

use std::error::Error;
use std::fmt;

/// The operating system has no random bytes for the relay.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EntropyError {
    /// Not all bytes could be had.
    Unavailable,
}

impl fmt::Display for EntropyError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("entropy source is unavailable")
    }
}

impl Error for EntropyError {}

/// The relay does not know the time.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ClockError {
    /// The clock cannot be read, or it shows a time before 1970.
    Unavailable,
}

impl fmt::Display for ClockError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("wall clock is unavailable")
    }
}

impl Error for ClockError {}

/// What is wrong with a value. It says nothing about the value itself.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ValidationError {
    /// There is nothing.
    Empty,
    /// It is too short.
    TooShort,
    /// It is too long.
    TooLong,
    /// It is not UTF-8.
    InvalidUtf8,
    /// It has a NUL.
    Nul,
    /// It has a control character that it may not have.
    Control,
    /// It has a character that it may not have.
    InvalidCharacter,
    /// It can be understood, but it is not written in the one way that is allowed.
    NonCanonical,
    /// A number would become too large.
    Overflow,
    /// There is no memory for a copy.
    AllocationFailed,
    /// It is a name that the rules of PRECIS do not allow.
    PrecisRejected,
    /// It does not begin as it has to.
    InvalidPrefix,
    /// It is a mask in another mask.
    InvalidMask,
    /// It is an identifier of another length.
    IdentifierLength,
}

impl fmt::Display for ValidationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::Empty => "value is empty",
            Self::TooShort => "value is too short",
            Self::TooLong => "value is too long",
            Self::InvalidUtf8 => "value is not valid UTF-8",
            Self::Nul => "value contains NUL",
            Self::Control => "value contains a forbidden control character",
            Self::InvalidCharacter => "value contains an invalid character",
            Self::NonCanonical => "value is not canonical",
            Self::Overflow => "checked calculation overflowed",
            Self::AllocationFailed => "bounded allocation failed",
            Self::PrecisRejected => "value is rejected by its PRECIS profile",
            Self::InvalidPrefix => "value has an invalid type prefix",
            Self::InvalidMask => "typed mask is invalid",
            Self::IdentifierLength => "identifier has an invalid decoded length",
        };
        formatter.write_str(message)
    }
}

impl Error for ValidationError {}
