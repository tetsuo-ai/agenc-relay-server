//! What a client needs before it can connect: the relay descriptor, the endpoints in it, and the
//! SOCKS5 exchange with a local Tor.
#![forbid(unsafe_code)]

pub mod endpoint;
pub mod onboarding;
pub mod socks;

use std::fmt;

/// Why a relay descriptor or one of its values was refused.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum ClientSupportError {
    /// The text is not a relay descriptor: too long, another first line, or a line too many.
    InvalidDocument,
    /// A required line is missing or not at its place, or no endpoint is named.
    MissingValue,
    /// A value is not in its one accepted form.
    InvalidValue,
}

impl fmt::Display for ClientSupportError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::InvalidDocument => "this is not a relay descriptor",
            Self::MissingValue => "the relay descriptor lacks a required line",
            Self::InvalidValue => "a relay name, endpoint, pin or key is malformed",
        })
    }
}

impl std::error::Error for ClientSupportError {}
