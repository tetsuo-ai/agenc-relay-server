//! What can go wrong. No value carries data, so an error never takes operator input, a token or a
//! signature into a log.

use std::error::Error;
use std::fmt;

/// Why this crate refused something.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AdminError {
    /// A line has the wrong form, is too long or holds characters that do not belong there.
    Line,
    /// No command has this name.
    Command,
    /// The target, number or reason of a command is missing or out of range.
    Argument,
    /// A signature does not verify, or the key is not the one that the content names.
    Signature,
    /// Two operator records share an ID, a key or a credential, or one has no permission.
    Operator,
    /// An audit record is malformed, belongs to another relay or does not follow the one before.
    Audit,
    /// There are more records than one list may hold.
    Limit,
    /// The step does not fit what happened in the session so far.
    State,
    /// The operating system gave no random bytes for a signature.
    Entropy,
}

impl fmt::Display for AdminError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Line => "the administration line is malformed",
            Self::Command => "there is no such command",
            Self::Argument => "an argument of the command is missing or out of range",
            Self::Signature => "the signature or its key is not the right one",
            Self::Operator => "two operators share a credential, or one has no permission",
            Self::Audit => "the audit record is malformed or out of place",
            Self::Limit => "there are too many records",
            Self::State => "the step does not fit the state of the session",
            Self::Entropy => "the operating system gave no random bytes",
        })
    }
}

impl Error for AdminError {}

/// Why a relay ends an administration session.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AdminCloseReason {
    /// A line has the wrong form, or its command is not written in the one accepted way.
    MalformedLine,
    /// No operator with this key may log in over this connection.
    UnknownOperator,
    /// The signature of the login does not verify.
    WrongLogin,
    /// The counter of a command is not the next one.
    WrongCounter,
    /// The signature of a command does not verify.
    WrongSignature,
    /// A changed configuration no longer admits the operator.
    Revoked,
}

impl fmt::Display for AdminCloseReason {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::MalformedLine => "malformed line",
            Self::UnknownOperator => "unknown operator",
            Self::WrongLogin => "wrong login signature",
            Self::WrongCounter => "wrong command counter",
            Self::WrongSignature => "wrong command signature",
            Self::Revoked => "operator revoked",
        })
    }
}

impl Error for AdminCloseReason {}
