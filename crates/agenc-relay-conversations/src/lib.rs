#![forbid(unsafe_code)]

//! Encrypted conversations: everything that a relay and its clients have in common.
//!
//! A conversation is an MLS group (RFC 9420) in which every device of every participant is a
//! member. The relay keeps one numbered log of commits and messages for it and cannot read the
//! messages. The specification is the document "Encrypted conversations (ARC-MLS/1)"; the section
//! numbers in this documentation refer to it.
//!
//! The crate is pure. It has no sockets, no files and no clock: bytes, keys and the time come in
//! as arguments, and what has to be sent or stored goes out as a result.
//!
//! | Module | Contents | For |
//! | --- | --- | --- |
//! | [`identity`] | accounts, devices, signed rosters, safety numbers | both |
//! | [`login`] | how a device proves itself to a relay | both |
//! | [`link`] | how an account gets another device | both |
//! | [`policy`] | what a conversation is and whom it admits | both |
//! | [`rules`] | whether a commit is allowed | both |
//! | [`check`] | what the relay checks before it stores something | relay |
//! | [`client`] | the MLS steps of a device | client |
//! | [`message`] | the content of messages and the check of the history | client |
//! | [`service`] | requests, answers and notices | both |
//! | [`framing`] | how they travel in protocol lines | both |
//! | [`stored`] | what the relay stores | relay |
//! | [`limits`] | all limits | both |
//!
//! Structures that are sent or stored implement [`Encoded`]. Decoding is exact: every value has
//! one encoding, and everything else is refused.

pub mod check;
pub mod client;
mod encoding;
pub mod framing;
mod hash;
pub mod identity;
pub mod limits;
pub mod link;
pub mod login;
pub mod message;
mod mls;
mod nowhere;
pub mod policy;
pub mod rules;
pub mod service;
pub mod stored;

pub use encoding::{Encoded, EncodingError};
pub use mls::MlsError;
