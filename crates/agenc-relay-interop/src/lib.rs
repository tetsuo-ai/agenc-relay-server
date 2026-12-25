#![forbid(unsafe_code)]

//! A second client of the encrypted conversations, for tests.
//!
//! It is written from `docs/encrypted-conversations.md` and uses mls-rs, while the relay and the
//! usual client share OpenMLS and libcrux. A mistake that both of those make shows as soon as a
//! device of this crate takes part in a conversation.

mod identity;
mod member;
mod party;
pub mod provider;
mod rules;

pub use member::Member;
pub use party::{Error, Party, Plan};
pub use rules::Violation;
