#![forbid(unsafe_code)]

//! Clocks, random numbers and domain states that a test chooses itself, and what a test of
//! encrypted conversations needs: devices, and a model of the relay.
//!
//! Only tests use this crate. The daemon never links it.

pub mod chats;
mod clock;
mod domain_fixture;
mod entropy;

pub use clock::{DeterministicMonotonicClock, DeterministicWallClock};
pub use domain_fixture::{
    DomainTestIdentity, account_id, apply_command, apply_plan, authorize, bytes, channel_id,
    create_account, deterministic_cloak, generation, open_session, plan, revision,
};
pub use entropy::{ScriptTooLong, ScriptedEntropy};
