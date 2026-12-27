#![forbid(unsafe_code)]
#![allow(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::unwrap_used
)]

//! The domain through its public interface: plan a command, apply it, look at the state.

mod admission;
mod channels;
mod command_limits;
mod commands;
mod hidden_channels;
mod invitations;
mod masks;
mod messages;
mod model;
mod operators;
mod roles;
mod sessions;
mod stored_rows;
mod visibility;
mod world;
