//! `arcd` as its clients, its operator and its peers see it: every test
//! starts the built binary on loopback listeners over a real database.
#![forbid(unsafe_code)]

mod answers;
mod channel_lines;
mod channel_modes;
mod daemon;
mod federation;
mod message_tags;
mod operations;
mod refusals;
mod support;
