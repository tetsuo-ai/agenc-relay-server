//! `arcd` as its clients, its operator and its peers see it: every test
//! starts the built binary on loopback listeners over a real database.
#![forbid(unsafe_code)]

mod accounts;
mod answers;
mod channel_lines;
mod channel_modes;
mod chats;
mod daemon;
mod federation;
mod measure;
mod message_tags;
mod operations;
mod refusals;
mod support;
