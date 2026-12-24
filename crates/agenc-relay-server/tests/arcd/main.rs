//! `arcd` as its clients, its operator and its peers see it: every test
//! starts the built binary on loopback listeners over a real database.
#![forbid(unsafe_code)]

mod daemon;
mod federation;
mod operations;
mod support;
