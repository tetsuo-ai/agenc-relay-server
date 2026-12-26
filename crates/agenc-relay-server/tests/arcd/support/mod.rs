//! Shared fixtures: node directories, daemon processes, protocol clients and
//! a three-node network.

mod accounts;
mod admin;
mod chats;
mod client;
mod devices;
mod files;
mod labels;
mod loopback_ports;
mod network;
mod node;
mod places;
mod process;
mod sessions;
mod storage;
mod websocket;

pub(crate) use accounts::*;
pub(crate) use admin::*;
pub(crate) use chats::*;
pub(crate) use client::*;
pub(crate) use devices::*;
pub(crate) use files::*;
pub(crate) use labels::*;
pub(crate) use network::*;
pub(crate) use node::*;
pub(crate) use places::*;
pub(crate) use process::*;
pub(crate) use sessions::*;
pub(crate) use storage::*;
pub(crate) use websocket::Frames;

use std::error::Error;
use std::io;
use std::time::Duration;

pub(crate) type TestError = Box<dyn Error + Send + Sync>;
pub(crate) type TestResult<T = ()> = Result<T, TestError>;

pub(crate) const IO_TIMEOUT: Duration = Duration::from_secs(20);
/// How long a fixture waits for a daemon it started to open its listener. A
/// debug daemon on a host running several times more test threads than cores
/// can need more than 20 seconds; the wait ends as soon as the listener
/// answers, so a generous bound costs a passing test nothing.
pub(crate) const START_TIMEOUT: Duration = Duration::from_secs(60);
/// The most lines that a client reads until it has its reply. Many are there at once when a link has
/// come back.
pub(crate) const TRANSCRIPT_LINES: usize = 2_048;

pub(crate) fn failure(message: impl Into<String>) -> TestError {
    io::Error::other(message.into()).into()
}

pub(crate) fn assert_contains(lines: &[String], expected: &str) -> TestResult {
    if lines.iter().any(|line| line.contains(expected)) {
        Ok(())
    } else {
        Err(failure(format!(
            "reply did not contain {expected:?}: {lines:?}"
        )))
    }
}
