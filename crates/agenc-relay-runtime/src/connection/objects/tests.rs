//! Objects on whole connections. The test plays the client and the state owner.
//!
//! The clock of these tests stands still and jumps to the next timer when nothing else is left to
//! do. So [`Connection::settle`] waits until the relay has done all that it can.

mod ending;
mod reading;
mod support;
mod websocket;
mod writing;

use super::*;
use support::{Connection, Options, TestResult, object, object_lines};
