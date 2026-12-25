#![forbid(unsafe_code)]

//! The connection between two relays of a network: how they make sure of each other, and how it
//! carries frames and objects until it ends.

mod hello;
mod link;
mod support;
