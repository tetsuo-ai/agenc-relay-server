//! The whole administration: the client of an operator, a connection, the owner and the state
//! owner over real storage.
//!
//! [`support::Relay`] is the relay with all that outlives a stop, and [`running::Running`] what
//! there is of it while it runs. [`tap::Tap`] stands between the owner and the state owner: it
//! writes down what the owner asks for, and a test tells it what to do with the next request.
#![forbid(unsafe_code)]

mod access;
mod confirmation;
mod connection;
mod ending;
mod exhaustion;
mod export;
mod metrics;
mod operator;
mod recording;
mod refusals;
mod reload;
mod retention;
mod running;
mod settlement;
mod show;
mod shutdown;
mod statistics;
mod support;
mod tap;
