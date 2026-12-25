#![forbid(unsafe_code)]

//! Conversations of devices that use different MLS libraries. The relay is the model of the test
//! kit, which judges every request with the relay's own checks.

// If something is missing, the test has to fail anyway.
#![allow(clippy::expect_used, clippy::indexing_slicing)]

mod cheater;
mod large;
mod objects;
mod random;
mod refusals;
mod talks;
mod town;
mod trap;
