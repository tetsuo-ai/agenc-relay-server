//! The service over real storage, with real devices, and with the test in the place of the router.
#![forbid(unsafe_code)]

mod access;
mod accounts;
mod basics;
mod compared;
mod desk;
mod leaving;
mod limits;
mod links;
mod memory;
mod people;
mod races;
mod random;
mod start;
mod upkeep;

use super::*;
