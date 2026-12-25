//! The account service over real storage, with the test in the place of the router.
#![forbid(unsafe_code)]

mod creation;
mod devices;
mod passwords;
mod support;
mod upkeep;

use agenc_relay_types::AccountRandomId;

use self::support::Step;
use super::*;
use crate::admission::{BucketKind, RateLimits};
