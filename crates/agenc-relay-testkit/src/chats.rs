//! Encrypted conversations in tests: a model of the relay's service, and devices with real keys.
//!
//! What goes wrong here is a fault of a test, so the code panics.
#![allow(
    clippy::expect_used,
    clippy::panic,
    reason = "a test that cannot go on has failed"
)]

mod channel;
mod phone;
mod relay;

/// Random numbers that are the same in every run with the same start: SplitMix64.
pub struct Dice(pub u64);

impl Dice {
    /// A number below `sides`.
    pub fn roll(&mut self, sides: usize) -> usize {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut mixed = self.0;
        mixed = (mixed ^ (mixed >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        mixed = (mixed ^ (mixed >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        mixed ^= mixed >> 31;
        let sides = u64::try_from(sides).expect("a small number");
        usize::try_from(mixed % sides).expect("a small number")
    }
}

pub use channel::{name_as, open_channel};
pub use phone::{Heard, Person, Phone};
pub use relay::{Account, Conversation, Membership, Memory, Moment, Packages, Relay};
