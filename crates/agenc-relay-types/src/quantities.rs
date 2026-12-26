//! Numbers that say what they count.

use crate::{ClockError, EntropyError, ValidationError};

macro_rules! quantity {
    ($(#[$documentation:meta])* $name:ident, $constructor:ident) => {
        $(#[$documentation])*
        #[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
        pub struct $name(u64);

        impl $name {
            /// The number `value` in the unit of this type.
            #[must_use]
            pub const fn $constructor(value: u64) -> Self {
                Self(value)
            }

            /// Returns the number.
            #[must_use]
            pub const fn get(self) -> u64 {
                self.0
            }

            /// Adds `amount`, and fails instead of wrapping around.
            pub const fn checked_add(self, amount: u64) -> Result<Self, ValidationError> {
                match self.0.checked_add(amount) {
                    Some(value) => Ok(Self(value)),
                    None => Err(ValidationError::Overflow),
                }
            }
        }
    };
}

quantity!(
    /// A time in whole seconds since the start of 1970 in UTC.
    UtcSecond,
    from_unix_seconds
);
quantity!(
    /// A time in milliseconds since the start of 1970 in UTC.
    UtcMillisecond,
    from_unix_milliseconds
);
quantity!(
    /// Milliseconds of a clock that never goes back. They mean something only within one process.
    MonotonicTick,
    from_ticks
);
quantity!(
    /// The number of a state. Every change gives the next one.
    Revision,
    new
);
quantity!(
    /// The number of a life of something that can begin anew.
    Generation,
    new
);

impl UtcSecond {
    /// The start of 1970, for tests without a clock.
    pub const UNIX_EPOCH: Self = Self(0);
}

impl UtcMillisecond {
    /// The second in which it lies.
    #[must_use]
    pub const fn second(self) -> UtcSecond {
        UtcSecond(self.0 / 1_000)
    }
}

impl Revision {
    /// The first revision that something can have.
    pub const INITIAL: Self = Self(1);
}

/// Where random bytes come from.
pub trait EntropySource {
    /// Fills all of `destination`, or fails.
    fn fill_exact(&mut self, destination: &mut [u8]) -> Result<(), EntropyError>;
}

/// A clock that never goes back.
pub trait MonotonicClock {
    /// The present time.
    fn now(&self) -> MonotonicTick;
}

/// The clock of the machine. It can be set, so it is only for times that people or other machines
/// see.
pub trait WallClock {
    /// Reads the clock.
    fn utc_milliseconds(&self) -> Result<UtcMillisecond, ClockError>;

    /// Reads the clock and returns the second that has begun.
    fn utc_now(&self) -> Result<UtcSecond, ClockError> {
        self.utc_milliseconds().map(UtcMillisecond::second)
    }
}
