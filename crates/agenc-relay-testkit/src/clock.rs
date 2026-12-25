//! Clocks that stand still.

use agenc_relay_types::{ClockError, MonotonicClock, MonotonicTick, UtcMillisecond, WallClock};

/// A monotonic clock that always shows the same tick.
#[derive(Clone, Copy, Debug)]
pub struct DeterministicMonotonicClock {
    ticks: u64,
}

impl DeterministicMonotonicClock {
    /// Creates a clock that shows `ticks`.
    #[must_use]
    pub const fn at(ticks: u64) -> Self {
        Self { ticks }
    }
}

impl MonotonicClock for DeterministicMonotonicClock {
    fn now(&self) -> MonotonicTick {
        MonotonicTick::from_ticks(self.ticks)
    }
}

/// A wall clock that always shows the same time, or none.
#[derive(Clone, Copy, Debug)]
pub struct DeterministicWallClock {
    unix_milliseconds: u64,
    available: bool,
}

impl DeterministicWallClock {
    /// Creates a clock that shows the beginning of this second.
    #[must_use]
    pub const fn at(unix_seconds: u64) -> Self {
        Self::at_millisecond(unix_seconds * 1_000)
    }

    /// Creates a clock that shows `unix_milliseconds`.
    #[must_use]
    pub const fn at_millisecond(unix_milliseconds: u64) -> Self {
        Self {
            unix_milliseconds,
            available: true,
        }
    }

    /// Creates a clock that fails to show the time.
    #[must_use]
    pub const fn unavailable() -> Self {
        Self {
            unix_milliseconds: 0,
            available: false,
        }
    }
}

impl WallClock for DeterministicWallClock {
    fn utc_milliseconds(&self) -> Result<UtcMillisecond, ClockError> {
        if !self.available {
            return Err(ClockError::Unavailable);
        }
        Ok(UtcMillisecond::from_unix_milliseconds(
            self.unix_milliseconds,
        ))
    }
}
