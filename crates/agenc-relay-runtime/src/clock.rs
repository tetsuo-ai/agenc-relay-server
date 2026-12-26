//! The two clocks of the relay. Durations, deadlines and rates use the one that nobody can set. The
//! UTC clock is for the times that people read and write, and for those that are stored.

use std::time::{Instant, SystemTime, UNIX_EPOCH};

use agenc_relay_types::{ClockError, MonotonicClock, MonotonicTick, UtcMillisecond, WallClock};

/// Counts the milliseconds since it was started.
#[derive(Clone, Copy, Debug)]
pub struct SystemMonotonicClock {
    origin: Instant,
}

impl SystemMonotonicClock {
    /// Starts counting from the current instant.
    #[must_use]
    pub fn start() -> Self {
        Self {
            origin: Instant::now(),
        }
    }
}

impl MonotonicClock for SystemMonotonicClock {
    fn now(&self) -> MonotonicTick {
        // There are enough of them for 584 million years.
        let millis = u64::try_from(self.origin.elapsed().as_millis()).unwrap_or(u64::MAX);
        MonotonicTick::from_ticks(millis)
    }
}

/// The UTC clock of the system.
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemWallClock;

impl WallClock for SystemWallClock {
    fn utc_milliseconds(&self) -> Result<UtcMillisecond, ClockError> {
        let elapsed = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| ClockError::Unavailable)?;
        let elapsed = u64::try_from(elapsed.as_millis()).map_err(|_| ClockError::Unavailable)?;
        Ok(UtcMillisecond::from_unix_milliseconds(elapsed))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 2026-01-01T00:00:00Z, before any run of this test.
    const YEAR_2026_SECONDS: u64 = 1_767_225_600;

    #[test]
    fn monotonic_ticks_never_decrease() {
        let clock = SystemMonotonicClock::start();
        let first = clock.now();
        let second = clock.now();
        assert!(second >= first);
    }

    #[test]
    fn the_system_wall_clock_reads_the_current_utc_second() -> Result<(), ClockError> {
        let now = SystemWallClock.utc_now()?;
        assert!(now.get() >= YEAR_2026_SECONDS);
        Ok(())
    }
}
