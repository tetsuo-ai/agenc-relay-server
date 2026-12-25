//! A clock that a test puts forward while the relay runs.
#![forbid(unsafe_code)]

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use agenc_relay_types::{ClockError, MonotonicClock, MonotonicTick, UtcMillisecond, WallClock};

use crate::clock::{SystemMonotonicClock, SystemWallClock};
use crate::sync::Arc;

/// The real time and what a test has added to it.
#[derive(Clone)]
pub(crate) struct SteppedClock {
    system: SystemMonotonicClock,
    added_seconds: Arc<AtomicU64>,
    has_no_date: Arc<AtomicBool>,
}

impl SteppedClock {
    pub(crate) fn start() -> Self {
        Self {
            system: SystemMonotonicClock::start(),
            added_seconds: Arc::new(AtomicU64::new(0)),
            has_no_date: Arc::new(AtomicBool::new(false)),
        }
    }

    /// From now on the clock cannot tell the date, and a command that needs it fails.
    pub(crate) fn lose_date(&self) {
        self.has_no_date.store(true, Ordering::SeqCst);
    }

    /// Puts the clock forward. A relay that waits notices it with its next input.
    pub(crate) fn step(&self, seconds: u64) {
        self.added_seconds.fetch_add(seconds, Ordering::SeqCst);
    }

    fn added_seconds(&self) -> u64 {
        self.added_seconds.load(Ordering::SeqCst)
    }
}

impl MonotonicClock for SteppedClock {
    fn now(&self) -> MonotonicTick {
        MonotonicTick::from_ticks(self.system.now().get() + self.added_seconds() * 1_000)
    }
}

impl WallClock for SteppedClock {
    fn utc_milliseconds(&self) -> Result<UtcMillisecond, ClockError> {
        if self.has_no_date.load(Ordering::SeqCst) {
            return Err(ClockError::Unavailable);
        }
        let now = SystemWallClock.utc_milliseconds()?.get();
        let now = now + self.added_seconds() * 1_000;
        Ok(UtcMillisecond::from_unix_milliseconds(now))
    }
}
