//! The figures that the relay keeps about itself for `STATS`: how many clients and handshakes there
//! are, and what happened in the last minute.

use agenc_relay_admin::STATS_SIXTY_SECOND_BUCKETS;

use crate::sync::{Mutex, lock};

/// How many figures there are about the last minute.
pub(crate) const STATS_RATE_FIELDS: usize = 11;

/// What happened, in the order of the figures of `STATS RATES`.
#[derive(Clone, Copy)]
pub(crate) enum StatsRateField {
    ClientCommands = 0,
    ClientCommandsRejected = 1,
    ClientCommandsBusy = 2,
    ClientCommandsFailed = 3,
    ConnectionsAdmitted = 4,
    ConnectionsRejected = 5,
    AcceptsFailed = 6,
    AuthenticationStarted = 7,
    AuthenticationRejected = 8,
    OperatorCommandsRejected = 9,
    BatchesStored = 10,
}

/// What became of a command.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ResultClass {
    /// It was carried out.
    Ok,
    /// It was not allowed, or made no sense.
    Rejected,
    /// The relay had no room for it, or it came too fast.
    Busy,
    /// The client has left before the answer.
    Closed,
    /// The relay failed at it.
    Error,
}

/// What happened in one second.
#[derive(Clone, Copy)]
struct StatsRateBucket {
    second: Option<u64>,
    values: [u64; STATS_RATE_FIELDS],
}

impl StatsRateBucket {
    const EMPTY: Self = Self {
        second: None,
        values: [0; STATS_RATE_FIELDS],
    };
}

/// What happened in each of the last 60 seconds.
struct StatsRateWindow {
    buckets: [StatsRateBucket; STATS_SIXTY_SECOND_BUCKETS],
}

impl StatsRateWindow {
    fn increment(&mut self, second: u64, field: StatsRateField) {
        let index = usize::try_from(second % STATS_SIXTY_SECOND_BUCKETS as u64).unwrap_or(0);
        let Some(bucket) = self.buckets.get_mut(index) else {
            return;
        };
        if bucket.second != Some(second) {
            *bucket = StatsRateBucket {
                second: Some(second),
                ..StatsRateBucket::EMPTY
            };
        }
        if let Some(value) = bucket.values.get_mut(field as usize) {
            *value = value.saturating_add(1);
        }
    }

    /// The sums of the 60 seconds that end with this one.
    fn sums(&self, second: u64) -> [u64; STATS_RATE_FIELDS] {
        let mut sums = [0_u64; STATS_RATE_FIELDS];
        for bucket in &self.buckets {
            let age = bucket.second.and_then(|then| second.checked_sub(then));
            if age.is_some_and(|age| age < STATS_SIXTY_SECOND_BUCKETS as u64) {
                for (sum, value) in sums.iter_mut().zip(bucket.values) {
                    *sum = sum.saturating_add(value);
                }
            }
        }
        sums
    }
}

struct MetricsState {
    live_clients: u64,
    tls_handshakes: u64,
    rates: StatsRateWindow,
}

/// The figures at one moment.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct MetricsSnapshot {
    pub(crate) live_clients: u64,
    pub(crate) tls_handshakes: u64,
    /// The figures of `STATS RATES`.
    pub(crate) rates: [u64; STATS_RATE_FIELDS],
}

/// The figures of the whole process.
pub struct Metrics {
    state: Mutex<MetricsState>,
}

impl Metrics {
    /// Nothing has happened yet.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            state: Mutex::new(MetricsState {
                live_clients: 0,
                tls_handshakes: 0,
                rates: StatsRateWindow {
                    buckets: [StatsRateBucket::EMPTY; STATS_SIXTY_SECOND_BUCKETS],
                },
            }),
        }
    }

    pub(crate) fn client_admitted(&self, second: u64) {
        let mut state = lock(&self.state);
        state.live_clients = state.live_clients.saturating_add(1);
        let field = StatsRateField::ConnectionsAdmitted;
        state.rates.increment(second, field);
    }

    pub(crate) fn client_closed(&self) {
        let mut state = lock(&self.state);
        state.live_clients = state.live_clients.saturating_sub(1);
    }

    pub(crate) fn tls_started(&self) {
        let mut state = lock(&self.state);
        state.tls_handshakes = state.tls_handshakes.saturating_add(1);
    }

    pub(crate) fn tls_finished(&self) {
        let mut state = lock(&self.state);
        state.tls_handshakes = state.tls_handshakes.saturating_sub(1);
    }

    /// Counts what happened in this second.
    pub(crate) fn record(&self, second: u64, field: StatsRateField) {
        lock(&self.state).rates.increment(second, field);
    }

    pub(crate) fn snapshot(&self, second: u64) -> MetricsSnapshot {
        let state = lock(&self.state);
        MetricsSnapshot {
            live_clients: state.live_clients,
            tls_handshakes: state.tls_handshakes,
            rates: state.rates.sums(second),
        }
    }
}

impl Default for Metrics {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// How many connections were admitted in the 60 seconds that end with this one.
    fn admitted(metrics: &Metrics, second: u64) -> u64 {
        let snapshot = metrics.snapshot(second);
        snapshot.rates[StatsRateField::ConnectionsAdmitted as usize]
    }

    #[test]
    fn a_figure_covers_the_last_sixty_seconds() {
        let metrics = Metrics::default();
        for (second, clients) in [(0, 2), (59, 3)] {
            for _ in 0..clients {
                metrics.client_admitted(second);
            }
        }
        assert_eq!(admitted(&metrics, 59), 5);
        assert_eq!(admitted(&metrics, 60), 3, "the first second is over");
        // This second takes the place of the first one.
        metrics.client_admitted(60);
        assert_eq!(admitted(&metrics, 60), 4);
        assert_eq!(admitted(&metrics, 59), 3, "what comes later is left out");
        assert_eq!(admitted(&metrics, 118), 4);
        assert_eq!(admitted(&metrics, 119), 1);
        assert_eq!(admitted(&metrics, 120), 0);
    }

    #[test]
    fn who_has_left_does_not_count_any_more() {
        let metrics = Metrics::new();
        for _ in 0..3 {
            metrics.client_admitted(1);
            metrics.tls_started();
        }
        metrics.client_closed();
        metrics.tls_finished();
        metrics.tls_finished();
        let snapshot = metrics.snapshot(1);
        assert_eq!((snapshot.live_clients, snapshot.tls_handshakes), (2, 1));
    }
}
