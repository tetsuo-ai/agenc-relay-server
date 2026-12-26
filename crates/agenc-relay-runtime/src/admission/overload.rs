//! What the relay refuses while its memory is short, and which connections it closes then.

use std::cmp::Reverse;

use crate::budget::CLIENT_CONNECTION_BASE_BYTES;
use crate::connection::sink::ConnectionGeneration;

/// From this share of the memory on the relay refuses guests and expensive queries.
pub const GUEST_STOP_PERCENT: u64 = 80;
/// From this share on it refuses new connections and new channels as well.
pub const CONNECTION_STOP_PERCENT: u64 = 90;
/// From this share on it closes connections.
pub const EVICTION_PERCENT: u64 = 95;
/// It closes connections until less than this share is in use.
pub const RECOVERY_PERCENT: u64 = 85;

/// How short the memory is. Each class refuses what the ones before it refuse, and more.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum OverloadClass {
    /// There is enough.
    Normal,
    /// No guests and no expensive queries.
    NoGuests,
    /// No new connections and no new channels.
    NoNewConnections,
    /// Connections are closed.
    Evict,
}

impl OverloadClass {
    /// Whether the relay refuses guests and expensive queries.
    #[must_use]
    pub const fn stops_guests_and_expensive_queries(self) -> bool {
        matches!(self, Self::NoGuests | Self::NoNewConnections | Self::Evict)
    }

    /// Whether the relay refuses new connections and new channels. A client can still join a
    /// channel that is there.
    #[must_use]
    pub const fn stops_connections_and_channel_creation(self) -> bool {
        matches!(self, Self::NoNewConnections | Self::Evict)
    }

    /// Whether the relay closes connections.
    #[must_use]
    pub const fn evicts_connections(self) -> bool {
        matches!(self, Self::Evict)
    }

    /// The word for this class in the log.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Normal => "normal",
            Self::NoGuests => "no_guests",
            Self::NoNewConnections => "no_new_connections",
            Self::Evict => "evict",
        }
    }
}

/// The present class. Once the relay has begun to close connections it goes on until less than
/// [`RECOVERY_PERCENT`] of the memory is in use.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OverloadState {
    class: OverloadClass,
}

impl OverloadState {
    /// There is enough memory at first.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            class: OverloadClass::Normal,
        }
    }

    /// The present class.
    #[must_use]
    pub const fn class(self) -> OverloadClass {
        self.class
    }

    /// Finds the class for this use of the memory.
    pub fn classify(&mut self, charged: u64, capacity: u64) -> OverloadClass {
        let reaches = |percent| usage_reaches(charged, capacity, percent);
        self.class = if reaches(EVICTION_PERCENT)
            || (self.class == OverloadClass::Evict && reaches(RECOVERY_PERCENT))
        {
            OverloadClass::Evict
        } else if reaches(CONNECTION_STOP_PERCENT) {
            OverloadClass::NoNewConnections
        } else if reaches(GUEST_STOP_PERCENT) {
            OverloadClass::NoGuests
        } else {
            OverloadClass::Normal
        };
        self.class
    }
}

impl Default for OverloadState {
    fn default() -> Self {
        Self::new()
    }
}

/// Whether at least `percent` percent of the memory are in use. Of no memory at all everything is
/// in use.
#[must_use]
pub fn usage_reaches(charged: u64, capacity: u64, percent: u64) -> bool {
    u128::from(charged) * 100 >= u128::from(capacity) * u128::from(percent)
}

/// One client connection that can be closed when memory is short.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EvictionCandidate {
    /// Its number.
    pub generation: ConnectionGeneration,
    /// The memory of what waits for this client.
    pub charged_bytes: u64,
}

/// Puts connections into the order in which they are closed: first the one
/// that holds the most memory. If two hold the same, the older one goes first,
/// so that the order is always the same.
pub fn sort_for_eviction(candidates: &mut [EvictionCandidate]) {
    candidates
        .sort_unstable_by_key(|candidate| (Reverse(candidate.charged_bytes), candidate.generation));
}

/// Whether less than [`RECOVERY_PERCENT`] of the memory is in use after `closed` connections have
/// been closed.
///
/// What waited for them is already gone from `charged`. Their base charge goes
/// when they have ended, and is subtracted here.
#[must_use]
pub fn has_evicted_enough(charged: u64, capacity: u64, closed: usize) -> bool {
    let ending = u64::try_from(closed)
        .unwrap_or(u64::MAX)
        .saturating_mul(CLIENT_CONNECTION_BASE_BYTES);
    !usage_reaches(charged.saturating_sub(ending), capacity, RECOVERY_PERCENT)
}

#[cfg(test)]
mod tests {
    use super::*;

    const CAPACITY: u64 = 1_000;

    #[test]
    fn connections_are_closed_from_95_percent_until_less_than_85_are_in_use() {
        let mut state = OverloadState::new();
        assert_eq!(state.class(), OverloadClass::Normal);
        let rising = [
            (790, OverloadClass::Normal),
            (800, OverloadClass::NoGuests),
            (890, OverloadClass::NoGuests),
            (900, OverloadClass::NoNewConnections),
            (940, OverloadClass::NoNewConnections),
            (950, OverloadClass::Evict),
            (900, OverloadClass::Evict),
            (850, OverloadClass::Evict),
            (849, OverloadClass::NoGuests),
            (790, OverloadClass::Normal),
        ];
        for (charged, expected) in rising {
            assert_eq!(state.classify(charged, CAPACITY), expected, "{charged}");
        }
        let mut direct = OverloadState::default();
        assert_eq!(
            direct.classify(949, CAPACITY),
            OverloadClass::NoNewConnections
        );
        assert!(
            usage_reaches(1, 0, 95),
            "an empty capacity is always reached"
        );
        assert!(usage_reaches(u64::MAX, u64::MAX, 100));
        assert!(!usage_reaches(0, 1, 1));
        assert!(OverloadClass::Normal < OverloadClass::Evict);
        for (class, guests, connections, evicts) in [
            (OverloadClass::Normal, false, false, false),
            (OverloadClass::NoGuests, true, false, false),
            (OverloadClass::NoNewConnections, true, true, false),
            (OverloadClass::Evict, true, true, true),
        ] {
            assert_eq!(
                class.stops_guests_and_expensive_queries(),
                guests,
                "{class:?}"
            );
            assert_eq!(
                class.stops_connections_and_channel_creation(),
                connections,
                "{class:?}"
            );
            assert_eq!(class.evicts_connections(), evicts, "{class:?}");
        }
    }

    #[test]
    fn the_connection_that_holds_the_most_is_closed_first() {
        let mut candidates =
            [(3, 20_000), (2, 60_000), (1, 60_000), (4, 0)].map(|(generation, charged_bytes)| {
                EvictionCandidate {
                    generation: ConnectionGeneration::new(generation),
                    charged_bytes,
                }
            });
        sort_for_eviction(&mut candidates);
        let order = candidates.map(|candidate| candidate.generation.get());
        assert_eq!(order, [1, 2, 3, 4], "of two equal ones the older");
    }

    #[test]
    fn enough_are_closed_when_the_pool_is_below_the_recovery_mark() {
        let pool = 100 * CLIENT_CONNECTION_BASE_BYTES;
        let mark = pool * RECOVERY_PERCENT / 100;
        assert!(!has_evicted_enough(mark, pool, 0));
        assert!(has_evicted_enough(mark - 1, pool, 0));
        let base = CLIENT_CONNECTION_BASE_BYTES;
        assert!(!has_evicted_enough(mark + 2 * base, pool, 2));
        assert!(
            has_evicted_enough(mark + 2 * base - 1, pool, 2),
            "a closed connection gives back its base charge when it has ended"
        );
    }
}
