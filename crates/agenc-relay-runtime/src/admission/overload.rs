//! Memory-overload classification and the disk-space gate.

use std::cmp::Reverse;

use agenc_relay_storage::MAX_STORAGE_TRANSACTION_PHYSICAL_GROWTH;

use crate::RuntimeError;
use crate::budget::CLIENT_CONNECTION_BASE_BYTES;
use crate::connection::sink::ConnectionGeneration;

/// Guests and expensive queries stop at this budget usage.
pub const GUEST_STOP_PERCENT: u64 = 80;
/// New connections and channel creation stop at this usage.
pub const CONNECTION_STOP_PERCENT: u64 = 90;
/// Whole-connection eviction begins at this usage.
pub const EVICTION_PERCENT: u64 = 95;
/// Eviction continues until usage is below this value.
pub const RECOVERY_PERCENT: u64 = 85;
/// Smallest configurable `storage.disk_reserve_percent`.
pub const MIN_DISK_RESERVE_PERCENT: u8 = 1;
/// Largest configurable `storage.disk_reserve_percent`.
pub const MAX_DISK_RESERVE_PERCENT: u8 = 25;
/// `G`, the fixed physical growth allowance of one legal redb transaction.
pub const TRANSACTION_GROWTH_ALLOWANCE_BYTES: u64 = MAX_STORAGE_TRANSACTION_PHYSICAL_GROWTH;

/// The closed memory-overload classes.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum OverloadClass {
    /// Below 80 percent of the live budget.
    Normal,
    /// At or above 80 percent: no guests, no expensive queries.
    NoGuests,
    /// At or above 90 percent: no new connections or channel creation.
    NoNewConnections,
    /// At or above 95 percent, until usage falls below 85 percent.
    Evict,
}

impl OverloadClass {
    /// Returns whether this class stops new guest registrations and the
    /// expensive query class.
    ///
    /// Both stop at 80 percent of the live memory budget, so every
    /// class at or above [`OverloadClass::NoGuests`] refuses them while
    /// authenticated ordinary traffic continues.
    #[must_use]
    pub const fn stops_guests_and_expensive_queries(self) -> bool {
        matches!(self, Self::NoGuests | Self::NoNewConnections | Self::Evict)
    }

    /// Returns whether this class stops new connections and channel creation.
    ///
    /// Both stop at 90 percent, so a join that would create a
    /// channel is refused while a join of an existing channel continues.
    #[must_use]
    pub const fn stops_connections_and_channel_creation(self) -> bool {
        matches!(self, Self::NoNewConnections | Self::Evict)
    }

    /// Returns whether this class selects whole client connections for
    /// eviction, which begins at 95 percent and continues until the
    /// usage is below the 85-percent recovery mark.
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

/// Overload class with eviction hysteresis: eviction starts at 95 percent and
/// ends below 85 percent.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OverloadState {
    class: OverloadClass,
}

impl OverloadState {
    /// Starts in the normal class.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            class: OverloadClass::Normal,
        }
    }

    /// Returns the current class.
    #[must_use]
    pub const fn class(self) -> OverloadClass {
        self.class
    }

    /// Reclassifies from the charged and capacity bytes of the live budget.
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

/// Returns whether `charged / capacity` is at least `percent` percent,
/// computed without overflow; an empty capacity is always reached.
#[must_use]
pub fn usage_reaches(charged: u64, capacity: u64, percent: u64) -> bool {
    u128::from(charged) * 100 >= u128::from(capacity) * u128::from(percent)
}

/// One client connection that can be closed when memory is short.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EvictionCandidate {
    /// The connection's queue generation.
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

/// Returns whether the pool is below [`RECOVERY_PERCENT`] after `closed`
/// connections have been closed.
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

/// Computes `R(F)`: the greater of the fixed reserve and the checked
/// ceiling of `total_bytes * reserve_percent / 100`.
pub fn required_reserve(
    total_bytes: u64,
    reserve_bytes: u64,
    reserve_percent: u8,
) -> Result<u64, RuntimeError> {
    if !(MIN_DISK_RESERVE_PERCENT..=MAX_DISK_RESERVE_PERCENT).contains(&reserve_percent) {
        return Err(RuntimeError::InvalidValue);
    }
    let scaled = u128::from(total_bytes) * u128::from(reserve_percent);
    let percent_reserve =
        u64::try_from(scaled.div_ceil(100)).map_err(|_| RuntimeError::Overflow)?;
    Ok(reserve_bytes.max(percent_reserve))
}

/// Returns whether a live write may start: available bytes must be at least
/// `R(F) + G`.
pub fn admit_write(
    available_bytes: u64,
    total_bytes: u64,
    reserve_bytes: u64,
    reserve_percent: u8,
) -> Result<bool, RuntimeError> {
    admit_growth(
        available_bytes,
        total_bytes,
        reserve_bytes,
        reserve_percent,
        TRANSACTION_GROWTH_ALLOWANCE_BYTES,
    )
}

/// Returns whether `BACKUP CREATE` may start: available bytes must be at
/// least `R(F) + backup_stream_bytes`.
pub fn admit_backup(
    available_bytes: u64,
    total_bytes: u64,
    reserve_bytes: u64,
    reserve_percent: u8,
    backup_stream_bytes: u64,
) -> Result<bool, RuntimeError> {
    admit_growth(
        available_bytes,
        total_bytes,
        reserve_bytes,
        reserve_percent,
        backup_stream_bytes,
    )
}

fn admit_growth(
    available_bytes: u64,
    total_bytes: u64,
    reserve_bytes: u64,
    reserve_percent: u8,
    growth_bytes: u64,
) -> Result<bool, RuntimeError> {
    let reserve = required_reserve(total_bytes, reserve_bytes, reserve_percent)?;
    let needed = reserve
        .checked_add(growth_bytes)
        .ok_or(RuntimeError::Overflow)?;
    Ok(available_bytes >= needed)
}

#[cfg(test)]
mod tests {
    use super::*;

    const CAPACITY: u64 = 1_000;

    #[test]
    fn classes_switch_at_exact_thresholds_with_eviction_hysteresis() {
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

    #[test]
    fn the_disk_gate_uses_the_larger_reserve_plus_the_growth_allowance() -> Result<(), RuntimeError>
    {
        let total = 100_000_000_000;
        assert_eq!(required_reserve(total, 1_073_741_824, 5)?, 5_000_000_000);
        assert_eq!(required_reserve(total, 6_000_000_000, 5)?, 6_000_000_000);
        assert_eq!(required_reserve(1, 0, 1)?, 1, "the ceiling rounds up");
        assert_eq!(
            required_reserve(total, 0, 0).err(),
            Some(RuntimeError::InvalidValue)
        );
        assert_eq!(
            required_reserve(total, 0, 26).err(),
            Some(RuntimeError::InvalidValue)
        );
        let needed = 5_000_000_000 + TRANSACTION_GROWTH_ALLOWANCE_BYTES;
        assert!(!admit_write(needed - 1, total, 1_073_741_824, 5)?);
        assert!(admit_write(needed, total, 1_073_741_824, 5)?);
        assert!(admit_backup(
            5_000_000_000 + 2_773,
            total,
            1_073_741_824,
            5,
            2_773
        )?);
        assert!(!admit_backup(
            5_000_000_000 + 2_772,
            total,
            1_073_741_824,
            5,
            2_773
        )?);
        assert_eq!(
            admit_write(u64::MAX, u64::MAX, u64::MAX, 1).err(),
            Some(RuntimeError::Overflow)
        );
        assert_eq!(
            required_reserve(u64::MAX, 0, 25).err(),
            None,
            "a quarter of u64::MAX fits"
        );
        Ok(())
    }
}
