//! Process-wide memory admission and RAII permits.
//!
//! All count-scaled or peer-influenced heap storage is charged against one
//! `MemoryBudget` owned by the root supervisor. Other owners hold
//! non-cloneable permits and can neither inspect nor modify the counter.

mod backing_reservation;
#[cfg(test)]
#[path = "tests/idle_model.rs"]
mod idle_model;
mod output_budget;
mod permit;

use std::error::Error;
use std::fmt;

pub use agenc_relay_config::{
    ADMIN_CONNECTION_BASE_BYTES, ALLOCATION_BOOKKEEPING_BYTES, CLIENT_CONNECTION_BASE_BYTES,
    MEMORY_QUANTUM_BYTES, TLS_SETUP_INCREMENT_BYTES, WEBSOCKET_SETUP_INCREMENT_BYTES,
};
pub(crate) use backing_reservation::BackingReservationPort;
pub use output_budget::PermitCursor;
pub use permit::{MemoryPermit, MemoryPermitBatch};

use crate::RuntimeError;
use crate::admission::{OverloadClass, OverloadState};
use crate::listener::MAX_CLIENT_CONNECTIONS;
use crate::sync::{Arc, Mutex, lock};

/// Maximum charges in one batch: twice the hard maximum of client connections,
/// covering one frame buffer and one queue backing charge per recipient.
pub const MAX_MEMORY_CHARGES: usize = 2 * MAX_CLIENT_CONNECTIONS;

/// One already checked charge against the process-wide budget.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MemoryCharge(u64);

impl MemoryCharge {
    /// Computes the permit charge for one backing allocation of `capacity`
    /// bytes: zero for an empty allocation, otherwise the capacity plus
    /// bookkeeping rounded up to whole quanta.
    pub const fn allocation(capacity: u64) -> Result<Self, RuntimeError> {
        match agenc_relay_config::allocation_charge(capacity) {
            Some(bytes) => Ok(Self(bytes)),
            None => Err(RuntimeError::Overflow),
        }
    }

    /// The bytes of [`MemoryCharge::allocation`]. What no number can tell is more than the budget.
    #[must_use]
    pub const fn allocation_bytes(capacity: u64) -> u64 {
        match agenc_relay_config::allocation_charge(capacity) {
            Some(bytes) => bytes,
            None => u64::MAX,
        }
    }

    /// Wraps one of the fixed charges above.
    #[must_use]
    pub const fn fixed(bytes: u64) -> Self {
        Self(bytes)
    }

    /// Returns the charged bytes.
    #[must_use]
    pub const fn bytes(self) -> u64 {
        self.0
    }
}

/// A nonempty, count-bounded allocation-free plan of checked charges.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BoundedMemoryCharges {
    total: u64,
}

impl BoundedMemoryCharges {
    /// Validates a borrowed charge list and computes its checked total without
    /// allocating.
    pub fn new(charges: &[MemoryCharge]) -> Result<Self, RuntimeError> {
        if charges.is_empty() {
            return Err(RuntimeError::InvalidValue);
        }
        if charges.len() > MAX_MEMORY_CHARGES {
            return Err(RuntimeError::LimitExceeded);
        }
        let mut accumulator = MemoryChargeAccumulator::new();
        for charge in charges {
            accumulator.try_push(*charge)?;
        }
        accumulator.finish()
    }

    /// Returns the exact sum of every charge.
    #[must_use]
    pub const fn total(&self) -> u64 {
        self.total
    }
}

/// A heap-free checked accumulator for charge sets whose length is known only
/// while walking bounded runtime state.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct MemoryChargeAccumulator {
    count: usize,
    total: u64,
}

impl MemoryChargeAccumulator {
    pub(crate) const fn new() -> Self {
        Self { count: 0, total: 0 }
    }

    /// Adds one charge without changing the accumulator on refusal.
    pub(crate) fn try_push(&mut self, charge: MemoryCharge) -> Result<(), RuntimeError> {
        if self.count == MAX_MEMORY_CHARGES {
            return Err(RuntimeError::LimitExceeded);
        }
        let total = self
            .total
            .checked_add(charge.bytes())
            .ok_or(RuntimeError::Overflow)?;
        self.count += 1;
        self.total = total;
        Ok(())
    }

    /// Seals a nonempty accumulator as an acquisition plan.
    pub(crate) const fn finish(self) -> Result<BoundedMemoryCharges, RuntimeError> {
        if self.count == 0 {
            return Err(RuntimeError::InvalidValue);
        }
        Ok(BoundedMemoryCharges { total: self.total })
    }
}

/// The budget refused a batch; no permit was minted.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MemoryExhausted {
    requested: u64,
    available: u64,
}

impl MemoryExhausted {
    /// Returns the bytes the refused batch needed.
    #[must_use]
    pub const fn requested(self) -> u64 {
        self.requested
    }

    /// Returns the bytes that were available at refusal.
    #[must_use]
    pub const fn available(self) -> u64 {
        self.available
    }
}

impl fmt::Display for MemoryExhausted {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("memory budget exhausted")
    }
}

impl Error for MemoryExhausted {}

impl From<MemoryExhausted> for RuntimeError {
    fn from(_: MemoryExhausted) -> Self {
        Self::MemoryExhausted
    }
}

/// The one authority that changes the live permit total.
pub trait MemoryBudgetPort {
    /// Acquires the complete batch or nothing.
    fn try_acquire_batch(
        &self,
        charges: BoundedMemoryCharges,
    ) -> Result<MemoryPermitBatch, MemoryExhausted>;
}

/// Checked counter shared between the budget and its outstanding permits.
pub(crate) struct Ledger {
    capacity: u64,
    available: Mutex<u64>,
}

impl Ledger {
    /// Takes `bytes` atomically or reports the bytes that were available.
    fn try_take(&self, bytes: u64) -> Result<(), u64> {
        let mut available = lock(&self.available);
        match available.checked_sub(bytes) {
            Some(remaining) => {
                *available = remaining;
                Ok(())
            }
            None => Err(*available),
        }
    }

    /// Returns `bytes`; the counter never exceeds the pool capacity.
    pub(crate) fn release(&self, bytes: u64) {
        let mut available = lock(&self.available);
        *available = available
            .checked_add(bytes)
            .map_or(self.capacity, |total| total.min(self.capacity));
    }

    fn available(&self) -> u64 {
        *lock(&self.available)
    }
}

/// The process-wide live protocol permit pool.
pub struct MemoryBudget {
    ledger: Arc<Ledger>,
    overload: Mutex<OverloadState>,
}

impl MemoryBudget {
    /// Creates a budget whose live pool holds exactly `pool_bytes`.
    #[must_use]
    pub fn new(pool_bytes: u64) -> Self {
        Self {
            ledger: Arc::new(Ledger {
                capacity: pool_bytes,
                available: Mutex::new(pool_bytes),
            }),
            overload: Mutex::new(OverloadState::new()),
        }
    }

    /// Returns the fixed pool capacity.
    #[must_use]
    pub fn capacity(&self) -> u64 {
        self.ledger.capacity
    }

    /// Returns the bytes not held by any live permit.
    #[must_use]
    pub fn available(&self) -> u64 {
        self.ledger.available()
    }

    /// Returns the bytes held by live permits, the input of the
    /// overload classes.
    #[must_use]
    pub fn charged(&self) -> u64 {
        self.ledger.capacity.saturating_sub(self.available())
    }

    /// Judges how full the pool is now. `changed` is told the class if it is another one than the
    /// last time that somebody has asked.
    pub(crate) fn overload(&self, changed: impl FnOnce(OverloadClass)) -> OverloadClass {
        let mut state = lock(&self.overload);
        let previous = state.class();
        let current = state.classify(self.charged(), self.capacity());
        if current != previous {
            changed(current);
        }
        current
    }
}

impl MemoryBudgetPort for MemoryBudget {
    fn try_acquire_batch(
        &self,
        charges: BoundedMemoryCharges,
    ) -> Result<MemoryPermitBatch, MemoryExhausted> {
        let requested = charges.total();
        self.ledger
            .try_take(requested)
            .map_err(|available| MemoryExhausted {
                requested,
                available,
            })?;
        Ok(MemoryPermitBatch::new(requested, Arc::clone(&self.ledger)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_allocation_that_cannot_be_counted_has_no_charge() -> Result<(), RuntimeError> {
        assert_eq!(MemoryCharge::allocation(1)?.bytes(), MEMORY_QUANTUM_BYTES);
        let refused = MemoryCharge::allocation(u64::MAX);
        assert_eq!(refused.err(), Some(RuntimeError::Overflow));
        Ok(())
    }

    #[test]
    fn bounded_charges_are_nonempty_count_bounded_and_overflow_checked() -> Result<(), RuntimeError>
    {
        assert_eq!(
            BoundedMemoryCharges::new(&[]).err(),
            Some(RuntimeError::InvalidValue)
        );
        let too_many = vec![MemoryCharge::fixed(1); MAX_MEMORY_CHARGES + 1];
        assert_eq!(
            BoundedMemoryCharges::new(&too_many).err(),
            Some(RuntimeError::LimitExceeded)
        );
        let overflow = [MemoryCharge::fixed(u64::MAX), MemoryCharge::fixed(1)];
        assert_eq!(
            BoundedMemoryCharges::new(&overflow).err(),
            Some(RuntimeError::Overflow)
        );
        let charges = BoundedMemoryCharges::new(&[
            MemoryCharge::fixed(CLIENT_CONNECTION_BASE_BYTES),
            MemoryCharge::fixed(TLS_SETUP_INCREMENT_BYTES),
        ])?;
        assert_eq!(charges.total(), 327_680);

        let empty = MemoryChargeAccumulator::new();
        assert_eq!(empty.finish().err(), Some(RuntimeError::InvalidValue));

        let mut count_bounded = MemoryChargeAccumulator::new();
        for _ in 0..MAX_MEMORY_CHARGES {
            count_bounded.try_push(MemoryCharge::fixed(1))?;
        }
        assert_eq!(count_bounded.finish()?.total(), 500_000);
        let full = count_bounded;
        assert_eq!(
            count_bounded.try_push(MemoryCharge::fixed(0)),
            Err(RuntimeError::LimitExceeded)
        );
        assert_eq!(count_bounded, full);

        let mut overflow_checked = MemoryChargeAccumulator::new();
        overflow_checked.try_push(MemoryCharge::fixed(u64::MAX))?;
        let before_overflow = overflow_checked;
        assert_eq!(
            overflow_checked.try_push(MemoryCharge::fixed(1)),
            Err(RuntimeError::Overflow)
        );
        assert_eq!(overflow_checked, before_overflow);
        Ok(())
    }

    #[test]
    fn a_batch_is_acquired_whole_or_not_at_all_and_returns_on_drop() -> Result<(), RuntimeError> {
        let budget = MemoryBudget::new(100_000);
        let accepted =
            budget.try_acquire_batch(BoundedMemoryCharges::new(&[MemoryCharge::fixed(60_000)])?)?;
        assert_eq!(budget.available(), 40_000);
        assert_eq!(budget.charged(), 60_000);
        let refused = budget.try_acquire_batch(BoundedMemoryCharges::new(&[
            MemoryCharge::fixed(30_000),
            MemoryCharge::fixed(20_000),
        ])?);
        let Err(exhausted) = refused else {
            return Err(RuntimeError::InvalidValue);
        };
        assert_eq!(exhausted.requested(), 50_000);
        assert_eq!(exhausted.available(), 40_000);
        assert_eq!(
            budget.available(),
            40_000,
            "a refused batch changes nothing"
        );
        assert_eq!(RuntimeError::from(exhausted), RuntimeError::MemoryExhausted);
        assert!(exhausted.to_string().is_ascii());
        drop(accepted);
        assert_eq!(budget.available(), 100_000);
        assert_eq!(budget.capacity(), 100_000);
        Ok(())
    }

    #[test]
    fn releases_never_lift_the_counter_above_capacity() {
        let ledger = Ledger {
            capacity: 10,
            available: Mutex::new(10),
        };
        ledger.release(5);
        assert_eq!(ledger.available(), 10);
        ledger.release(u64::MAX);
        assert_eq!(ledger.available(), 10);
    }
}
