//! RAII permits minted only by the budget.

use super::{Ledger, MemoryExhausted};
use crate::sync::Arc;

/// Exact bytes held against the live pool until dropped.
///
/// The type has private fields, no `Clone`, grows only by what it takes from
/// the pool, and returns its bytes exactly once through `Drop`, so a permit
/// cannot be minted, inflated, duplicated, or forgotten by any caller.
#[must_use = "dropping a permit returns its bytes to the budget"]
pub struct MemoryPermit {
    bytes: u64,
    ledger: Arc<Ledger>,
}

impl MemoryPermit {
    /// Returns the bytes this permit holds.
    #[must_use]
    pub const fn bytes(&self) -> u64 {
        self.bytes
    }

    /// Takes `bytes` more from the pool, or leaves the permit as it is.
    pub(crate) fn grow(&mut self, bytes: u64) -> Result<(), MemoryExhausted> {
        self.ledger
            .try_take(bytes)
            .map_err(|available| MemoryExhausted {
                requested: bytes,
                available,
            })?;
        // The pool counts all its bytes in a `u64`, so their sum fits into one.
        self.bytes = self.bytes.saturating_add(bytes);
        Ok(())
    }
}

impl Drop for MemoryPermit {
    fn drop(&mut self) {
        self.ledger.release(self.bytes);
    }
}

/// One acquired batch that can be split into exact permits.
///
/// Splitting preserves the exact total: every split byte moves into the
/// returned permit and the remainder returns to the budget on drop.
#[must_use = "dropping a batch returns its unsplit bytes to the budget"]
pub struct MemoryPermitBatch {
    remaining: u64,
    ledger: Arc<Ledger>,
}

impl MemoryPermitBatch {
    pub(crate) fn new(total: u64, ledger: Arc<Ledger>) -> Self {
        Self {
            remaining: total,
            ledger,
        }
    }

    /// Returns the bytes not yet split out of this batch.
    #[must_use]
    pub const fn total(&self) -> u64 {
        self.remaining
    }

    /// Carves exactly `bytes` into a permit, or returns `None` when the
    /// batch holds fewer bytes and leaves it unchanged.
    pub fn split_exact(&mut self, bytes: u64) -> Option<MemoryPermit> {
        let remaining = self.remaining.checked_sub(bytes)?;
        self.remaining = remaining;
        Some(MemoryPermit {
            bytes,
            ledger: Arc::clone(&self.ledger),
        })
    }
}

impl Drop for MemoryPermitBatch {
    fn drop(&mut self) {
        self.ledger.release(self.remaining);
    }
}

#[cfg(test)]
mod tests {
    use super::super::{BoundedMemoryCharges, MemoryBudget, MemoryBudgetPort, MemoryCharge};
    use crate::RuntimeError;

    #[test]
    fn splits_are_exact_and_every_byte_returns_exactly_once() -> Result<(), RuntimeError> {
        let budget = MemoryBudget::new(10_000);
        let mut batch = budget.try_acquire_batch(BoundedMemoryCharges::new(&[
            MemoryCharge::fixed(4_096),
            MemoryCharge::fixed(4_096),
        ])?)?;
        assert_eq!(batch.total(), 8_192);
        assert!(batch.split_exact(8_193).is_none());
        assert_eq!(batch.total(), 8_192);
        let first = batch.split_exact(4_096).ok_or(RuntimeError::InvalidValue)?;
        let zero = batch.split_exact(0).ok_or(RuntimeError::InvalidValue)?;
        assert_eq!(first.bytes(), 4_096);
        assert_eq!(zero.bytes(), 0);
        assert_eq!(batch.total(), 4_096);
        assert_eq!(budget.available(), 1_808);
        drop(first);
        assert_eq!(budget.available(), 5_904);
        drop(zero);
        assert_eq!(budget.available(), 5_904);
        drop(batch);
        assert_eq!(budget.available(), 10_000);
        Ok(())
    }

    #[test]
    fn a_permit_grows_by_what_the_budget_still_has() -> Result<(), RuntimeError> {
        let budget = MemoryBudget::new(10_000);
        let charges = BoundedMemoryCharges::new(&[MemoryCharge::fixed(4_096)])?;
        let mut permit = budget
            .try_acquire_batch(charges)?
            .split_exact(4_096)
            .ok_or(RuntimeError::InvalidValue)?;
        permit.grow(5_000)?;
        assert_eq!((permit.bytes(), budget.available()), (9_096, 904));
        let refused = permit.grow(905).err().ok_or(RuntimeError::InvalidValue)?;
        assert_eq!((refused.requested(), refused.available()), (905, 904));
        assert_eq!((permit.bytes(), budget.available()), (9_096, 904));
        drop(permit);
        assert_eq!(budget.available(), 10_000);
        Ok(())
    }
}
