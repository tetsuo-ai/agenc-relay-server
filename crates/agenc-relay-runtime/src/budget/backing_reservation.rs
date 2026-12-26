//! Memory for one part of the relay, which can leave some of the budget to others.

#![forbid(unsafe_code)]

use super::{MemoryBudget, MemoryPermit, allocation_charge};
use crate::RuntimeError;
use crate::sync::Arc;

/// Takes memory from the budget. All copies share the budget.
#[derive(Clone)]
pub(crate) struct BackingReservationPort {
    budget: Arc<MemoryBudget>,
    /// How many bytes it leaves to others.
    spared: u64,
}

impl BackingReservationPort {
    pub(crate) fn new(budget: Arc<MemoryBudget>) -> Self {
        Self { budget, spared: 0 }
    }

    /// Takes nothing any more once this share of the memory is in use.
    pub(crate) fn up_to(self, percent: u64) -> Self {
        let spared = (self.budget.capacity() / 100).saturating_mul(100_u64.saturating_sub(percent));
        Self { spared, ..self }
    }

    /// Takes the memory for an allocation of so many bytes.
    pub(crate) fn reserve(&self, bytes: usize) -> Result<MemoryPermit, RuntimeError> {
        let charge = allocation_charge(bytes);
        self.spare(charge)?;
        self.budget.try_acquire(charge)
    }

    /// Lets a permit cover an allocation that has grown to so many bytes, or leaves it as it is.
    pub(crate) fn enlarge(
        &self,
        permit: &mut MemoryPermit,
        bytes: usize,
    ) -> Result<(), RuntimeError> {
        let growth = allocation_charge(bytes).saturating_sub(permit.bytes());
        self.spare(growth)?;
        permit.grow(growth)
    }

    /// Checks that enough is left for others after so many bytes more.
    fn spare(&self, bytes: u64) -> Result<(), RuntimeError> {
        if bytes > self.budget.available().saturating_sub(self.spared) {
            return Err(RuntimeError::MemoryExhausted);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn copies_share_one_budget_and_give_back_only_what_they_have_taken() -> Result<(), RuntimeError>
    {
        let budget = Arc::new(MemoryBudget::new(allocation_charge(1)));
        let first = BackingReservationPort::new(budget);
        let second = first.clone();
        let held = first.reserve(1)?;
        assert!(second.reserve(1).is_err());
        drop(first);
        assert!(second.reserve(1).is_err());
        drop(held);
        let replacement = second.reserve(1)?;
        assert!(second.reserve(1).is_err());
        drop(replacement);
        assert!(second.reserve(1).is_ok());
        Ok(())
    }

    #[test]
    fn a_reservation_grows_to_the_charge_of_the_larger_allocation() -> Result<(), RuntimeError> {
        let budget = Arc::new(MemoryBudget::new(12_288));
        let port = BackingReservationPort::new(Arc::clone(&budget));
        let mut held = port.reserve(100)?;
        assert_eq!(held.bytes(), 4_096);
        port.enlarge(&mut held, 200)?;
        assert_eq!(held.bytes(), 4_096, "it already covers these bytes");
        port.enlarge(&mut held, 8_000)?;
        assert_eq!((held.bytes(), budget.available()), (12_288, 0));
        assert_eq!(
            port.enlarge(&mut held, 12_288).err(),
            Some(RuntimeError::MemoryExhausted)
        );
        assert_eq!(held.bytes(), 12_288);
        Ok(())
    }

    #[test]
    fn one_part_can_leave_a_share_of_the_memory_to_others() -> Result<(), RuntimeError> {
        let budget = Arc::new(MemoryBudget::new(40_960));
        let everything = BackingReservationPort::new(Arc::clone(&budget));
        let port = everything.clone().up_to(80);
        let mut held = port.reserve(20_000)?;
        assert_eq!((held.bytes(), budget.available()), (20_480, 20_480));
        port.enlarge(&mut held, 32_000)?;
        assert_eq!(held.bytes(), 32_768, "exactly four fifths");
        assert!(port.reserve(1).is_err());
        assert!(port.enlarge(&mut held, 32_768).is_err());
        assert_eq!(budget.available(), 8_192);
        let _rest = everything.reserve(7_000)?;
        assert_eq!(budget.available(), 0);
        drop(held);
        let _again = port.reserve(20_000)?;
        Ok(())
    }
}
