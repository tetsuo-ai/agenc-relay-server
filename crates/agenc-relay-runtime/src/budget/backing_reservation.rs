//! A reservation-only handle to the existing process memory budget.

#![forbid(unsafe_code)]

use super::{
    BoundedMemoryCharges, MemoryBudget, MemoryBudgetPort, MemoryCharge, MemoryExhausted,
    MemoryPermit,
};
use crate::RuntimeError;
use crate::sync::Arc;

/// Cloning the handle grants no access to the budget's counters or limits.
#[derive(Clone)]
pub(crate) struct BackingReservationPort {
    budget: Arc<MemoryBudget>,
    /// What each reservation leaves for others, in bytes.
    spared: u64,
}

impl BackingReservationPort {
    pub(crate) fn new(budget: Arc<MemoryBudget>) -> Self {
        Self { budget, spared: 0 }
    }

    /// A handle that reserves nothing once this share of the memory is in use.
    pub(crate) fn up_to(self, percent: u64) -> Self {
        let spared = (self.budget.capacity() / 100).saturating_mul(100_u64.saturating_sub(percent));
        Self { spared, ..self }
    }

    pub(crate) fn reserve(&self, capacity: usize) -> Result<MemoryPermit, RuntimeError> {
        let charge = charge_for(capacity)?;
        self.spare(charge.bytes())?;
        self.budget
            .try_acquire_batch(BoundedMemoryCharges::new(&[charge])?)?
            .split_exact(charge.bytes())
            .ok_or(RuntimeError::InvalidValue)
    }

    /// Lets a reservation cover an allocation that has grown to `capacity` bytes, or leaves it as
    /// it is.
    pub(crate) fn enlarge(
        &self,
        permit: &mut MemoryPermit,
        capacity: usize,
    ) -> Result<(), RuntimeError> {
        let growth = charge_for(capacity)?.bytes().saturating_sub(permit.bytes());
        self.spare(growth)?;
        permit.grow(growth)?;
        Ok(())
    }

    /// Checks that enough is left for others after `bytes` more are taken.
    fn spare(&self, bytes: u64) -> Result<(), MemoryExhausted> {
        let available = self.budget.available().saturating_sub(self.spared);
        if bytes > available {
            return Err(MemoryExhausted {
                requested: bytes,
                available,
            });
        }
        Ok(())
    }
}

fn charge_for(capacity: usize) -> Result<MemoryCharge, RuntimeError> {
    MemoryCharge::allocation(u64::try_from(capacity).map_err(|_| RuntimeError::Overflow)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cloned_ports_share_one_budget_and_release_only_their_own_reservations()
    -> Result<(), RuntimeError> {
        let charge = MemoryCharge::allocation(1)?;
        let budget = Arc::new(MemoryBudget::new(charge.bytes()));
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
    fn a_handle_can_leave_a_share_of_the_memory_for_others() -> Result<(), RuntimeError> {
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
