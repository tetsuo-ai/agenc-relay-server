//! Memory that somebody has taken from the budget.

use agenc_relay_client_wire::{OutputBudget, RenderError};

use super::{FreeBytes, allocation_charge};
use crate::RuntimeError;
use crate::sync::Arc;

/// Bytes of the budget. They come back when this is dropped.
#[must_use = "the bytes of a permit that is dropped are free again"]
pub struct MemoryPermit {
    bytes: u64,
    free: Arc<FreeBytes>,
}

impl MemoryPermit {
    /// Stands for bytes that have just been taken out of the free ones.
    pub(super) fn new(bytes: u64, free: Arc<FreeBytes>) -> Self {
        Self { bytes, free }
    }

    /// How many bytes these are.
    #[must_use]
    pub const fn bytes(&self) -> u64 {
        self.bytes
    }

    /// Takes so many bytes more from the budget, or none if there are fewer.
    pub(crate) fn grow(&mut self, bytes: u64) -> Result<(), RuntimeError> {
        self.free.take(bytes)?;
        self.bytes += bytes;
        Ok(())
    }

    /// Makes a permit of its own of so many bytes, if there are as many.
    pub fn split(&mut self, bytes: u64) -> Option<Self> {
        self.bytes = self.bytes.checked_sub(bytes)?;
        Some(Self::new(bytes, Arc::clone(&self.free)))
    }
}

impl Drop for MemoryPermit {
    fn drop(&mut self) {
        self.free.give_back(self.bytes);
    }
}

/// Each line that is written takes its part of the memory.
impl OutputBudget for MemoryPermit {
    type Permit = Self;

    fn try_reserve_exact(&mut self, bytes: usize) -> Result<Self, RenderError> {
        self.split(allocation_charge(bytes))
            .ok_or(RenderError::ReservationFailed)
    }
}

#[cfg(test)]
mod tests {
    use super::super::MemoryBudget;
    use super::*;

    #[test]
    fn every_byte_of_a_permit_and_of_its_parts_comes_back_once() -> Result<(), RuntimeError> {
        let budget = MemoryBudget::new(10_000);
        let mut permit = budget.try_acquire(8_192)?;
        assert!(permit.split(8_193).is_none());
        let part = permit.split(4_096).ok_or(RuntimeError::InvalidValue)?;
        assert_eq!((permit.bytes(), part.bytes()), (4_096, 4_096));
        assert_eq!(budget.available(), 1_808);
        drop(part);
        assert_eq!(budget.available(), 5_904);
        drop(permit);
        assert_eq!(budget.available(), 10_000);
        Ok(())
    }

    #[test]
    fn a_permit_grows_by_what_the_budget_still_has() -> Result<(), RuntimeError> {
        let budget = MemoryBudget::new(10_000);
        let mut permit = budget.try_acquire(4_096)?;
        permit.grow(5_000)?;
        assert_eq!((permit.bytes(), budget.available()), (9_096, 904));
        assert_eq!(permit.grow(905), Err(RuntimeError::MemoryExhausted));
        assert_eq!((permit.bytes(), budget.available()), (9_096, 904));
        drop(permit);
        assert_eq!(budget.available(), 10_000);
        Ok(())
    }

    #[test]
    fn a_line_takes_what_its_bytes_cost_and_no_more_than_there_is() -> Result<(), RuntimeError> {
        let budget = MemoryBudget::new(20_000);
        let mut memory = budget.try_acquire(allocation_charge(8_703))?;
        let line = memory.try_reserve_exact(8_703);
        assert_eq!(line.map(|line| line.bytes()), Ok(12_288));
        for bytes in [1, usize::MAX] {
            let refused = memory.try_reserve_exact(bytes);
            assert_eq!(refused.err(), Some(RenderError::ReservationFailed));
        }
        Ok(())
    }
}
