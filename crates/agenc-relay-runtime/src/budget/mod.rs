//! The memory that the relay counts. Connections, the lines that wait for clients, answers to
//! questions and large objects take a permit from one budget before they take memory. The bytes come
//! back when the permit is dropped, which is when the memory is free again.

mod backing_reservation;
mod permit;

pub use agenc_relay_config::{
    ADMIN_CONNECTION_BASE_BYTES, ALLOCATION_BOOKKEEPING_BYTES, CLIENT_CONNECTION_BASE_BYTES,
    MEMORY_QUANTUM_BYTES, TLS_SETUP_INCREMENT_BYTES, WEBSOCKET_SETUP_INCREMENT_BYTES,
};
pub(crate) use backing_reservation::BackingReservationPort;
pub use permit::MemoryPermit;

use crate::RuntimeError;
use crate::admission::{OverloadClass, OverloadState};
use crate::sync::{Arc, Mutex, lock};

/// What an allocation of this many bytes costs. If no number can tell, it is more than there is.
#[must_use]
pub const fn allocation_charge(bytes: usize) -> u64 {
    match agenc_relay_config::allocation_charge(bytes as u64) {
        Some(charge) => charge,
        None => u64::MAX,
    }
}

/// The bytes that nobody has a permit for.
struct FreeBytes(Mutex<u64>);

impl FreeBytes {
    fn take(&self, bytes: u64) -> Result<(), RuntimeError> {
        let mut free = lock(&self.0);
        *free = free
            .checked_sub(bytes)
            .ok_or(RuntimeError::MemoryExhausted)?;
        Ok(())
    }

    /// Only permits do this, with the bytes that they have taken.
    fn give_back(&self, bytes: u64) {
        *lock(&self.0) += bytes;
    }
}

/// The memory that all connections share.
pub struct MemoryBudget {
    capacity: u64,
    free: Arc<FreeBytes>,
    overload: Mutex<OverloadState>,
}

impl MemoryBudget {
    /// A budget of so many bytes.
    #[must_use]
    pub fn new(capacity: u64) -> Self {
        Self {
            capacity,
            free: Arc::new(FreeBytes(Mutex::new(capacity))),
            overload: Mutex::new(OverloadState::new()),
        }
    }

    /// All bytes, free or not.
    #[must_use]
    pub const fn capacity(&self) -> u64 {
        self.capacity
    }

    /// The bytes that nobody has a permit for.
    #[must_use]
    pub fn available(&self) -> u64 {
        *lock(&self.free.0)
    }

    /// The bytes of all permits.
    #[must_use]
    pub fn charged(&self) -> u64 {
        self.capacity - self.available()
    }

    /// Takes so many bytes, or none if there are fewer.
    pub fn try_acquire(&self, bytes: u64) -> Result<MemoryPermit, RuntimeError> {
        self.free.take(bytes)?;
        Ok(MemoryPermit::new(bytes, Arc::clone(&self.free)))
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

#[cfg(test)]
mod tests {
    use agenc_relay_config::{
        CRYPTO_WORKER_THREADS, LimitKey, LimitValues, MEMORY_BUDGET_BYTES, memory_pool,
    };

    use super::*;

    #[test]
    fn an_allocation_that_cannot_be_counted_costs_more_than_there_is() {
        assert_eq!(allocation_charge(0), 0);
        assert_eq!(allocation_charge(1), MEMORY_QUANTUM_BYTES);
        assert_eq!(allocation_charge(usize::MAX), u64::MAX);
    }

    #[test]
    fn memory_is_taken_whole_or_not_at_all_and_comes_back() -> Result<(), RuntimeError> {
        let budget = MemoryBudget::new(100_000);
        let permit = budget.try_acquire(60_000)?;
        assert_eq!((permit.bytes(), budget.charged()), (60_000, 60_000));
        let refused = budget.try_acquire(40_001);
        assert_eq!(refused.err(), Some(RuntimeError::MemoryExhausted));
        assert_eq!(budget.available(), 40_000);
        let rest = budget.try_acquire(40_000)?;
        assert_eq!(budget.available(), 0);
        drop((permit, rest));
        assert_eq!(budget.available(), budget.capacity());
        Ok(())
    }

    #[test]
    fn the_default_budget_is_enough_for_all_clients_of_the_default_limit() {
        let pool = memory_pool(MEMORY_BUDGET_BYTES.default, CRYPTO_WORKER_THREADS.default);
        let clients = LimitValues::defaults().get(LimitKey::ClientConnections);
        let charged = clients * CLIENT_CONNECTION_BASE_BYTES;
        let class = pool.map(|pool| OverloadState::new().classify(charged, pool));
        assert_eq!(class, Some(OverloadClass::Normal));
    }
}
