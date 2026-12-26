//! What several threads share.

pub(crate) use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};

/// Locks a mutex, also if a thread has panicked with the lock. The panic ends the relay, so that
/// nobody has to deal with it here.
pub(crate) fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}
