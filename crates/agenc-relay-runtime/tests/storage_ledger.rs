#![forbid(unsafe_code)]

//! The ledger that the storage bridge shares with its thread, used by two threads in every order
//! that they can take. For this the source of the bridge is compiled once more, with the locks of
//! loom in place of those of the standard library.

/// The locks, under the names that the source of the bridge uses.
pub mod sync {
    pub use loom::sync::{Arc, Mutex, MutexGuard};

    /// Locks, also when a thread has panicked with the lock.
    pub fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
        mutex
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

pub use agenc_relay_runtime::{RuntimeError, bridge};

#[allow(dead_code)]
#[path = "../src/bridge/storage.rs"]
pub mod storage;

use agenc_relay_types::TransactionId;
use loom::thread;
use storage::{BridgeFailure, CompletionLedger};
use sync::Arc;

const FIRST: TransactionId = TransactionId::from_bytes([1; 16]);
const SECOND: TransactionId = TransactionId::from_bytes([2; 16]);

fn in_every_order(check: fn()) {
    let mut model = loom::model::Builder::new();
    // The environment could set a limit.
    model.preemption_bound = None;
    model.checkpoint_file = None;
    model.check(check);
}

#[test]
fn only_one_of_two_submissions_with_the_same_id_is_taken() {
    in_every_order(|| {
        let ledger = Arc::new(CompletionLedger::new());
        let other = Arc::clone(&ledger);
        let other = thread::spawn(move || other.begin(FIRST));
        let results = [ledger.begin(FIRST), other.join().unwrap()];
        assert!(results.contains(&Ok(())));
        assert!(results.contains(&Err(BridgeFailure::DuplicateTransaction)));
        assert_eq!(ledger.in_flight(), 1);
        assert_eq!(ledger.failure(), Some(BridgeFailure::DuplicateTransaction));
    });
}

#[test]
fn nothing_is_taken_after_the_bridge_has_failed() {
    in_every_order(|| {
        let ledger = Arc::new(CompletionLedger::new());
        let bridge = Arc::clone(&ledger);
        let bridge = thread::spawn(move || bridge.fail(BridgeFailure::SenderLost));
        let submitted = ledger.begin(FIRST);
        bridge.join().unwrap();
        let failed = Err(BridgeFailure::SenderLost);
        assert!(submitted.is_ok() || submitted == failed);
        assert_eq!(ledger.in_flight(), usize::from(submitted.is_ok()));
        assert_eq!(ledger.begin(SECOND), failed);
    });
}
