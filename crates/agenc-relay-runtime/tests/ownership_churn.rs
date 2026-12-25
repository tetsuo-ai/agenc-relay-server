#![forbid(unsafe_code)]

//! What many short-lived connections take, they give back.

use std::error::Error;

use agenc_relay_runtime::budget::{
    BoundedMemoryCharges, MemoryBudget, MemoryBudgetPort as _, MemoryCharge,
};
use agenc_relay_runtime::cancel::CancellationToken;

type TestResult = Result<(), Box<dyn Error>>;

#[test]
fn tokens_and_memory_return_to_their_owners() -> TestResult {
    let root = CancellationToken::root();
    let budget = MemoryBudget::new(1 << 20);
    let charge = MemoryCharge::allocation(8_703)?;
    for _ in 0..10_000 {
        let _token = root.child()?;
        let permit = budget.try_acquire_batch(BoundedMemoryCharges::new(&[charge])?)?;
        assert_eq!(permit.total(), charge.bytes());
    }
    assert_eq!(root.live_children(), 0);
    assert_eq!(budget.available(), budget.capacity());
    Ok(())
}
