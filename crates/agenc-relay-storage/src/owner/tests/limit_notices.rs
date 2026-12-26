#![forbid(unsafe_code)]

//! How new limits reach the thread that owns the database.

use super::*;
use crate::engine::tests::EngineFixture;

/// The limit of the database that the thread works with.
fn limit_of(engine: &StorageEngine) -> Result<Option<u64>, StorageError> {
    Ok(engine.statistics()?.values().get(3).copied())
}

#[test]
fn new_limits_wake_the_owner_and_count_from_its_next_request() -> Result<(), StorageError> {
    let mut fixture = EngineFixture::create()?;
    let engine = fixture.engine_mut()?;
    let present = limit_of(engine)?.unwrap_or_default();
    let limits = |bytes| StorageRuntimeLimits::new(bytes, bytes, 10_000);
    let (requests, receiver) = sync_channel(1);
    let control = StorageControl {
        engine: engine.control(),
        requests,
    };
    let mut state = OwnerState::new();
    let larger = [present + 1, present + 2];
    for bytes in larger {
        // The second time, the notice finds no room. The request that waits brings the limits too.
        control.set_limits(limits(bytes)?);
        assert_eq!(limit_of(engine)?, Some(present));
    }
    let step = owner_step(engine, &receiver, &mut state);
    assert_eq!(step, OwnerStep::Continue);
    assert_eq!(limit_of(engine)?, larger.last().copied());
    assert!(receiver.try_recv().is_err(), "one notice is enough");
    Ok(())
}
