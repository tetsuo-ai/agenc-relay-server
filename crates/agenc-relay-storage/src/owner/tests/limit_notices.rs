#![forbid(unsafe_code)]

//! A limit change wakes the owner through the same queue that carries its other requests.
//! Replacing a reservation wakes it once.

use super::*;
use crate::engine::tests::EngineFixture;

const FIRST: TransactionId = TransactionId::from_bytes([1; 16]);
const SECOND: TransactionId = TransactionId::from_bytes([2; 16]);

/// A writer holding one reservation over a live engine's published sizes, with the owner's
/// side of the request queue left undrained.
fn undrained_writer() -> Result<
    (
        EngineFixture,
        StorageLimitWriter,
        Receiver<StorageRequest>,
        StorageRuntimeLimits,
    ),
    StorageError,
> {
    let mut fixture = EngineFixture::create()?;
    let engine = fixture.engine_mut()?;
    let statistics = engine.statistics()?;
    let values = statistics.values();
    let limits = StorageRuntimeLimits::new(values[3], values[5], 10_000)?;
    let (cell, reader) = storage_limit_pair(limits);
    engine.replace_runtime_limit_reader(reader);
    let (requests, receiver) = sync_channel(STORAGE_REQUEST_QUEUE_CAPACITY);
    let writer = StorageLimitWriter {
        limits: cell,
        requests,
    };
    writer.reserve(FIRST, limits)?;
    assert!(matches!(
        receiver.try_recv(),
        Ok(StorageRequest::LimitsChanged)
    ));
    Ok((fixture, writer, receiver, limits))
}

#[test]
fn replacing_a_reservation_wakes_the_owner_once() -> Result<(), StorageError> {
    let (_fixture, writer, receiver, limits) = undrained_writer()?;
    writer.replace_reservation(FIRST, SECOND, limits)?;
    assert!(matches!(
        receiver.try_recv(),
        Ok(StorageRequest::LimitsChanged)
    ));
    assert!(receiver.try_recv().is_err());
    writer.rollback(SECOND)
}

#[test]
fn replacing_an_unknown_reservation_is_refused_and_queues_nothing() -> Result<(), StorageError> {
    let (_fixture, writer, receiver, limits) = undrained_writer()?;
    assert!(writer.replace_reservation(SECOND, FIRST, limits).is_err());
    assert!(receiver.try_recv().is_err());
    Ok(())
}
