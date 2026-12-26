//! How often the storage flushes the disk. Everybody who wants something stored waits for it.
#![forbid(unsafe_code)]

use std::ops::RangeInclusive;

use super::*;
use crate::disk_log::{DiskEvent, DiskLog};

#[derive(Debug, Eq, PartialEq)]
struct Flushes {
    /// Of the database because it has become longer.
    growths: usize,
    /// Of the database for everything else.
    transactions: usize,
    guards: usize,
    directories: usize,
}

/// Stores one small batch for each number, and counts.
fn store(
    engine: &mut StorageEngine,
    log: &DiskLog,
    batches: RangeInclusive<u8>,
) -> Result<Flushes, StorageError> {
    log.take();
    let mut length = engine.statistics()?.database_file_bytes;
    for batch in batches {
        commit_advancing(engine, batch)?;
    }
    let mut flushes = Flushes {
        growths: 0,
        transactions: 0,
        guards: 0,
        directories: 0,
    };
    for event in log.take() {
        match event {
            DiskEvent::SetLength(next) => {
                flushes.growths += usize::from(next > length);
                length = next;
            }
            DiskEvent::Flush => flushes.transactions += 1,
            DiskEvent::FlushGuard => flushes.guards += 1,
            DiskEvent::FlushDirectory => flushes.directories += 1,
            _ => {}
        }
    }
    flushes.transactions -= flushes.growths;
    Ok(flushes)
}

#[test]
fn sixty_four_small_batches_cost_a_flush_each_and_six_for_the_rest() -> Result<(), StorageError> {
    let mut fixture = EngineFixture::create()?;
    drop(fixture.engine.take());
    let log = DiskLog::new(&fixture.path);
    let faults = StorageFaultInjector::recording(log.clone());
    let mut engine = open_fixture_engine(&fixture.path, faults)?;
    let first = store(&mut engine, &log, 1..=64)?;
    // Four of the batches collect the freed pages, and one replaces the guard.
    let next = store(&mut engine, &log, 65..=128)?;
    let expected = Flushes {
        growths: 0,
        transactions: 64 + 4,
        guards: 1,
        directories: 1,
    };
    assert_eq!(next, expected);
    // The first one after a start also reserves nonces, and a small database has to grow.
    assert_eq!(first.transactions, expected.transactions + 1);
    assert!((1..=3).contains(&first.growths));
    Ok(())
}
