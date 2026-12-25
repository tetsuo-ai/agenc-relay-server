//! How nonces are reserved in blocks and what that costs.
#![forbid(unsafe_code)]

use super::*;

/// Counts how often the fault sites of all disk syncs are passed while `work` runs.
fn disk_syncs(
    work: impl Fn(&mut StorageEngine) -> Result<(), StorageError>,
) -> Result<u64, StorageError> {
    let mut syncs = 0;
    for site in [
        StorageFaultSite::DatabaseSync,
        StorageFaultSite::GuardFileSync,
        StorageFaultSite::GuardDirectorySync,
    ] {
        let boundary = StorageFaultBoundary::Before;
        let faults = StorageFaultInjector::new(StorageFaultCase { site, boundary }, u64::MAX)?;
        let mut fixture = EngineFixture::create_with_faults(faults.clone())?;
        let engine = fixture.engine_mut()?;
        commit_advancing(engine, 1)?;
        let before = faults.observed()?;
        work(engine)?;
        syncs += faults.observed()? - before;
    }
    Ok(syncs)
}

fn use_up_block(engine: &mut StorageEngine, left: u64) {
    engine.nonces_drawn = engine.reservation.tbs().nonces_reserved - left;
}

#[test]
fn a_small_batch_needs_five_disk_syncs_and_a_new_block_four_more() -> Result<(), StorageError> {
    // Two syncs of its transaction, two of the guard and one of the deferred cleanup.
    let commit = |engine: &mut StorageEngine| commit_advancing(engine, 2).map(|_| ());
    assert_eq!(disk_syncs(commit)?, 5);
    assert_eq!(
        disk_syncs(|engine| {
            use_up_block(engine, 0);
            commit(engine)
        })?,
        9
    );
    Ok(())
}

#[test]
fn batches_draw_from_one_block_until_it_is_used_up() -> Result<(), StorageError> {
    let mut fixture = EngineFixture::create()?;
    let engine = fixture.engine_mut()?;
    let created = engine.reservation.tbs().nonces_reserved;
    assert_eq!(engine.nonces_drawn, created);

    // An insertion seals its row, the manifest and the StateMeta.
    for byte in 1..=3 {
        commit_advancing(engine, byte)?;
        assert_eq!(engine.nonces_drawn, created + 3 * u64::from(byte));
        assert_eq!(
            engine.reservation.tbs().nonces_reserved,
            created + NONCE_BLOCK
        );
    }
    use_up_block(engine, 3);
    commit_advancing(engine, 4)?;
    assert_eq!(engine.nonces_drawn, created + NONCE_BLOCK);
    assert_eq!(
        engine.reservation.tbs().nonces_reserved,
        created + NONCE_BLOCK
    );

    // A batch that needs more than what is left takes the rest and the start of the next block.
    use_up_block(engine, 1);
    commit_advancing(engine, 5)?;
    assert_eq!(engine.nonces_drawn, created + NONCE_BLOCK + 2);
    assert_eq!(
        engine.reservation.tbs().nonces_reserved,
        created + 2 * NONCE_BLOCK
    );
    assert_eq!(
        engine.statistics()?.values().get(9),
        Some(&(created + 2 * NONCE_BLOCK))
    );

    // Whatever one operation needs is reserved at once.
    let needed = created + 5 * NONCE_BLOCK + 7;
    let mut allowance = engine.operation_allowance(2)?;
    engine
        .reserve_nonces(needed, &mut allowance)
        .map_err(|_| StorageError::Unavailable)?;
    assert_eq!(engine.reservation.tbs().nonces_reserved, needed);
    fixture.reopen()?;
    assert_eq!(fixture.engine()?.nonces_drawn, needed);
    Ok(())
}

#[test]
fn the_last_nonces_are_used_and_then_every_write_is_refused() -> Result<(), StorageError> {
    let mut fixture = EngineFixture::create()?;
    let engine = fixture.engine_mut()?;
    let mut allowance = engine.operation_allowance(2)?;
    engine
        .reserve_nonces(MAX_NONCE_DRAWS - 3, &mut allowance)
        .map_err(|_| StorageError::Unavailable)?;
    use_up_block(engine, 0);
    commit_advancing(engine, 1)?;
    assert_eq!(engine.nonces_drawn, MAX_NONCE_DRAWS);
    assert_eq!(engine.reservation.tbs().nonces_reserved, MAX_NONCE_DRAWS);

    for restart in [false, true] {
        if restart {
            fixture.reopen()?;
        }
        let engine = fixture.engine_mut()?;
        assert_eq!(
            commit_advancing(engine, 2).err(),
            Some(StorageError::LimitExceeded)
        );
        assert!(matches!(
            run_checkpoint(engine),
            CheckpointOutcome::Rejected(StorageError::LimitExceeded)
        ));
        assert!(
            engine
                .open_row(TableId::Account, &account_key_for_test(1)?)?
                .is_some()
        );
        engine.verify_completely()?;
    }
    Ok(())
}
