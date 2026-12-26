//! The integrity checkpoint and the manifests behind it have to fit together.
#![forbid(unsafe_code)]

use super::*;

const ZERO: StorageDigest = StorageDigest::from_bytes([0; 32]);

fn replace_checkpoint(
    engine: &mut StorageEngine,
    key_sequence: u64,
    tbs: IntegrityCheckpointTbs,
) -> Result<(), StorageError> {
    let checkpoint = IntegrityCheckpoint::new(tbs)?;
    let key = StoredKey::new(key_sequence.to_be_bytes().to_vec())?;
    let encoded = StorageSealContext::new(
        &engine.master_key,
        engine.binding,
        engine.header.tbs().storage_key_generation,
    )?
    .seal(
        TableId::IntegrityCheckpoint,
        1,
        [29; 24],
        &key,
        &checkpoint.encode()?,
    )?
    .encode()?;
    commit_rows(
        engine,
        &[RedbWrite {
            table: TableId::IntegrityCheckpoint,
            key: key.as_bytes(),
            value: Some(&encoded),
        }],
    )?;
    let mut state = *engine.state_meta.tbs();
    state.checkpoint_manifest_sequence = key_sequence;
    state.checkpoint_hash = checkpoint.checkpoint_hash();
    authenticate_state(engine, state)
}

#[test]
fn integrity_ledger_rejects_each_genesis_anchor_mismatch() -> Result<(), StorageError> {
    let baseline = EngineFixture::create()?;
    baseline.engine()?.verify_integrity_ledger()?;
    drop(baseline);

    for changed in 0..2 {
        let mut fixture = EngineFixture::create()?;
        let mut checkpoint = active_checkpoint(fixture.engine()?)?;
        match changed {
            0 => checkpoint.previous_checkpoint_hash = StorageDigest::from_bytes([31; 32]),
            _ => checkpoint.cut_manifest_hash = StorageDigest::from_bytes([32; 32]),
        }
        replace_checkpoint(fixture.engine_mut()?, 0, checkpoint)?;
        assert_eq!(
            fixture.engine()?.verify_integrity_ledger(),
            Err(StorageError::StaleState)
        );
    }
    Ok(())
}

#[test]
fn integrity_ledger_rejects_each_checkpoint_to_state_anchor_mismatch() -> Result<(), StorageError> {
    for changed in 0..3 {
        let mut fixture = EngineFixture::create()?;
        let engine = fixture.engine_mut()?;
        let mut state = *engine.state_meta.tbs();
        match changed {
            0 => state.latest_manifest_hash = StorageDigest::from_bytes([33; 32]),
            1 => state.state_generation += 1,
            _ => state.checkpoint_hash = StorageDigest::from_bytes([34; 32]),
        }
        authenticate_state(engine, state)?;
        assert_eq!(
            engine.verify_integrity_ledger(),
            Err(StorageError::StaleState)
        );
    }
    Ok(())
}

#[test]
fn commit_numbers_of_manifests_may_leave_gaps_but_must_grow() -> Result<(), StorageError> {
    let mut fixture = EngineFixture::create()?;
    let engine = fixture.engine_mut()?;
    commit_advancing(engine, 1)?;
    commit_advancing(engine, 2)?;
    assert_eq!(active_manifest(engine)?.storage_commit_sequence, 2);

    for (manifest_commit, state_commit, expected) in [
        (2, 2, Ok(())),
        (2, 7, Ok(())),
        (5, 5, Ok(())),
        (5, 7, Ok(())),
        (1, 7, Err(StorageError::StaleState)),
        (0, 7, Err(StorageError::StaleState)),
        (5, 4, Err(StorageError::StaleState)),
    ] {
        let mut manifest = active_manifest(engine)?;
        manifest.storage_commit_sequence = manifest_commit;
        replace_manifest(engine, manifest)?;
        let state = StateMetaTbs {
            storage_commit_sequence: state_commit,
            ..*engine.state_meta.tbs()
        };
        authenticate_state(engine, state)?;
        assert_eq!(engine.verify_integrity_ledger(), expected);
    }
    Ok(())
}

#[test]
fn integrity_ledger_rejects_non_genesis_shape_and_tracked_digest_mismatches()
-> Result<(), StorageError> {
    let mut fixture = EngineFixture::create()?;
    let mut checkpoint = active_checkpoint(fixture.engine()?)?;
    checkpoint.installation_storage_commit_sequence = 1;
    replace_checkpoint(fixture.engine_mut()?, 0, checkpoint)?;
    assert_eq!(
        fixture.engine()?.verify_integrity_ledger(),
        Err(StorageError::StaleState)
    );
    drop(fixture);

    for missing_installation_or_predecessor in [true, false] {
        let mut fixture = EngineFixture::create()?;
        let engine = fixture.engine_mut()?;
        let mut state = *engine.state_meta.tbs();
        state.manifest_sequence = 1;
        authenticate_state(engine, state)?;
        let mut checkpoint = active_checkpoint(fixture.engine()?)?;
        checkpoint.cut_storage_commit_sequence = 1;
        checkpoint.cut_manifest_sequence = 1;
        checkpoint.installation_manifest_sequence = 1;
        checkpoint.previous_checkpoint_hash = if missing_installation_or_predecessor {
            StorageDigest::from_bytes([35; 32])
        } else {
            ZERO
        };
        checkpoint.installation_storage_commit_sequence = if missing_installation_or_predecessor {
            0
        } else {
            1
        };
        replace_checkpoint(fixture.engine_mut()?, 1, checkpoint)?;
        assert_eq!(
            fixture.engine()?.verify_integrity_ledger(),
            Err(StorageError::StaleState)
        );
    }

    let mut fixture = EngineFixture::create()?;
    let mut checkpoint = active_checkpoint(fixture.engine()?)?;
    checkpoint.tracked_state_digest = StorageDigest::from_bytes([36; 32]);
    replace_checkpoint(fixture.engine_mut()?, 0, checkpoint)?;
    assert_eq!(
        fixture.engine()?.verify_integrity_ledger(),
        Err(StorageError::StaleState)
    );
    drop(fixture);

    let mut fixture = EngineFixture::create()?;
    let mut checkpoint = active_checkpoint(fixture.engine()?)?;
    checkpoint.tracked_record_count += 1;
    replace_checkpoint(fixture.engine_mut()?, 0, checkpoint)?;
    assert_eq!(
        fixture.engine()?.verify_integrity_ledger(),
        Err(StorageError::StaleState)
    );
    Ok(())
}

#[test]
fn the_commit_of_a_checkpoint_has_its_place_among_the_manifests() -> Result<(), StorageError> {
    // Commit 1 is manifest 1, commit 2 installs the checkpoint, commit 3 is manifest 2.
    let mut fixture = EngineFixture::create()?;
    let engine = fixture.engine_mut()?;
    commit_advancing(engine, 1)?;
    engine.checkpoint_now()?;
    commit_advancing(engine, 2)?;
    engine.verify_integrity_ledger()?;
    let installed = active_checkpoint(engine)?;
    assert_eq!(
        (
            installed.cut_storage_commit_sequence,
            installed.installation_storage_commit_sequence,
            installed.installation_manifest_sequence,
        ),
        (1, 2, 1)
    );

    for (commit, manifest) in [(1, 1), (3, 1), (2, 2), (4, 2)] {
        let mut checkpoint = installed;
        checkpoint.installation_storage_commit_sequence = commit;
        checkpoint.installation_manifest_sequence = manifest;
        replace_checkpoint(engine, 1, checkpoint)?;
        assert_eq!(
            engine.verify_integrity_ledger(),
            Err(StorageError::StaleState)
        );
    }
    replace_checkpoint(engine, 1, installed)?;
    engine.verify_integrity_ledger()
}

#[test]
fn integrity_ledger_rejects_installation_sequence_beyond_the_state_head() -> Result<(), StorageError>
{
    let mut fixture = EngineFixture::create()?;
    let mut checkpoint = active_checkpoint(fixture.engine()?)?;
    checkpoint.installation_manifest_sequence = 1;
    replace_checkpoint(fixture.engine_mut()?, 0, checkpoint)?;
    assert_eq!(
        fixture.engine()?.verify_integrity_ledger(),
        Err(StorageError::StaleState)
    );
    Ok(())
}

#[test]
fn integrity_ledger_rejects_every_manifest_chain_field_independently() -> Result<(), StorageError> {
    for changed in 0..7 {
        let mut fixture = EngineFixture::create()?;
        let engine = fixture.engine_mut()?;
        let first = advancing_batch(engine, 247)?;
        assert!(matches!(engine.commit(first), CommitOutcome::Committed(_)));
        let second = advancing_batch(engine, 248)?;
        assert!(matches!(engine.commit(second), CommitOutcome::Committed(_)));
        let mut manifest = active_manifest(engine)?;
        match changed {
            0 => manifest.database_instance_id = DatabaseId::from_bytes([249; 16]),
            1 => manifest.manifest_sequence += 1,
            2 => manifest.previous_manifest_hash = StorageDigest::from_bytes([250; 32]),
            3 => manifest.previous_state_generation += 1,
            4 => manifest.storage_commit_sequence += 1,
            5 => {
                manifest.resulting_state_generation = manifest
                    .previous_state_generation
                    .checked_sub(1)
                    .ok_or(StorageError::Overflow)?;
            }
            _ => {
                manifest.resulting_state_generation = manifest
                    .previous_state_generation
                    .checked_add(2)
                    .ok_or(StorageError::Overflow)?;
            }
        }
        replace_manifest(engine, manifest)?;
        assert_eq!(
            engine.verify_integrity_ledger(),
            Err(StorageError::StaleState)
        );
    }
    Ok(())
}

#[test]
fn a_ledger_with_a_third_checkpoint_is_refused() -> Result<(), StorageError> {
    let mut fixture = EngineFixture::create()?;
    let engine = fixture.engine_mut()?;
    let placeholder = vec![0_u8; crate::MIN_SEALED_RECORD_BYTES];
    for (key, expected) in [(1_u64, Ok(())), (2, Err(StorageError::LimitExceeded))] {
        commit_rows(
            engine,
            &[RedbWrite {
                table: TableId::IntegrityCheckpoint,
                key: &key.to_be_bytes(),
                value: Some(&placeholder),
            }],
        )?;
        assert_eq!(engine.verify_integrity_ledger(), expected);
    }
    Ok(())
}
