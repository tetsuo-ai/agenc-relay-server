//! Integrity checkpoints: what a scan covers, what the installation requires, when the next one
//! starts, and what becomes of the manifests that it replaces.
#![forbid(unsafe_code)]

use super::*;
use crate::redb_store::REPLACED_MANIFESTS_DELETED;

/// Starts a checkpoint that reads `rows` rows in a slice.
fn start(engine: &mut StorageEngine, rows: usize) -> Result<(), StorageError> {
    engine.start_checkpoint();
    engine.set_checkpoint_slice_rows(rows)
}

fn finish_scan(engine: &mut StorageEngine) {
    while engine.checkpoint_is_scanning() {
        engine.service_checkpoint();
    }
}

fn installed(outcome: CheckpointOutcome) -> Result<CheckpointReceipt, StorageError> {
    match outcome {
        CheckpointOutcome::Installed(receipt) => Ok(receipt),
        CheckpointOutcome::Rejected(error) => Err(error),
        CheckpointOutcome::NotNeeded | CheckpointOutcome::Indeterminate => {
            Err(StorageError::Unavailable)
        }
    }
}

fn commit_one(engine: &mut StorageEngine, mutation: RecordMutation) -> Result<(), StorageError> {
    match engine.commit(batch_with(engine, mutation)?) {
        CommitOutcome::Committed(_) => Ok(()),
        CommitOutcome::Rejected(error) => Err(error),
        CommitOutcome::Indeterminate => Err(StorageError::Unavailable),
    }
}

/// Gives an account that exists another content.
fn replace(engine: &mut StorageEngine, byte: u8) -> Result<(), StorageError> {
    let key = account_key_for_test(byte)?;
    let before = existing_record(engine, TableId::Account, &key)?;
    let mutation = RecordMutation::put(
        TableId::Account,
        key,
        1,
        Some(before),
        account_plaintext(2)?,
    )?;
    commit_one(engine, mutation)
}

fn delete(engine: &mut StorageEngine, byte: u8) -> Result<(), StorageError> {
    let key = account_key_for_test(byte)?;
    let before = existing_record(engine, TableId::Account, &key)?;
    commit_one(
        engine,
        RecordMutation::delete(TableId::Account, key, before),
    )
}

/// Returns the numbers of the manifests that are stored.
fn stored_manifests(engine: &StorageEngine) -> Result<Vec<u64>, StorageError> {
    let mut numbers = Vec::new();
    engine
        .store
        .visit_table(TableId::IntegrityManifest, u64::MAX, |key, _record| {
            let number = key.try_into().map_err(|_| StorageError::InvalidEncoding)?;
            numbers.push(u64::from_be_bytes(number));
            Ok(())
        })?;
    Ok(numbers)
}

#[test]
fn a_checkpoint_covers_its_cut_whatever_changes_while_it_reads() -> Result<(), StorageError> {
    let mut fixture = EngineFixture::create()?;
    let engine = fixture.engine_mut()?;
    for byte in [10, 20, 30, 40, 50, 60, 70, 80] {
        commit_advancing(engine, byte)?;
    }
    let cut = *engine.state_meta.tbs();
    let rows_of_the_cut = engine.reconstruct_tracked_state(None)?;

    // Accounts come first and in the order of their numbers. After each slice of two, a row that
    // was read changes, and one that is still to be read.
    start(engine, 2)?;
    engine.service_checkpoint();
    commit_advancing(engine, 5)?;
    commit_advancing(engine, 45)?;
    engine.service_checkpoint();
    replace(engine, 10)?;
    replace(engine, 60)?;
    engine.service_checkpoint();
    delete(engine, 20)?;
    delete(engine, 80)?;
    assert!(engine.checkpoint_is_scanning());
    assert!(!engine.checkpoint_is_scanned());
    finish_scan(engine);
    assert!(engine.checkpoint_is_scanned());
    commit_advancing(engine, 15)?;

    let head = *engine.state_meta.tbs();
    let receipt = installed(engine.install_checkpoint())?;
    assert_eq!(receipt.cut_manifest_sequence, cut.manifest_sequence);
    assert_eq!(
        receipt.installation_manifest_sequence,
        cut.manifest_sequence + 7
    );
    assert_eq!(
        receipt.storage_commit_sequence,
        head.storage_commit_sequence + 1
    );
    assert_eq!(receipt.state_generation, head.state_generation);
    let checkpoint = active_checkpoint(engine)?;
    assert_eq!(
        (
            checkpoint.tracked_record_count,
            checkpoint.tracked_state_digest,
            checkpoint.cut_storage_commit_sequence,
        ),
        (
            rows_of_the_cut.record_count,
            rows_of_the_cut.digest,
            cut.storage_commit_sequence,
        )
    );

    // A start undoes the seven batches behind the cut and finds the rows of the checkpoint.
    engine.verify_completely()?;
    fixture.reopen()?;
    fixture.engine_mut()?.verify_completely()
}

#[test]
fn an_installation_drops_the_manifests_up_to_its_cut_and_keeps_the_others()
-> Result<(), StorageError> {
    let mut fixture = EngineFixture::create()?;
    let engine = fixture.engine_mut()?;
    for byte in 1..=3 {
        commit_advancing(engine, byte)?;
    }
    engine.start_checkpoint();
    commit_advancing(engine, 4)?;
    finish_scan(engine);
    commit_advancing(engine, 5)?;
    installed(engine.install_checkpoint())?;
    assert_eq!(stored_manifests(engine)?, [4, 5]);

    // What the engine keeps in memory is what a start counts.
    let counted = |engine: &StorageEngine| {
        (
            engine.retained_manifest_count,
            engine.retained_manifest_bytes,
        )
    };
    let after = counted(engine);
    assert_eq!(after.0, 2);
    let state = *engine.state_meta.tbs();
    engine.startup_scan()?;
    fixture.reopen()?;
    let engine = fixture.engine_mut()?;
    assert_eq!(counted(engine), after);
    assert_eq!(*engine.state_meta.tbs(), state);

    // The next checkpoint covers the rest and has the last one before it.
    let previous = state.checkpoint_hash;
    installed(run_checkpoint(engine))?;
    assert_eq!(stored_manifests(engine)?, Vec::<u64>::new());
    assert_eq!(counted(engine), (0, 0));
    assert_eq!(
        active_checkpoint(engine)?.previous_checkpoint_hash,
        previous
    );
    engine.verify_completely()
}

#[test]
fn a_start_and_a_backup_pass_over_replaced_manifests_until_they_are_deleted()
-> Result<(), StorageError> {
    let mut fixture = EngineFixture::create()?;
    let directory = fixture.path().join("backups");
    std::fs::create_dir(&directory).map_err(crate::filesystem_rejected)?;
    std::fs::set_permissions(
        &directory,
        <std::fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(0o700),
    )
    .map_err(crate::filesystem_rejected)?;
    let deleted = u64::try_from(REPLACED_MANIFESTS_DELETED).map_err(|_| StorageError::Overflow)?;
    let cut = deleted + 9;

    let engine = fixture.engine_mut()?;
    commit_advancing(engine, 1)?;
    for _ in 1..cut {
        replace(engine, 1)?;
    }
    // A start undoes all of them in one slice, not in a transaction each.
    let recovered = engine.startup_scan()?;
    assert_eq!(recovered.verification_scratch().transactions, 3);

    installed(run_checkpoint(engine))?;
    let rest = (deleted + 1..=cut).collect::<Vec<_>>();
    assert_eq!(stored_manifests(engine)?, rest);
    assert!(engine.replaced_manifests_left);
    assert_eq!(
        (
            engine.retained_manifest_count,
            engine.retained_manifest_bytes
        ),
        (0, 0)
    );
    engine.verify_completely()?;

    fixture.reopen()?;
    let engine = fixture.engine_mut()?;
    assert_eq!(engine.retained_manifest_count, 0);
    engine.verify_completely()?;
    engine.start_backup(
        BackupDestination::new(&directory, "beside.backup")?,
        SigningKey::from_seed(&[91; 64]),
        1,
        [92; 16],
    )?;
    while engine.service_backup()?.is_none() {}
    assert_eq!(stored_manifests(engine)?, rest);

    // The next batch deletes them and leaves its own.
    replace(engine, 1)?;
    assert_eq!(stored_manifests(engine)?, [cut + 1]);
    assert_eq!(engine.retained_manifest_count, 1);
    assert!(!engine.replaced_manifests_left);
    engine.verify_completely()?;
    fixture.reopen()?;
    fixture.engine_mut()?.verify_completely()
}

#[test]
fn a_checkpoint_is_due_at_the_configured_number_but_well_before_the_hard_limits()
-> Result<(), StorageError> {
    let mut fixture = EngineFixture::create()?;
    let engine = fixture.engine_mut()?;
    assert!(!engine.checkpoint_due());
    for (configured, due) in [
        (MIN_CHECKPOINT_MANIFESTS, MIN_CHECKPOINT_MANIFESTS),
        (749_999, 749_999),
        (MAX_RETAINED_MANIFESTS, 750_000),
    ] {
        engine.limits.integrity_checkpoint_manifests = configured;
        engine.schedule_checkpoint();
        engine.retained_manifest_count = due - 1;
        assert!(!engine.checkpoint_due());
        engine.retained_manifest_count = due;
        assert!(engine.checkpoint_due());
    }
    engine.limits.database_max_bytes = MAX_STORAGE_BYTES;
    engine.schedule_checkpoint();
    engine.retained_manifest_count = 1;
    engine.retained_manifest_bytes = 3_221_225_471;
    assert!(!engine.checkpoint_due());
    engine.retained_manifest_bytes += 1;
    assert!(engine.checkpoint_due());
    Ok(())
}

/// Manifests count against the limit too, and a full database takes no new rows.
#[test]
fn a_checkpoint_is_due_when_a_64th_of_the_database_is_manifests() -> Result<(), StorageError> {
    let mut fixture = EngineFixture::create()?;
    let engine = fixture.engine_mut()?;
    for limit in [MIN_STORAGE_BYTES, 16 * MIN_STORAGE_BYTES] {
        engine.limits.database_max_bytes = limit;
        engine.schedule_checkpoint();
        engine.retained_manifest_bytes = limit / 64 - 1;
        assert!(!engine.checkpoint_due());
        engine.retained_manifest_bytes += 1;
        assert!(engine.checkpoint_due());
    }
    Ok(())
}

#[test]
fn a_refused_checkpoint_is_due_again_after_more_manifests_or_with_new_limits()
-> Result<(), StorageError> {
    const MORE_BYTES: u64 = 268_435_456;

    let mut fixture = EngineFixture::create()?;
    let engine = fixture.engine_mut()?;
    let limits = StorageRuntimeLimits::from_engine(engine.limits)?;
    let (writer, reader) = storage_limit_pair(limits);
    engine.replace_runtime_limit_reader(reader);
    commit_advancing(engine, 1)?;

    // So many manifests are not there, so the scan has nothing to compare its rows with.
    let count = MIN_CHECKPOINT_MANIFESTS;
    let bytes = engine.retained_manifest_bytes;
    engine.retained_manifest_count = count;
    assert!(engine.checkpoint_due());
    assert!(matches!(
        run_checkpoint(engine),
        CheckpointOutcome::Rejected(StorageError::StaleState)
    ));
    assert!(!engine.checkpoint_due());
    for (more, more_bytes, due) in [
        (MIN_CHECKPOINT_MANIFESTS - 1, 0, false),
        (MIN_CHECKPOINT_MANIFESTS, 0, true),
        (0, MORE_BYTES - 1, false),
        (0, MORE_BYTES, true),
    ] {
        engine.retained_manifest_count = count + more;
        engine.retained_manifest_bytes = bytes + more_bytes;
        assert_eq!(engine.checkpoint_due(), due, "{more}, {more_bytes}");
    }

    engine.retained_manifest_count = count;
    engine.retained_manifest_bytes = bytes;
    assert!(!engine.checkpoint_due());
    writer.activate(limits)?;
    assert!(engine.take_runtime_limit_change());
    assert!(engine.checkpoint_due());

    // An installed one counts from the start again.
    engine.retained_manifest_count = 1;
    assert!(matches!(
        run_checkpoint(engine),
        CheckpointOutcome::Installed(_)
    ));
    engine.retained_manifest_count = MIN_CHECKPOINT_MANIFESTS - 1;
    assert!(!engine.checkpoint_due());
    engine.retained_manifest_count = MIN_CHECKPOINT_MANIFESTS;
    assert!(engine.checkpoint_due());
    Ok(())
}

#[test]
fn a_batch_that_is_refused_at_a_hard_limit_starts_the_next_checkpoint() -> Result<(), StorageError>
{
    for (count, bytes) in [
        (MAX_RETAINED_MANIFESTS, 1),
        (1, MAX_RETAINED_MANIFEST_BYTES),
    ] {
        let mut fixture = EngineFixture::create()?;
        let engine = fixture.engine_mut()?;
        commit_advancing(engine, 1)?;
        let true_bytes = engine.retained_manifest_bytes;

        // A checkpoint is refused so late that the pause after it would last for ever.
        engine.retained_manifest_count = count;
        engine.retained_manifest_bytes = bytes;
        assert!(installed(run_checkpoint(engine)).is_err());
        assert!(!engine.checkpoint_due());
        let batch = EngineFixture::advancing_batch(engine, 2)?;
        assert!(matches!(
            engine.commit(batch),
            CommitOutcome::Rejected(StorageError::LimitExceeded)
        ));
        assert!(engine.checkpoint_due());

        engine.retained_manifest_count = 1;
        engine.retained_manifest_bytes = true_bytes;
        installed(run_checkpoint(engine))?;
        commit_advancing(engine, 2)?;
    }
    Ok(())
}

/// Changes one row of the account table without a batch.
type Damage = fn(&StorageEngine) -> Result<(), StorageError>;

#[test]
fn a_scan_finds_rows_that_are_lost_added_or_damaged() -> Result<(), StorageError> {
    fn write(engine: &StorageEngine, byte: u8, value: Option<&[u8]>) -> Result<(), StorageError> {
        commit_rows(
            engine,
            &[RedbWrite {
                table: TableId::Account,
                key: account_key_for_test(byte)?.as_bytes(),
                value,
            }],
        )
    }
    fn write_sealed(
        engine: &StorageEngine,
        byte: u8,
        plaintext: &[u8],
    ) -> Result<(), StorageError> {
        let key = account_key_for_test(byte)?;
        let sealed = engine
            .seal_context()?
            .seal(TableId::Account, 1, [31; 24], &key, plaintext)?;
        write(engine, byte, Some(&sealed.encode()?))
    }
    let cases: [(Damage, StorageError); 4] = [
        (|engine| write(engine, 2, None), StorageError::StaleState),
        (
            |engine| write_sealed(engine, 4, &account_plaintext(1)?),
            StorageError::StaleState,
        ),
        (
            |engine| {
                let key = account_key_for_test(2)?;
                let mut record = engine
                    .store
                    .read_record(TableId::Account, key.as_bytes())?
                    .ok_or(StorageError::StaleState)?;
                *record.last_mut().ok_or(StorageError::InvalidEncoding)? ^= 1;
                write(engine, 2, Some(&record))
            },
            StorageError::AuthenticationFailed,
        ),
        (
            // As long as the right one, but of a version that no start would read.
            |engine| {
                let mut plaintext = account_plaintext(1)?;
                *plaintext.first_mut().ok_or(StorageError::InvalidEncoding)? ^= 1;
                write_sealed(engine, 2, &plaintext)
            },
            StorageError::UnsupportedVersion,
        ),
    ];
    for (damage, expected) in cases {
        let mut fixture = EngineFixture::create()?;
        let engine = fixture.engine_mut()?;
        for byte in 1..=3 {
            commit_advancing(engine, byte)?;
        }
        let state = *engine.state_meta.tbs();
        let guard = engine.guard.complete_hash()?;
        damage(engine)?;
        assert_eq!(installed(run_checkpoint(engine)).err(), Some(expected));
        assert_eq!(*engine.state_meta.tbs(), state);
        assert_eq!(engine.guard.complete_hash()?, guard);
        assert_eq!(stored_manifests(engine)?, [1, 2, 3]);
        assert!(!engine.checkpoint_is_scanned());
        // Batches are stored as before.
        commit_advancing(engine, 9)?;
    }
    Ok(())
}

#[test]
fn a_scan_that_cannot_start_has_ended_with_its_error() -> Result<(), StorageError> {
    let mut fixture = EngineFixture::create()?;
    let engine = fixture.engine_mut()?;
    commit_advancing(engine, 1)?;
    // The control rows alone are larger than what the state says about the whole database.
    commit_rows(
        engine,
        &[RedbWrite {
            table: TableId::IntegrityCheckpoint,
            key: &9_u64.to_be_bytes(),
            value: Some(&[0; 100_000]),
        }],
    )?;
    engine.start_checkpoint();
    assert!(engine.checkpoint_is_scanned());
    assert_eq!(
        installed(engine.install_checkpoint()).err(),
        Some(StorageError::StaleState)
    );
    Ok(())
}

#[test]
fn an_installation_needs_a_scanned_cut_that_the_present_state_follows() -> Result<(), StorageError>
{
    let mut fixture = EngineFixture::create()?;
    let engine = fixture.engine_mut()?;
    commit_advancing(engine, 1)?;
    commit_advancing(engine, 2)?;
    let refused = |engine: &mut StorageEngine| installed(engine.install_checkpoint()).err();

    engine.service_checkpoint();
    assert_eq!(refused(engine), Some(StorageError::StaleState));
    engine.start_checkpoint();
    assert_eq!(refused(engine), Some(StorageError::StaleState));

    let state = *engine.state_meta.tbs();
    for changed in 0..4 {
        engine.start_checkpoint();
        finish_scan(engine);
        let mut next = state;
        match changed {
            0 => next.manifest_sequence -= 1,
            1 => next.checkpoint_manifest_sequence += 1,
            2 => next.checkpoint_hash = StorageDigest::from_bytes([42; 32]),
            // The state of the cut names another manifest than the one that is stored.
            _ => {
                let mut manifest = active_manifest(engine)?;
                manifest.storage_commit_sequence += 1;
                replace_manifest(engine, manifest)?;
                next = *engine.state_meta.tbs();
            }
        }
        authenticate_state(engine, next)?;
        assert_eq!(refused(engine), Some(StorageError::StaleState), "{changed}");
        assert_eq!(*engine.state_meta.tbs(), next);
        authenticate_state(engine, state)?;
    }
    Ok(())
}

#[test]
fn a_checkpoint_that_would_cover_nothing_new_is_not_made() -> Result<(), StorageError> {
    let mut fixture = EngineFixture::create()?;
    let engine = fixture.engine_mut()?;
    assert!(!engine.checkpoint_cut_would_advance());
    let cut = *engine.state_meta.tbs();
    engine.checkpoint_now()?;
    assert_eq!(*engine.state_meta.tbs(), cut);

    commit_advancing(engine, 1)?;
    engine.checkpoint_now()?;
    let once = *engine.state_meta.tbs();
    assert_eq!(once.checkpoint_manifest_sequence, 1);
    engine.checkpoint_now()?;
    assert_eq!(*engine.state_meta.tbs(), once);
    Ok(())
}

/// It takes manifests away, so it is the first help for a database that is full.
#[test]
fn a_checkpoint_is_installed_whatever_the_limits_are() -> Result<(), StorageError> {
    let mut fixture = EngineFixture::create()?;
    let engine = fixture.engine_mut()?;
    for account in 1..=4 {
        commit_advancing(engine, account)?;
    }
    let before = *engine.state_meta.tbs();
    engine.limits.database_max_bytes = 1;
    engine.limits.backup_max_bytes = 1;
    let receipt = installed(run_checkpoint(engine))?;
    assert!(receipt.logical_database_bytes < before.logical_database_bytes);
    assert!(receipt.backup_stream_bytes < before.backup_stream_bytes);
    engine.verify_completely()
}

#[test]
fn a_reload_may_change_the_limits_during_a_scan() -> Result<(), StorageError> {
    let mut fixture = EngineFixture::create()?;
    let engine = fixture.engine_mut()?;
    commit_advancing(engine, 1)?;
    let limits = StorageRuntimeLimits::from_engine(engine.limits)?;
    let (writer, reader) = storage_limit_pair(limits);
    engine.replace_runtime_limit_reader(reader);
    start(engine, 1)?;
    engine.service_checkpoint();
    assert!(engine.checkpoint_is_scanning());
    writer.activate(limits)?;
    assert!(engine.take_runtime_limit_change());
    finish_scan(engine);
    assert_eq!(writer.checkpoint_ready(), Ok(true));
    installed(engine.install_checkpoint())?;
    assert_eq!(writer.checkpoint_ready(), Ok(false));
    // An installation that is over keeps no reload from its work.
    writer.activate(limits).map(|_| ())
}

#[test]
fn an_installation_waits_for_the_end_of_a_reload_that_holds_the_limits() -> Result<(), StorageError>
{
    let mut fixture = EngineFixture::create()?;
    let engine = fixture.engine_mut()?;
    commit_advancing(engine, 1)?;
    let limits = StorageRuntimeLimits::from_engine(engine.limits)?;
    let (writer, reader) = storage_limit_pair(limits);
    engine.replace_runtime_limit_reader(reader);
    let token = TransactionId::from_bytes([9; 16]);
    writer.reserve(token, limits)?;
    assert_eq!(
        installed(run_checkpoint(engine)).err(),
        Some(StorageError::QueueFull)
    );
    writer.rollback(token)?;
    installed(run_checkpoint(engine)).map(|_| ())
}

#[test]
fn a_checkpoint_that_is_given_up_leaves_nothing_behind() -> Result<(), StorageError> {
    let mut fixture = EngineFixture::create()?;
    let engine = fixture.engine_mut()?;
    commit_advancing(engine, 1)?;
    let state = *engine.state_meta.tbs();
    let reservation = engine.reservation.encode()?;
    for scanned in [false, true] {
        start(engine, 1)?;
        engine.service_checkpoint();
        if scanned {
            finish_scan(engine);
        }
        assert_eq!(engine.checkpoint_is_scanned(), scanned);
        engine.abandon_checkpoint();
        assert!(!engine.checkpoint_is_scanning());
        assert!(!engine.checkpoint_is_scanned());
        assert_eq!(*engine.state_meta.tbs(), state);
        assert_eq!(engine.reservation.encode()?, reservation);
        assert_eq!(stored_manifests(engine)?, [1]);
    }
    installed(run_checkpoint(engine)).map(|_| ())
}
