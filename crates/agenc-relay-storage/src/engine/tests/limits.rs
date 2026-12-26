//! The limits of a database.
#![forbid(unsafe_code)]

use super::*;

#[test]
fn storage_engine_limits_reject_every_independent_profile_boundary() {
    assert_eq!(engine_limits().validate(), Ok(engine_limits()));
    let cases = [
        StorageEngineLimits {
            redb_cache_bytes: 0,
            ..engine_limits()
        },
        StorageEngineLimits {
            database_max_bytes: MIN_STORAGE_BYTES - 1,
            ..engine_limits()
        },
        StorageEngineLimits {
            database_max_bytes: MAX_STORAGE_BYTES + 1,
            backup_max_bytes: MAX_STORAGE_BYTES + 1,
            ..engine_limits()
        },
        StorageEngineLimits {
            backup_max_bytes: MIN_STORAGE_BYTES - 1,
            ..engine_limits()
        },
        StorageEngineLimits {
            database_max_bytes: MIN_STORAGE_BYTES + 1,
            backup_max_bytes: MIN_STORAGE_BYTES,
            ..engine_limits()
        },
        StorageEngineLimits {
            fixed_reserve_bytes: MIN_FIXED_RESERVE_BYTES - 1,
            ..engine_limits()
        },
        StorageEngineLimits {
            fixed_reserve_bytes: MAX_STORAGE_BYTES + 1,
            ..engine_limits()
        },
        StorageEngineLimits {
            reserve_percent: 0,
            ..engine_limits()
        },
        StorageEngineLimits {
            reserve_percent: 26,
            ..engine_limits()
        },
        StorageEngineLimits {
            integrity_checkpoint_manifests: MIN_CHECKPOINT_MANIFESTS - 1,
            ..engine_limits()
        },
        StorageEngineLimits {
            integrity_checkpoint_manifests: MAX_RETAINED_MANIFESTS + 1,
            ..engine_limits()
        },
    ];
    for limits in cases {
        assert_eq!(limits.validate(), Err(StorageError::LimitExceeded));
    }
}

#[test]
fn storage_engine_limits_reject_backup_maximum_above_protocol_ceiling() {
    assert_eq!(
        StorageEngineLimits {
            backup_max_bytes: MAX_STORAGE_BYTES + 1,
            ..engine_limits()
        }
        .validate(),
        Err(StorageError::LimitExceeded)
    );
}

#[test]
fn runtime_limits_reject_each_bound_violation() {
    let too_large = MAX_STORAGE_BYTES.saturating_add(1);
    assert!(
        StorageRuntimeLimits::new(
            MIN_STORAGE_BYTES,
            MIN_STORAGE_BYTES,
            MIN_CHECKPOINT_MANIFESTS
        )
        .is_ok()
    );
    for (database, backup, manifests) in [
        (
            MIN_STORAGE_BYTES - 1,
            MIN_STORAGE_BYTES,
            MIN_CHECKPOINT_MANIFESTS,
        ),
        (too_large, too_large, MIN_CHECKPOINT_MANIFESTS),
        (
            MIN_STORAGE_BYTES,
            MIN_STORAGE_BYTES - 1,
            MIN_CHECKPOINT_MANIFESTS,
        ),
        (MIN_STORAGE_BYTES, too_large, MIN_CHECKPOINT_MANIFESTS),
        (
            MIN_STORAGE_BYTES + 1,
            MIN_STORAGE_BYTES,
            MIN_CHECKPOINT_MANIFESTS,
        ),
        (
            MIN_STORAGE_BYTES,
            MIN_STORAGE_BYTES,
            MIN_CHECKPOINT_MANIFESTS - 1,
        ),
        (
            MIN_STORAGE_BYTES,
            MIN_STORAGE_BYTES,
            MAX_RETAINED_MANIFESTS + 1,
        ),
    ] {
        assert_eq!(
            StorageRuntimeLimits::new(database, backup, manifests).err(),
            Some(StorageError::LimitExceeded)
        );
    }
}

#[test]
fn a_backup_keeps_the_limits_that_it_started_with() -> Result<(), StorageError> {
    let initial = StorageRuntimeLimits::new(
        MIN_STORAGE_BYTES * 2,
        MIN_STORAGE_BYTES * 3,
        MIN_CHECKPOINT_MANIFESTS + 1,
    )?;
    let replacement = StorageRuntimeLimits::new(
        MIN_STORAGE_BYTES,
        MIN_STORAGE_BYTES,
        MIN_CHECKPOINT_MANIFESTS,
    )?;
    let mut fixture = EngineFixture::create()?;
    let backup_directory = fixture.path().join("live-limit-backups");
    std::fs::create_dir(&backup_directory).map_err(crate::filesystem_rejected)?;
    std::fs::set_permissions(
        &backup_directory,
        <std::fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(0o700),
    )
    .map_err(crate::filesystem_rejected)?;
    let engine = fixture.engine_mut()?;
    let control = engine.control();
    control.set_limits(initial);
    engine.refresh_limits();
    assert_eq!(
        engine.limits.database_max_bytes,
        initial.database_max_bytes()
    );

    engine.start_backup(
        BackupDestination::new(&backup_directory, "frozen.backup")?,
        SigningKey::from_seed(&[91; 64]),
        1,
        [92; 16],
    )?;
    control.set_limits(replacement);
    engine.refresh_limits();
    assert_eq!(
        engine.limits.database_max_bytes,
        replacement.database_max_bytes()
    );
    assert_eq!(
        engine
            .backup_job
            .as_ref()
            .ok_or(StorageError::StaleState)?
            .maximum_bytes(),
        initial.backup_max_bytes()
    );
    Ok(())
}

#[test]
fn a_commit_is_refused_at_each_manifest_ceiling() -> Result<(), StorageError> {
    for use_bytes in [false, true] {
        let mut fixture = EngineFixture::create()?;
        let engine = fixture.engine_mut()?;
        let batch = mutation_batch(current_head(engine), engine.accounting())?;
        if use_bytes {
            engine.retained_manifest_bytes = MAX_RETAINED_MANIFEST_BYTES;
        } else {
            engine.retained_manifest_count = MAX_RETAINED_MANIFESTS;
        }
        assert!(matches!(
            engine.commit(batch),
            CommitOutcome::Rejected(StorageError::LimitExceeded)
        ));
    }
    Ok(())
}
