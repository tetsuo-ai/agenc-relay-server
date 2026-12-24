//! Construction limits, the disk plan, and the staging directory phases.

use std::error::Error;
use std::fs::{self, OpenOptions};
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;

use agenc_relay_crypto::StorageDigest;
use agenc_relay_storage::{
    ConstructionDirectory, ConstructionDirectoryPhase, ConstructionLimits, ConstructionPlanBuilder,
    StorageConstructionAction, StorageConstructionKind, StorageConstructionPlanEntry,
    StorageConstructionSource, StorageConstructionSourceKind, StorageError, StorageFaultBoundary,
    StorageFaultCase, StorageFaultInjector, StorageFaultSite, StoredKey, TableId,
    construction_plan_hash,
};

use crate::support::{
    TestDirectory, account_key_bytes, construction_limits, digest, rekey_entry,
    rekey_login_state_entry, scratch_admission,
};

#[test]
fn disk_plan_orders_variable_keys_by_raw_bytes() -> Result<(), Box<dyn Error>> {
    let directory = TestDirectory::create()?;
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .open(directory.path().join("ordered-plan.redb"))?;
    let raw_first = StoredKey::new(
        std::iter::once(1_u8)
            .chain(std::iter::repeat_n(9_u8, 18))
            .collect(),
    )?;
    let length_first = StoredKey::new(
        std::iter::once(2_u8)
            .chain(std::iter::repeat_n(8_u8, 17))
            .collect(),
    )?;
    let login_state_key = StoredKey::new(agenc_relay_storage::LOGIN_INDEX_KEY_STATE_KEY.to_vec())?;
    let expected = vec![
        rekey_entry(TableId::Sanction, &raw_first, digest(1))?,
        rekey_entry(TableId::Sanction, &length_first, digest(2))?,
        rekey_login_state_entry(&login_state_key, digest(3))?,
    ];
    let expected_hash = construction_plan_hash(
        StorageConstructionKind::Rekey,
        &expected,
        agenc_relay_storage::MAX_CONSTRUCTION_PLAN_BYTES,
    )?;
    let admission = scratch_admission(&file)?;
    let mut builder = ConstructionPlanBuilder::start_streaming(
        StorageConstructionKind::Rekey,
        file,
        construction_limits(),
        admission,
    )?;
    builder.push(rekey_entry(TableId::Sanction, &length_first, digest(2))?)?;
    builder.push(rekey_login_state_entry(&login_state_key, digest(3))?)?;
    builder.push(rekey_entry(TableId::Sanction, &raw_first, digest(1))?)?;
    let plan = builder.finish()?;
    assert_eq!(plan.entry_count(), 3);
    assert_eq!(plan.hash(), expected_hash);
    Ok(())
}

#[test]
fn construction_directory_rejects_every_phase_and_plan_rebuild_mismatch()
-> Result<(), Box<dyn Error>> {
    assert!(ConstructionDirectory::open(Path::new("relative-output"), false).is_err());

    let missing_root = TestDirectory::create()?;
    let missing_output = missing_root.path().join("missing-output");
    assert!(ConstructionDirectory::open(&missing_output, true).is_err());

    let installed_root = TestDirectory::create()?;
    let installed_output = installed_root.path().join("installed-output");
    fs::create_dir(&installed_output)?;
    fs::set_permissions(&installed_output, fs::Permissions::from_mode(0o700))?;
    assert!(ConstructionDirectory::open(&installed_output, false).is_err());
    let installed = ConstructionDirectory::open(&installed_output, true)?;
    assert_eq!(installed.phase(), ConstructionDirectoryPhase::Installed);
    assert_eq!(installed.selected_path(), installed_output);
    assert_eq!(installed.output_path(), installed_output);
    assert!(installed.rebuild_plan_file().is_err());
    assert!(installed.remove_plan_file().is_err());

    let ambiguous_root = TestDirectory::create()?;
    let ambiguous_output = ambiguous_root.path().join("ambiguous-output");
    fs::create_dir(&ambiguous_output)?;
    fs::set_permissions(&ambiguous_output, fs::Permissions::from_mode(0o700))?;
    let ambiguous_staging = ambiguous_root
        .path()
        .join(".ambiguous-output.agenc-construction-v1");
    fs::create_dir(&ambiguous_staging)?;
    fs::set_permissions(&ambiguous_staging, fs::Permissions::from_mode(0o700))?;
    assert!(ConstructionDirectory::open(&ambiguous_output, true).is_err());

    let rebuild_root = TestDirectory::create()?;
    let rebuild_output = rebuild_root.path().join("rebuild-output");
    let rebuild = ConstructionDirectory::open(&rebuild_output, false)?;
    drop(rebuild.rebuild_plan_file()?);
    drop(rebuild.rebuild_plan_file()?);
    rebuild.remove_plan_file()?;
    assert!(rebuild.remove_plan_file().is_err());

    for boundary in [StorageFaultBoundary::Before, StorageFaultBoundary::After] {
        let root = TestDirectory::create()?;
        let output = root.path().join(format!("fault-{boundary:?}"));
        let faults = StorageFaultInjector::new(
            StorageFaultCase {
                site: StorageFaultSite::ConstructionPlanRebuild,
                boundary,
            },
            1,
        )?;
        let directory = ConstructionDirectory::open_with_faults(&output, false, faults.clone())?;
        assert!(directory.rebuild_plan_file().is_err());
        faults.verify_fired()?;
    }
    Ok(())
}

#[test]
fn construction_limits_reject_each_independent_zero_order_and_maximum_boundary() {
    let maximum = ConstructionLimits {
        source_database_bytes: agenc_relay_storage::MAX_CONSTRUCTION_SOURCE_BYTES,
        source_backup_bytes: agenc_relay_storage::MAX_CONSTRUCTION_SOURCE_BYTES,
        target_database_bytes: agenc_relay_storage::MAX_CONSTRUCTION_TARGET_BYTES,
        target_backup_bytes: agenc_relay_storage::MAX_CONSTRUCTION_TARGET_BYTES,
        plan_bytes: agenc_relay_storage::MAX_CONSTRUCTION_PLAN_BYTES,
        batch_records: agenc_relay_storage::MAX_CONSTRUCTION_BATCH_RECORDS,
        batch_bytes: agenc_relay_storage::MAX_CONSTRUCTION_BATCH_BYTES,
    };
    assert_eq!(maximum.validate(), Ok(maximum));
    for invalid in [
        ConstructionLimits {
            source_database_bytes: 0,
            ..maximum
        },
        ConstructionLimits {
            source_database_bytes: agenc_relay_storage::MAX_CONSTRUCTION_SOURCE_BYTES + 1,
            ..maximum
        },
        ConstructionLimits {
            source_backup_bytes: 0,
            ..maximum
        },
        ConstructionLimits {
            source_backup_bytes: agenc_relay_storage::MAX_CONSTRUCTION_SOURCE_BYTES + 1,
            ..maximum
        },
        ConstructionLimits {
            target_database_bytes: 0,
            ..maximum
        },
        ConstructionLimits {
            target_database_bytes: agenc_relay_storage::MAX_CONSTRUCTION_TARGET_BYTES + 1,
            ..maximum
        },
        ConstructionLimits {
            target_backup_bytes: 0,
            ..maximum
        },
        ConstructionLimits {
            target_backup_bytes: agenc_relay_storage::MAX_CONSTRUCTION_TARGET_BYTES + 1,
            ..maximum
        },
        ConstructionLimits {
            target_database_bytes: 2,
            target_backup_bytes: 1,
            ..maximum
        },
        ConstructionLimits {
            plan_bytes: 0,
            ..maximum
        },
        ConstructionLimits {
            plan_bytes: agenc_relay_storage::MAX_CONSTRUCTION_PLAN_BYTES + 1,
            ..maximum
        },
        ConstructionLimits {
            batch_records: 0,
            ..maximum
        },
        ConstructionLimits {
            batch_records: agenc_relay_storage::MAX_CONSTRUCTION_BATCH_RECORDS + 1,
            ..maximum
        },
        ConstructionLimits {
            batch_bytes: 0,
            ..maximum
        },
        ConstructionLimits {
            batch_bytes: agenc_relay_storage::MAX_CONSTRUCTION_BATCH_BYTES + 1,
            ..maximum
        },
    ] {
        assert_eq!(invalid.validate(), Err(StorageError::LimitExceeded));
    }
}

#[test]
fn disk_plan_builder_rejects_count_size_duplicate_and_missing_key_state()
-> Result<(), Box<dyn Error>> {
    let directory = TestDirectory::create()?;
    let login_key = StoredKey::new(agenc_relay_storage::LOGIN_INDEX_KEY_STATE_KEY.to_vec())?;

    let count_file = OpenOptions::new()
        .create_new(true)
        .read(true)
        .write(true)
        .open(directory.path().join("count.redb"))?;
    let admission = scratch_admission(&count_file)?;
    let mut count_builder = ConstructionPlanBuilder::start(
        StorageConstructionKind::Rekey,
        1,
        count_file,
        construction_limits(),
        admission,
    )?;
    count_builder.push(rekey_login_state_entry(&login_key, digest(1))?)?;
    assert_eq!(
        count_builder.push(rekey_entry(
            TableId::Account,
            &StoredKey::new(account_key_bytes(1))?,
            digest(2),
        )?),
        Err(StorageError::LimitExceeded)
    );

    let size_file = OpenOptions::new()
        .create_new(true)
        .read(true)
        .write(true)
        .open(directory.path().join("size.redb"))?;
    let admission = scratch_admission(&size_file)?;
    let mut size_builder = ConstructionPlanBuilder::start_streaming(
        StorageConstructionKind::Rekey,
        size_file,
        ConstructionLimits {
            plan_bytes: 1,
            ..construction_limits()
        },
        admission,
    )?;
    assert_eq!(
        size_builder.push(rekey_login_state_entry(&login_key, digest(1))?),
        Err(StorageError::LimitExceeded)
    );

    let duplicate_file = OpenOptions::new()
        .create_new(true)
        .read(true)
        .write(true)
        .open(directory.path().join("duplicate.redb"))?;
    let admission = scratch_admission(&duplicate_file)?;
    let mut duplicate_builder = ConstructionPlanBuilder::start_streaming(
        StorageConstructionKind::Rekey,
        duplicate_file,
        construction_limits(),
        admission,
    )?;
    duplicate_builder.push(rekey_login_state_entry(&login_key, digest(1))?)?;
    assert_eq!(
        duplicate_builder.push(rekey_login_state_entry(&login_key, digest(2))?),
        Err(StorageError::InvalidEncoding)
    );

    let short_file = OpenOptions::new()
        .create_new(true)
        .read(true)
        .write(true)
        .open(directory.path().join("short.redb"))?;
    let admission = scratch_admission(&short_file)?;
    let short_builder = ConstructionPlanBuilder::start(
        StorageConstructionKind::Rekey,
        1,
        short_file,
        construction_limits(),
        admission,
    )?;
    assert!(matches!(
        short_builder.finish(),
        Err(StorageError::StaleState)
    ));

    let missing_file = OpenOptions::new()
        .create_new(true)
        .read(true)
        .write(true)
        .open(directory.path().join("missing.redb"))?;
    let admission = scratch_admission(&missing_file)?;
    let mut missing_builder = ConstructionPlanBuilder::start_streaming(
        StorageConstructionKind::Rekey,
        missing_file,
        construction_limits(),
        admission,
    )?;
    missing_builder.push(rekey_entry(
        TableId::Account,
        &StoredKey::new(account_key_bytes(1))?,
        digest(1),
    )?)?;
    assert!(matches!(
        missing_builder.finish(),
        Err(StorageError::StaleState)
    ));
    Ok(())
}

#[test]
fn construction_plan_rejects_action_kind_confusion() -> Result<(), Box<dyn Error>> {
    let key = StoredKey::new(b"account".to_vec())?;
    let source = StorageConstructionSource::new(
        StorageConstructionSourceKind::DatabaseRecord,
        TableId::Account,
        StoredKey::new(key.as_bytes().to_vec())?,
        1,
        StorageDigest::from_bytes([12; 32]),
        0,
    )?;
    let entry = StorageConstructionPlanEntry::new(
        StorageConstructionKind::Rekey,
        vec![source],
        TableId::Account,
        key,
        1,
        StorageConstructionAction::RekeyCopy,
        0,
    )?;
    assert!(construction_plan_hash(StorageConstructionKind::Rekey, &[entry], 16_384).is_ok());
    assert!(
        StorageConstructionPlanEntry::new(
            StorageConstructionKind::Restore,
            Vec::new(),
            TableId::Account,
            StoredKey::new(b"bad".to_vec())?,
            1,
            StorageConstructionAction::RekeyCopy,
            0,
        )
        .is_err()
    );
    Ok(())
}
