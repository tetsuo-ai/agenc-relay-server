//! `arcd storage restore`.

use std::fs;
use std::path::{Path, PathBuf};

use agenc_relay_runtime::offline::{Outcome, RestoreRequest, check_relay, restore_backup};

use crate::support::{
    TestResult, TestRoot, back_up, directory, edit, file, new_coordinator, recovery_epoch, refusal,
    run_database, set_mode,
};

/// When the backup was made, in Unix seconds.
const BACKUP_TIME: u64 = 1_800_000_000;

/// A coordinator with a backup, and what is needed to restore it beside the old database.
fn backed_up_relay(root: &TestRoot) -> TestResult<RestoreRequest> {
    let config_file = new_coordinator(root, "relay")?;
    let backup = back_up(&config_file, BACKUP_TIME)?;
    directory(&root.path("new"), 0o700)?;
    let target_guard_key_file = root.path("new/rollback-guard.key");
    file(&target_guard_key_file, &[0x5a; 32], 0o600)?;
    Ok(RestoreRequest {
        backup,
        source_master_key_file: key(root, "storage-master.key"),
        source_guard_key_file: key(root, "rollback-guard.key"),
        output_state_dir: root.path("relay/data/restored"),
        target_guard_key_file,
        target_master_key_file: None,
        resume: false,
        config_file,
    })
}

fn key(root: &TestRoot, name: &str) -> PathBuf {
    root.path("relay/data/keys").join(name)
}

fn move_away(path: &Path) -> TestResult {
    Ok(fs::rename(path, path.with_extension("old"))?)
}

#[test]
fn a_restored_database_starts_a_new_life_of_the_relay() -> TestResult {
    let root = TestRoot::create()?;
    let request = backed_up_relay(&root)?;
    let old_epoch = recovery_epoch(&request.config_file)?;
    move_away(&root.path("relay/data/state"))?;
    let receipt = restore_backup(&request)?;
    assert_eq!(receipt.output_state_directory, request.output_state_dir);
    assert_eq!(receipt.source_recovery_epoch, old_epoch);
    assert_ne!(receipt.target_recovery_epoch, old_epoch);

    // The relay starts from the restored database once its key and place are the configured ones.
    fs::rename(&request.output_state_dir, root.path("relay/data/state"))?;
    let guard = key(&root, "rollback-guard.key");
    let refused = refusal(check_relay(&request.config_file))?;
    assert!(refused.contains("key files of [storage]"), "{refused}");
    fs::copy(&request.target_guard_key_file, &guard)?;
    assert!(!check_relay(&request.config_file)?.needs_repair);
    let new_epoch = recovery_epoch(&request.config_file)?;
    assert_eq!(new_epoch, receipt.target_recovery_epoch);
    Ok(())
}

#[test]
fn a_wrong_file_is_named_with_its_option() -> TestResult {
    let root = TestRoot::create()?;
    let good = backed_up_relay(&root)?;
    let missing = root.path("new/missing");
    let short = root.path("new/short.key");
    file(&short, &[1; 31], 0o600)?;
    let cases = [
        (
            RestoreRequest {
                backup: missing.clone(),
                ..good.clone()
            },
            "--backup: ",
        ),
        (
            RestoreRequest {
                source_master_key_file: missing.clone(),
                ..good.clone()
            },
            "--source-master-key-file: ",
        ),
        (
            RestoreRequest {
                source_guard_key_file: short.clone(),
                ..good.clone()
            },
            "--source-rollback-guard-key-file: ",
        ),
        (
            RestoreRequest {
                target_guard_key_file: short.clone(),
                ..good.clone()
            },
            "--target-rollback-guard-key-file: ",
        ),
        (
            RestoreRequest {
                target_master_key_file: Some(missing.clone()),
                ..good.clone()
            },
            "--target-master-key-file: ",
        ),
        (
            RestoreRequest {
                output_state_dir: root.path("missing/state"),
                ..good.clone()
            },
            "--output-state-directory: ",
        ),
        (
            RestoreRequest {
                output_state_dir: root.path("relay/data/state"),
                ..good.clone()
            },
            "--output-state-directory: ",
        ),
    ];
    for (request, option) in cases {
        let message = refusal(restore_backup(&request))?;
        assert!(message.starts_with(option), "{option} {message}");
    }
    let message = refusal(restore_backup(&RestoreRequest {
        source_guard_key_file: short,
        ..good
    }))?;
    assert!(message.contains("exactly 32 bytes"), "{message}");
    Ok(())
}

#[test]
fn a_restored_database_needs_a_new_guard_key() -> TestResult {
    let root = TestRoot::create()?;
    let request = backed_up_relay(&root)?;
    let message = refusal(restore_backup(&RestoreRequest {
        target_guard_key_file: request.source_guard_key_file.clone(),
        ..request
    }))?;
    assert!(message.contains("needs a new one"), "{message}");
    Ok(())
}

#[test]
fn others_cannot_look_at_a_backup_or_at_its_new_place() -> TestResult {
    let root = TestRoot::create()?;
    let request = backed_up_relay(&root)?;
    set_mode(&request.backup, 0o640)?;
    let message = refusal(restore_backup(&request))?;
    assert!(message.starts_with("--backup: "), "{message}");
    assert!(message.ends_with("has to be 0600 (chmod 600)"), "{message}");
    set_mode(&request.backup, 0o600)?;
    set_mode(&root.path("new"), 0o750)?;
    let message = refusal(restore_backup(&RestoreRequest {
        output_state_dir: root.path("new/state"),
        ..request
    }))?;
    assert!(message.contains("needs mode 0700"), "{message}");
    Ok(())
}

#[test]
fn a_backup_with_other_keys_or_of_another_signer_does_not_fit() -> TestResult {
    let root = TestRoot::create()?;
    let request = backed_up_relay(&root)?;
    move_away(&root.path("relay/data/state"))?;
    let other = root.path("new/other.key");
    file(&other, &[0x77; 32], 0o600)?;
    for request in [
        RestoreRequest {
            source_master_key_file: other.clone(),
            ..request.clone()
        },
        RestoreRequest {
            source_guard_key_file: other,
            ..request.clone()
        },
    ] {
        let message = refusal(restore_backup(&request))?;
        let advice = "the backup does not fit or is damaged; check --source-master-key-file";
        assert!(message.contains(advice), "{message}");
        assert!(!request.output_state_dir.exists());
    }
    // The manifest of the audit log trusts another key.
    let trust = root.path("relay/data/trust");
    let audit = fs::read_to_string(trust.join("audit-trust.toml"))?;
    let forged = audit.replace("audit_trust_version", "backup_trust_version");
    fs::write(trust.join("backup-trust.toml"), forged)?;
    let message = refusal(restore_backup(&request))?;
    assert!(message.contains("backup_trust_manifest_file"), "{message}");
    Ok(())
}

/// The storage does not say whether it could not use the backup or the new directory.
#[test]
fn a_directory_that_cannot_be_used_is_named_beside_the_backup() -> TestResult {
    let root = TestRoot::create()?;
    let request = backed_up_relay(&root)?;
    move_away(&root.path("relay/data/state"))?;
    let place = root.path("new/read-only");
    directory(&place, 0o500)?;
    let request = RestoreRequest {
        output_state_dir: place.join("state"),
        ..request
    };
    let message = refusal(restore_backup(&request))?;
    let suspects = format!(
        "the backup or {} cannot be used: owner or permissions do not fit",
        request.output_state_dir.display()
    );
    assert!(message.contains(&suspects), "{message}");
    set_mode(&place, 0o700)?;
    restore_backup(&request)?;
    Ok(())
}

/// One that was not copied to its end is the most likely.
#[test]
fn a_damaged_backup_is_called_damaged() -> TestResult {
    let root = TestRoot::create()?;
    let request = backed_up_relay(&root)?;
    move_away(&root.path("relay/data/state"))?;
    let whole = fs::read(&request.backup)?;
    let changed = |position: usize| {
        let mut bytes = whole.clone();
        if let Some(byte) = bytes.get_mut(position) {
            *byte ^= 1;
        }
        bytes
    };
    let incomplete = "it is damaged or incomplete";
    let too_large = "it is damaged, or storage.backup_max_bytes";
    let wrong = "does not fit or is damaged";
    let cases = [
        (Vec::new(), incomplete),
        (whole[..100].to_vec(), incomplete),
        (whole[..whole.len() / 2].to_vec(), incomplete),
        (whole[..whole.len() - 1].to_vec(), incomplete),
        (changed(100), incomplete),
        ([&whole[..], b"more"].concat(), too_large),
        (changed(whole.len() / 2), wrong),
        (changed(whole.len() - 1), wrong),
    ];
    for (bytes, text) in cases {
        let length = bytes.len();
        fs::write(&request.backup, bytes)?;
        let message = refusal(restore_backup(&request))?;
        assert!(message.contains(text), "{length} bytes: {message}");
    }
    fs::write(&request.backup, whole)?;
    restore_backup(&request)?;
    Ok(())
}

#[test]
fn a_running_relay_is_not_restored() -> TestResult {
    let root = TestRoot::create()?;
    let request = backed_up_relay(&root)?;
    let relay = run_database(&request.config_file)?;
    let message = refusal(restore_backup(&request))?;
    assert!(message.contains("stop the relay first"), "{message}");
    relay.shutdown()?;
    Ok(())
}

#[test]
fn only_an_interrupted_restore_can_be_resumed() -> TestResult {
    let root = TestRoot::create()?;
    let request = backed_up_relay(&root)?;
    move_away(&root.path("relay/data/state"))?;
    let message = refusal(restore_backup(&RestoreRequest {
        resume: true,
        ..request
    }))?;
    assert!(message.contains("--resume"), "{message}");
    Ok(())
}

#[test]
fn a_restore_that_stopped_before_its_end_goes_on() -> TestResult {
    let root = TestRoot::create()?;
    let request = backed_up_relay(&root)?;
    move_away(&root.path("relay/data/state"))?;
    // A restore that was killed at once has made this directory, and nothing in it.
    let unfinished = root.path("relay/data/.restored.agenc-construction-v1");
    let stopped = |request: &RestoreRequest, before: &str, behind: &str| -> TestResult {
        let error = restore_backup(request).err().ok_or("it was restored")?;
        assert_eq!(error.outcome(), Outcome::Incomplete);
        let advice = format!("{before}{}{behind}", unfinished.display());
        assert!(error.to_string().ends_with(&advice), "{error}");
        Ok(())
    };
    directory(&unfinished, 0o700)?;
    stopped(
        &request,
        "add --resume to go on with it, or delete ",
        " to begin again",
    )?;

    let request = RestoreRequest {
        resume: true,
        ..request
    };
    set_mode(&unfinished, 0o750)?;
    stopped(
        &request,
        "when the cause is gone, run the same command with --resume; to begin again, delete ",
        " first",
    )?;
    set_mode(&unfinished, 0o700)?;
    restore_backup(&request)?;
    assert!(request.output_state_dir.is_dir() && !unfinished.exists());
    Ok(())
}

/// The operator has named the wrong one, or the wrong directory.
#[test]
fn an_interrupted_restore_does_not_go_on_with_another_backup() -> TestResult {
    let root = TestRoot::create()?;
    let request = backed_up_relay(&root)?;
    let another = back_up(&request.config_file, BACKUP_TIME + 1)?;
    move_away(&root.path("relay/data/state"))?;
    restore_backup(&request)?;
    // Before the last step the new database lies here.
    let unfinished = root.path("relay/data/.restored.agenc-construction-v1");
    fs::rename(&request.output_state_dir, &unfinished)?;

    let request = RestoreRequest {
        resume: true,
        ..request
    };
    let message = refusal(restore_backup(&RestoreRequest {
        backup: another,
        ..request.clone()
    }))?;
    assert!(message.contains("is one of another backup"), "{message}");
    let way_out = format!("delete {} and leave the option out", unfinished.display());
    assert!(message.ends_with(&way_out), "{message}");
    restore_backup(&request)?;
    assert!(request.output_state_dir.is_dir() && !unfinished.exists());
    Ok(())
}

/// The power can fail while the relay writes the new database.
#[test]
fn a_damaged_rest_of_a_restore_is_not_taken_for_a_damaged_backup() -> TestResult {
    let root = TestRoot::create()?;
    let request = backed_up_relay(&root)?;
    move_away(&root.path("relay/data/state"))?;
    restore_backup(&request)?;
    let unfinished = root.path("relay/data/.restored.agenc-construction-v1");
    fs::rename(&request.output_state_dir, &unfinished)?;
    fs::write(unfinished.join("database.redb"), b"")?;

    let error = restore_backup(&RestoreRequest {
        resume: true,
        ..request.clone()
    });
    let message = error.err().ok_or("it was restored")?.to_string();
    let rest = format!(
        "the backup or what is restored so far in {} cannot be used: it is damaged",
        request.output_state_dir.display()
    );
    assert!(message.contains(&rest), "{message}");
    let way_out = format!("to begin again, delete {} first", unfinished.display());
    assert!(message.ends_with(&way_out), "{message}");
    fs::remove_dir_all(&unfinished)?;
    restore_backup(&request)?;
    Ok(())
}

#[test]
fn a_damaged_trust_manifest_is_named() -> TestResult {
    let root = TestRoot::create()?;
    let request = backed_up_relay(&root)?;
    edit(
        &root.path("relay/data/trust/backup-trust.toml"),
        "backup_trust_version = 1",
        "backup_trust_version = 2",
    )?;
    let message = refusal(restore_backup(&request))?;
    assert!(
        message.starts_with("storage.backup_trust_manifest_file: "),
        "{message}"
    );
    Ok(())
}
