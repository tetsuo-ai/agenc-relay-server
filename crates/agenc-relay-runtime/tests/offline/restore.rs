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
        let advice = "the backup does not fit; check --source-master-key-file";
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
    let stopped = |request: &RestoreRequest, advice: &str| -> TestResult {
        let error = restore_backup(request).err().ok_or("it was restored")?;
        assert_eq!(error.outcome(), Outcome::Incomplete);
        assert!(error.to_string().ends_with(advice), "{error}");
        Ok(())
    };
    // A restore that was killed at once has made this directory, and nothing in it.
    let unfinished = root.path("relay/data/.restored.agenc-construction-v1");
    directory(&unfinished, 0o700)?;
    stopped(
        &request,
        "add --resume to go on with it, or name another directory",
    )?;

    let request = RestoreRequest {
        resume: true,
        ..request
    };
    set_mode(&unfinished, 0o750)?;
    stopped(
        &request,
        "when the cause is gone, run the same command with --resume",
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
    restore_backup(&request)?;
    assert!(request.output_state_dir.is_dir() && !unfinished.exists());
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
