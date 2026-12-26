//! What a check of the configuration finds before the relay starts.

use std::fs;
use std::path::Path;

use agenc_relay_config::{SystemHostReader, check_ports};
use agenc_relay_runtime::offline::{check_relay, describe_key_file, execute_login_index_start};

use crate::support::{
    TestResult, TestRoot, config, directory, edit, file, new_coordinator, refusal,
};

/// The row of a trust manifest for this signing key, which counts from a second on.
fn trust_row(key: &Path, not_before: u64) -> TestResult<String> {
    let description = describe_key_file(key)?;
    let public_key = description
        .lines()
        .find_map(|line| line.strip_prefix("public-key="))
        .ok_or("the public key is not printed")?;
    Ok(format!(
        "\n[[key]]\npublic_key = \"{public_key}\"\nnot_before = {not_before}\nnot_after = {}\n",
        i64::MAX
    ))
}

/// Otherwise nobody could restore the backups of the relay, and its next start would refuse the
/// audit log.
#[test]
fn a_new_signing_key_needs_a_row_that_counts_today_in_its_trust_manifest() -> TestResult {
    let root = TestRoot::create()?;
    let config_file = new_coordinator(&root, "relay")?;
    for (purpose, setting, seed) in [
        ("backup", "storage.backup_signing_private_key_file", 7),
        ("audit", "moderation.audit_signing_private_key_file", 8),
    ] {
        let key = root.path(&format!("relay/data/keys/{purpose}-signing-next.key"));
        file(&key, &[seed; 64], 0o600)?;
        edit(
            &config_file,
            &format!("keys/{purpose}-signing.key"),
            &format!("keys/{purpose}-signing-next.key"),
        )?;
        let manifest = root.path(&format!("relay/data/trust/{purpose}-trust.toml"));
        let present = fs::read_to_string(&manifest)?;
        let refused = refusal(check_relay(&config_file))?;
        assert!(refused.starts_with(setting), "{refused}");
        assert!(refused.contains("arcd identity --key-file"), "{refused}");

        fs::write(
            &manifest,
            present.clone() + &trust_row(&key, 4_102_444_800)?,
        )?;
        assert_eq!(refusal(check_relay(&config_file))?, refused);
        fs::write(&manifest, present + &trust_row(&key, 0)?)?;
        check_relay(&config_file)?;
    }
    Ok(())
}

/// A key that has signed a part of the log is needed for as long as that part is there.
#[test]
fn an_audit_log_that_does_not_verify_is_found() -> TestResult {
    let root = TestRoot::create()?;
    let config_file = new_coordinator(&root, "relay")?;
    let keys = root.path("relay/data/keys");
    let (index_key, audit_key) = (keys.join("login-index-g2.key"), keys.join("audit-2.key"));
    file(&index_key, &[9; 32], 0o600)?;
    file(&audit_key, &[8; 64], 0o600)?;
    // The rotation leaves an event in the log.
    execute_login_index_start(&config_file, &index_key)?;
    let setting = |name: &str, file: &str| format!("{name} = \"{}\"", keys.join(file).display());
    edit(
        &config_file,
        &setting("login_index_key_file", "login-index-g1.key"),
        &format!(
            "{}\n{}",
            setting("login_index_key_file", "login-index-g2.key"),
            setting("login_index_previous_key_file", "login-index-g1.key")
        ),
    )?;
    check_relay(&config_file)?;

    edit(&config_file, "keys/audit-signing.key", "keys/audit-2.key")?;
    let manifest = root.path("relay/data/trust/audit-trust.toml");
    let present = fs::read_to_string(&manifest)?;
    let (heading, _old_key) = present.split_once("[[key]]").ok_or("no key")?;
    fs::write(&manifest, heading.to_owned() + &trust_row(&audit_key, 0)?)?;
    let refused = refusal(check_relay(&config_file))?;
    assert!(
        refused.starts_with("the audit log in the database does not verify"),
        "{refused}"
    );
    assert!(refused.contains("audit_trust_manifest_file"), "{refused}");
    fs::write(&manifest, present.clone() + &trust_row(&audit_key, 0)?)?;
    check_relay(&config_file)?;
    Ok(())
}

#[test]
fn a_check_says_so_if_there_are_more_mistakes_than_it_names() -> TestResult {
    let root = TestRoot::create()?;
    let config_file = new_coordinator(&root, "relay")?;
    let document = fs::read_to_string(&config_file)?;
    let wrong_operator = "\n[[moderation.operator]]\npermissions = []\nenabled = true\n";
    fs::write(&config_file, document + &wrong_operator.repeat(63))?;
    let refused = refusal(check_relay(&config_file))?;
    assert!(refused.ends_with("\n  and more"), "{refused}");
    Ok(())
}

/// The start would only fail at the port. Root, and whoever has the capability, may open it.
#[test]
fn a_port_that_this_process_may_not_open_is_refused() -> TestResult {
    let root = TestRoot::create()?;
    let config_file = new_coordinator(&root, "relay")?;
    edit(&config_file, "192.0.2.7:6697", "192.0.2.7:697")?;
    let checked = check_relay(&config_file);
    if check_ports(&config(&config_file)?, &SystemHostReader).is_ok() {
        checked?;
        return Ok(());
    }
    let refused = refusal(checked)?;
    assert!(
        refused.contains("listeners.endpoint[0].bind: the system does not let this process open"),
        "{refused}"
    );
    Ok(())
}

/// The relay has nowhere to write why it does not start.
#[test]
fn a_log_directory_that_others_can_read_is_named_with_the_mode_that_it_needs() -> TestResult {
    let root = TestRoot::create()?;
    let config_file = new_coordinator(&root, "relay")?;
    let logs = root.path("relay/data/logs");
    directory(&logs, 0o750)?;
    assert_eq!(
        refusal(check_relay(&config_file))?,
        format!(
            "cannot use {}: its mode has to be 0700 (chmod 700)",
            logs.display()
        )
    );
    // A start creates it.
    fs::remove_dir(&logs)?;
    check_relay(&config_file)?;
    assert!(!logs.exists());
    Ok(())
}
