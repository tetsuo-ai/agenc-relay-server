//! What the commands for a stopped relay print, and with which code they end.

use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::os::unix::process::ExitStatusExt as _;
use std::process::{Command, Output};

use super::{printed, refusal};
use crate::support::{
    AdminClient, NodeFixture, TestResult, TestRoot, arcd, create_directory, limited_arcd,
    protected_path_text, start_node, write_private,
};

/// Without the unit of the operating system some protections are missing. That is no mistake of
/// the configuration, and has a code of its own.
#[test]
fn a_check_tells_a_wrong_configuration_from_an_unprotected_host() -> TestResult {
    let node = NodeFixture::standalone()?;
    assert_eq!(remarks(check(&node)?)?, "");

    let mut daemon = start_node(&node)?;
    let mut operator = AdminClient::connect(&node)?;
    let refused = refusal(check(&node)?, 1)?;
    assert!(refused.contains("the relay is running"), "{refused}");
    operator.run("DIE checked")?;
    assert!(daemon.wait()?.success());

    node.replace_in_config("max_contacts = ", "most_contacts = ")?;
    let refused = refusal(check(&node)?, 1)?;
    let unknown = "accounts: arcd does not know the key \"most_contacts\"";
    assert!(refused.contains(unknown), "{refused}");
    Ok(())
}

/// The service checks its configuration before every start, also before the one after a crash.
#[test]
fn a_check_accepts_the_database_of_a_killed_process_and_names_the_repair() -> TestResult {
    const REPAIR: &str = "the database was not closed: the next start repairs it\n";
    let node = NodeFixture::standalone()?;
    let mut daemon = start_node(&node)?;
    drop(AdminClient::connect(&node)?);
    daemon.kill()?;
    assert_eq!(remarks(check(&node)?)?, REPAIR);
    start_node(&node)?.shut_down(&node, "repaired")?;
    assert_eq!(remarks(check(&node)?)?, "");

    let new_key = node.data_dir.join("keys/login-index-next.key");
    write_private(&new_key, &[219; 32])?;
    let rotate = |mut arcd: Command| -> TestResult<Output> {
        arcd.args(["storage", "login-index-rotate-start", "--config"])
            .arg(&node.config_path)
            .arg("--new-key-file")
            .arg(&new_key);
        Ok(arcd.output()?)
    };
    // The system kills a process that makes a file larger than this.
    let killed = rotate(limited_arcd("-f 1"))?;
    assert!(killed.status.signal().is_some(), "{killed:?}");
    assert_eq!(remarks(check(&node)?)?, REPAIR);
    printed(rotate(arcd())?)?;
    Ok(())
}

/// The operator has to know that nothing but a backup helps.
#[test]
fn a_check_and_a_start_say_that_the_database_is_damaged() -> TestResult {
    let node = NodeFixture::standalone()?;
    let path = node.data_dir.join("state/database.redb");
    let intact = fs::read(&path)?;
    let everything = 0..intact.len();
    let all_but_the_header = 4_096..intact.len();
    let the_size_of_a_region = 20..24;
    for damaged in [everything, all_but_the_header, the_size_of_a_region] {
        let mut file = intact.clone();
        file[damaged].fill(255);
        fs::write(&path, file)?;
        let mut serve = arcd();
        serve.args(["serve", "--config"]).arg(&node.config_path);
        for output in [check(&node)?, serve.output()?] {
            let refused = refusal(output, 1)?;
            assert!(refused.contains("it is damaged"), "{refused}");
        }
    }
    fs::write(&path, intact)?;
    assert_eq!(remarks(check(&node)?)?, "");
    Ok(())
}

fn check(node: &NodeFixture) -> TestResult<Output> {
    let mut command = arcd();
    command.arg("check-config").arg("--config");
    Ok(command.arg(&node.config_path).output()?)
}

/// What a check that finds no mistake prints before the protections of the host.
fn remarks(output: Output) -> TestResult<String> {
    let text = String::from_utf8(output.stdout)?;
    let (controls, remarks): (Vec<_>, Vec<_>) = text
        .split_inclusive('\n')
        .partition(|line| line.starts_with("control="));
    assert!(text.contains("control=secret-locking state="), "{text}");
    let is_protected = controls
        .iter()
        .all(|line| line.ends_with("state=present\n"));
    assert_eq!(output.status.code(), Some(if is_protected { 0 } else { 2 }));
    let remarks = remarks.concat();
    assert!(text.starts_with(&remarks), "{text}");
    Ok(remarks)
}

#[test]
fn a_relay_is_never_installed_over_another_one() -> TestResult {
    let node = NodeFixture::standalone()?;
    let config = protected_path_text(&node.config_path)?;
    let before = fs::read(&node.config_path)?;
    let other = node.config_path.with_file_name("other.toml");
    let init = |config: &str, data_dir: &str| -> TestResult<_> {
        let runtime_dir = node.root.path().join("other-run");
        let operator_key = node.config_path.with_file_name("other-operator.key");
        Ok(arcd()
            .args(["init", "--profile", "onion", "--config", config])
            .args(["--data-dir", data_dir])
            .arg("--runtime-dir")
            .arg(runtime_dir)
            .arg("--operator-signing-key-file")
            .arg(operator_key)
            .output()?)
    };
    let new_directory = node.root.path().join("other-data");
    let refused = refusal(init(config, protected_path_text(&new_directory)?)?, 1)?;
    assert!(refused.contains("--config"), "{refused}");
    let used_directory = protected_path_text(&node.data_dir)?;
    let refused = refusal(init(protected_path_text(&other)?, used_directory)?, 1)?;
    assert!(refused.contains("--data-dir"), "{refused}");
    assert_eq!(fs::read(&node.config_path)?, before);
    assert!(!other.exists() && !new_directory.exists());
    Ok(())
}

/// The shell of root often lets nobody else read a new file. The relay still has to read its
/// configuration.
#[test]
fn the_files_of_a_new_relay_have_the_same_modes_under_every_umask() -> TestResult {
    let root = TestRoot::create()?;
    for umask in ["000", "077"] {
        let home = root.path().join(umask);
        create_directory(&home, 0o700)?;
        let output = Command::new("sh")
            .args(["-c", &format!("umask {umask} && exec \"$0\" \"$@\"")])
            .arg(arcd().get_program())
            .args(["init", "--profile", "onion", "--config"])
            .arg(home.join("config.toml"))
            .arg("--data-dir")
            .arg(home.join("data"))
            .arg("--runtime-dir")
            .arg(home.join("run"))
            .arg("--operator-signing-key-file")
            .arg(home.join("operator.key"))
            .output()?;
        printed(output)?;
        for (name, mode) in [
            ("config.toml", 0o640),
            ("operator.key", 0o600),
            ("run", 0o750),
            ("data", 0o700),
            ("data/keys", 0o700),
            ("data/keys/storage-master.key", 0o600),
            ("data/state", 0o700),
            ("data/state/database.redb", 0o600),
        ] {
            let found = fs::metadata(home.join(name))?.permissions().mode() & 0o7777;
            assert_eq!(found, mode, "{name} under {umask}");
        }
    }
    Ok(())
}

/// Only a coordinator has the key for invitations.
#[test]
fn an_edge_makes_no_invitations() -> TestResult {
    let coordinator = NodeFixture::federated("core.test", None)?;
    let edge = NodeFixture::federated("edge.test", Some(&coordinator))?;
    let invite = |node: &NodeFixture| -> TestResult<_> {
        let mut command = arcd();
        command.args(["account-invite", "create", "--config"]);
        Ok(command.arg(&node.config_path).output()?)
    };
    printed(invite(&coordinator)?)?;
    let refused = refusal(invite(&edge)?, 1)?;
    assert!(refused.contains("coordinator"), "{refused}");
    Ok(())
}

/// Root names the account of the relay. Everybody else is that account, or has no business here.
#[test]
fn nobody_but_root_uses_the_files_of_another_account() -> TestResult {
    let node = NodeFixture::standalone()?;
    let identity = |account: &[&str]| -> TestResult<_> {
        let mut command = arcd();
        command
            .args(["identity", "--config"])
            .arg(&node.config_path);
        Ok(command.args(account).output()?)
    };
    let own_name = printed(Command::new("id").arg("-un").output()?)?;
    let own_name = own_name.trim_end();
    let own = printed(identity(&["--service-user", own_name])?)?;
    assert_eq!(own, printed(identity(&[])?)?);
    if own_name != "root" {
        let refused = refusal(identity(&["--service-user", "root"])?, 1)?;
        assert!(refused.contains("--service-user: only root "), "{refused}");
    }
    Ok(())
}
