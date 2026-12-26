//! `arcd admin`: an operator gives commands to a running relay, on the same machine or over TLS.

use std::fs::File;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use agenc_relay_admin::AdminReply;
use agenc_relay_config::encode_base64url;
use agenc_relay_crypto::OsEntropy;

use super::{line_value, printed, refusal};
use crate::support::{
    AdminClient, NodeFixture, TestResult, account_session, arcd, protected_path_text,
    reserve_loopback_address, run_network, start_node, write_private,
};

/// The signing key of the operator that `arcd init` has made.
fn operator_key(node: &NodeFixture) -> PathBuf {
    node.config_path.with_file_name("operator.key")
}

/// The tool with a command for a relay on this machine. Nobody can answer its questions.
fn administration(node: &NodeFixture, command: &[&str]) -> Command {
    let mut tool = arcd();
    tool.arg("admin")
        .arg("--config")
        .arg(&node.config_path)
        .arg("--key-file")
        .arg(operator_key(node))
        .args(command);
    tool
}

fn administer(node: &NodeFixture, command: &[&str]) -> TestResult<Output> {
    Ok(administration(node, command).output()?)
}

#[test]
fn an_operator_administers_a_relay_on_the_same_machine() -> TestResult {
    let node = NodeFixture::standalone()?;
    let mut daemon = start_node(&node)?;
    AdminClient::connect(&node)?;
    assert_eq!(
        printed(administer(&node, &["VERSION"])?)?,
        format!("arcd-{}\n", env!("CARGO_PKG_VERSION"))
    );
    assert_eq!(printed(administer(&node, &["info"])?)?, "ready=1\nlive=1\n");

    let nobody = "AAAAAAAAAAAAAAAAAAAAAA";
    let refused = refusal(administer(&node, &["KILL", nobody, "gone"])?, 1)?;
    assert!(refused.contains("INVALID_TARGET"), "{refused}");
    let refused = refusal(administer(&node, &["DIE", "by", "mistake"])?, 1)?;
    assert!(refused.contains("--yes"), "{refused}");
    printed(administer(&node, &["PING"])?)?;

    printed(administer(&node, &["--yes", "DIE", "planned"])?)?;
    assert!(daemon.wait()?.success());
    let refused = refusal(administer(&node, &["PING"])?, 1)?;
    assert!(refused.contains("does the relay run?"), "{refused}");
    Ok(())
}

/// A script has to know the difference between a command that has failed and one that it cannot
/// read about.
#[test]
fn a_command_stays_done_if_its_answer_cannot_be_written() -> TestResult {
    let node = NodeFixture::standalone()?;
    let mut daemon = start_node(&node)?;
    AdminClient::connect(&node)?;
    let without_room = |command: &[&str]| -> TestResult<Output> {
        let full = File::options().write(true).open("/dev/full")?;
        Ok(administration(&node, command).stdout(full).output()?)
    };
    let failed = refusal(without_room(&["INFO"])?, 1)?;
    assert!(failed.contains("cannot write the output"), "{failed}");
    let unknown = refusal(without_room(&["REHASH", "nothing new"])?, 3)?;
    assert!(unknown.contains("everything is done"), "{unknown}");
    let log = printed(administer(&node, &["AUDIT", "EXPORT", "0", "9"])?)?;
    assert!(log.contains("succeeded: REHASH :nothing new"), "{log}");
    daemon.stop()?;
    Ok(())
}

/// An auditor can check a record only as it was signed.
#[test]
fn an_archive_of_the_log_has_the_signed_records() -> TestResult {
    let node = NodeFixture::standalone()?;
    let mut daemon = start_node(&node)?;
    let mut operator = AdminClient::connect(&node)?;
    operator.run("REHASH :nothing new")?;
    let mut expected = String::new();
    for reply in operator.run("AUDIT EXPORT 0 1")? {
        if let AdminReply::Event(event) = reply {
            expected += &format!("event {}\n", encode_base64url(&event.encode()));
        }
    }
    assert_eq!(expected.lines().count(), 2);
    let export = ["--records", "AUDIT", "EXPORT", "0", "1"];
    assert_eq!(printed(administer(&node, &export)?)?, expected);
    daemon.shut_down(&node, "tested")
}

#[test]
fn a_failure_keeps_its_exit_code_if_its_text_cannot_be_written() -> TestResult {
    let full = File::options().write(true).open("/dev/full")?;
    let mut check = arcd();
    check.args(["check-config", "--config", "/missing"]);
    assert_eq!(check.stderr(full).status()?.code(), Some(1));
    Ok(())
}

/// `KILL`, `ACCOUNT` and `CHANNEL` take the IDs that `SHOW` prints.
#[test]
fn an_operator_finds_a_user_an_account_and_a_channel_to_act_on() -> TestResult {
    let node = NodeFixture::standalone()?;
    let mut daemon = start_node(&node)?;
    let (mut member, account) = account_session(&node, "Warden", "shown-account")?;
    member.join("#Lobby")?;
    member.send_until("CHANCTL REGISTER #Lobby", " NOTE CHANCTL UPDATED ")?;
    let account = account.to_text();
    let show = |kind: &str, name: &str| printed(administer(&node, &["SHOW", kind, name])?);

    let shown = show("USER", "warden")?;
    let user = line_value(&shown, "user")?.to_owned();
    assert_eq!(line_value(&shown, "nickname")?, "Warden");
    assert_eq!(line_value(&shown, "account")?, account);
    let relay = format!("{} {}", node.dns_name, node.server_id.to_base64url());
    assert_eq!(line_value(&shown, "relay")?, relay);
    let shown = show("ACCOUNT", &account)?;
    let session = format!("{user} Warden {}", node.dns_name);
    assert_eq!(line_value(&shown, "session")?, session);
    let shown = show("CHANNEL", "#lobby")?;
    let channel = line_value(&shown, "channel")?.to_owned();
    let expected = [
        ("name", "#Lobby"),
        ("registered", "yes"),
        ("members", "1"),
        ("closed", "no"),
        ("history", "off"),
    ];
    for (name, value) in expected {
        assert_eq!(line_value(&shown, name)?, value, "{shown}");
    }

    printed(administer(&node, &["KILL", &user, "spam"])?)?;
    member.expect_removal()?;
    printed(administer(
        &node,
        &["ACCOUNT", "SUSPEND", &account, "3600", "spam"],
    )?)?;
    let shown = show("ACCOUNT", &account)?;
    let until = line_value(&shown, "suspended_until")?;
    assert!(until.starts_with("20") && until.ends_with('Z'), "{until}");
    printed(administer(
        &node,
        &["CHANNEL", "QUARANTINE", &channel, "spam"],
    )?)?;
    assert_eq!(line_value(&show("CHANNEL", &channel)?, "closed")?, "yes");

    let refused = refusal(administer(&node, &["SHOW", "USER", "nobody"])?, 1)?;
    assert!(refused.contains("INVALID_TARGET"), "{refused}");
    let log = printed(administer(&node, &["AUDIT", "EXPORT", "0", "0"])?)?;
    assert!(log.ends_with(" answered: SHOW USER warden\n"), "{log}");
    daemon.shut_down(&node, "done")?;
    let log = node.log_text();
    assert!(
        log.contains(" purpose=client_tls error=ended_by_operator "),
        "{log}"
    );
    Ok(())
}

/// An edge knows only the users that are connected to it, and `KILL` ends their sessions there.
#[test]
fn an_edge_shows_and_removes_the_users_that_are_connected_to_it() -> TestResult {
    run_network(|network, _nodes| {
        let edge = &network.edge_a;
        let (mut member, account) = account_session(edge, "Warden", "edge-account")?;
        let shown = printed(administer(edge, &["SHOW", "USER", "warden"])?)?;
        let at_the_coordinator = administer(&network.coordinator, &["SHOW", "USER", "warden"])?;
        assert_eq!(shown, printed(at_the_coordinator)?);
        let account = account.to_text();
        for (node, target, code) in [
            (edge, ["ACCOUNT", &account], "UNAVAILABLE"),
            (edge, ["CHANNEL", "#lobby"], "UNAVAILABLE"),
            (&network.edge_b, ["USER", "warden"], "INVALID_TARGET"),
        ] {
            let refused = refusal(administer(node, &["SHOW", target[0], target[1]])?, 1)?;
            assert!(refused.contains(code), "{refused}");
        }
        let user = line_value(&shown, "user")?;
        printed(administer(edge, &["KILL", user, "spam"])?)?;
        member.expect_removal()?;
        Ok(())
    })
}

/// Writes a new TLS key, and returns its file and the pin that `arcd` prints for it.
fn new_tls_key(node: &NodeFixture, name: &str) -> TestResult<(PathBuf, String)> {
    let path = node.data_dir.join("keys").join(name);
    let mut key = [0; 32];
    OsEntropy::fill(&mut key)?;
    write_private(&path, &key)?;
    let described = arcd()
        .args(["identity", "--key-file"])
        .arg(&path)
        .output()?;
    let pin = line_value(&printed(described)?, "tls-pin")?.to_owned();
    Ok((path, pin))
}

/// What an operator elsewhere knows of a relay.
struct Remote<'a> {
    node: &'a NodeFixture,
    address: String,
    /// The output of `arcd identity` on the relay.
    identity: String,
    listener_pin: String,
    operator_tls_key: PathBuf,
}

impl<'a> Remote<'a> {
    /// Gives the relay a listener for its operator.
    fn prepare(node: &'a NodeFixture) -> TestResult<Self> {
        let (listener_key, listener_pin) = new_tls_key(node, "admin-tls.key")?;
        let (operator_tls_key, operator_pin) = new_tls_key(node, "operator-tls.key")?;
        let address = reserve_loopback_address()?.to_string();
        node.replace_in_config(
            "\n[federation]\n",
            &format!(
                "\n[[listeners.endpoint]]\nname = \"admin-tls\"\nenabled = true\n\
                 purpose = \"admin_tls\"\nbind = \"{address}\"\nmax_connections = 4\n\
                 tls_private_key_file = \"{}\"\n\n[federation]\n",
                protected_path_text(&listener_key)?
            ),
        )?;
        node.replace_in_config(
            "local_uids = ",
            &format!("tls_spki_sha256 = \"{operator_pin}\"\nlocal_uids = "),
        )?;
        let config = protected_path_text(&node.config_path)?;
        Ok(Self {
            node,
            address,
            identity: printed(arcd().args(["identity", "--config", config]).output()?)?,
            listener_pin,
            operator_tls_key,
        })
    }

    fn administer(&self, pin: &str, tls_key: &Path, command: &[&str]) -> TestResult<Output> {
        Ok(arcd()
            .args(["admin", "--connect", &self.address, "--tls-pin", pin])
            .arg("--tls-key-file")
            .arg(tls_key)
            .args(["--network-id", line_value(&self.identity, "network-id")?])
            .args(["--server-id", line_value(&self.identity, "server-id")?])
            .arg("--key-file")
            .arg(operator_key(self.node))
            .args(command)
            .output()?)
    }

    /// A command with the right keys.
    fn command(&self, command: &[&str]) -> TestResult<Output> {
        self.administer(&self.listener_pin, &self.operator_tls_key, command)
    }
}

#[test]
fn an_operator_administers_a_relay_over_tls() -> TestResult {
    let node = NodeFixture::standalone()?;
    let relay = Remote::prepare(&node)?;
    assert_eq!(
        line_value(&relay.identity, "listener.admin-tls.tls-pin")?,
        relay.listener_pin
    );
    let (stranger_key, stranger_pin) = new_tls_key(&node, "stranger-tls.key")?;
    let mut daemon = start_node(&node)?;
    AdminClient::connect(&node)?;

    printed(relay.command(&["PING"])?)?;
    let refused = refusal(
        relay.administer(&stranger_pin, &relay.operator_tls_key, &["PING"])?,
        1,
    )?;
    assert!(refused.contains("--tls-pin"), "{refused}");
    let refused = refusal(
        relay.administer(&relay.listener_pin, &stranger_key, &["PING"])?,
        1,
    )?;
    assert!(refused.contains("tls_spki_sha256"), "{refused}");
    printed(relay.command(&["--yes", "DIE", "planned"])?)?;
    assert!(daemon.wait()?.success());
    let log = node.log_text();
    let mut lines = log.lines();
    assert!(lines.any(|line| {
        line.starts_with("event=connection_admitted ") && line.contains(" purpose=admin_tls ")
    }));
    Ok(())
}

/// The guide wants that for a stolen key. A new key needs a restart, but nobody has to wait for it.
#[test]
fn an_operator_elsewhere_is_locked_out_by_a_reload() -> TestResult {
    let node = NodeFixture::standalone()?;
    let relay = Remote::prepare(&node)?;
    let mut daemon = start_node(&node)?;
    AdminClient::connect(&node)?;
    printed(relay.command(&["PING"])?)?;

    node.replace_in_config(
        "\"process\"]\nenabled = true",
        "\"process\"]\nenabled = false",
    )?;
    printed(administer(&node, &["REHASH", "a stolen key"])?)?;
    let refused = refusal(relay.command(&["PING"])?, 1)?;
    assert!(refused.contains("tls_spki_sha256"), "{refused}");
    refusal(administer(&node, &["PING"])?, 1)?;
    assert!(daemon.stop()?.success());
    Ok(())
}
