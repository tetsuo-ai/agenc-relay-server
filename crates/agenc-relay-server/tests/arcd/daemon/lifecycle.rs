//! How a relay starts, stops and starts again.

use std::fs::DirBuilder;
use std::net::TcpListener;
use std::os::unix::fs::DirBuilderExt as _;
use std::time::{SystemTime, UNIX_EPOCH};

use agenc_relay_auth::{AccountAnswer, CreationRefusal};
use agenc_relay_runtime::observe::log::{SECONDS_PER_HOUR, log_directory};

use crate::support::{
    ACCOUNT_LOGIN, AdminClient, ArcClient, NewAccount, NodeFixture, TestResult, account_session,
    arcd, assert_contains, connect_tcp, login_session, protected_path_text, refusal, start_node,
    wait_until, write_private,
};

/// The operating system says why, and the relay says where.
#[test]
fn a_relay_that_cannot_listen_names_the_address() -> TestResult {
    let node = NodeFixture::standalone()?;
    let _other_program = TcpListener::bind(node.public_address)?;
    let serve = arcd()
        .args(["serve", "--config"])
        .arg(&node.config_path)
        .output()?;
    let refused = refusal(serve, 1)?;
    let reason = format!("{}: Address already in use", node.public_address);
    assert!(refused.contains(&reason), "{refused}");
    Ok(())
}

/// The exit code lets the service manager start the relay again.
#[test]
fn an_operator_restarts_a_relay_that_keeps_its_accounts_and_channels() -> TestResult {
    let node = NodeFixture::standalone()?;
    let mut daemon = start_node(&node)?;
    let (mut client, account) = account_session(&node, "owner", ACCOUNT_LOGIN)?;
    client.join("#room")?;
    client.send_until("CHANCTL REGISTER #room", " NOTE CHANCTL UPDATED ")?;
    client.send_until("TOPIC #room :still here", " TOPIC #room ")?;

    AdminClient::connect(&node)?.run("RESTART :new version")?;
    let farewell = [":node.test ERROR :Server shutting down"];
    assert_eq!(client.shutdown_lines()?, farewell);
    assert_eq!(daemon.wait()?.code(), Some(75));

    let mut daemon = start_node(&node)?;
    let mut client = login_session(&node, "owner", ACCOUNT_LOGIN, account)?;
    client.join("#room")?;
    let topic = client.send_until("TOPIC #room", " 333 ")?;
    assert_contains(&topic, " 332 owner #room :still here")?;
    daemon.shut_down(&node, "tested")
}

#[test]
fn a_hangup_makes_a_relay_read_its_configuration_again() -> TestResult {
    let node = NodeFixture::standalone()?;
    let mut daemon = start_node(&node)?;
    let is_welcome_to = |name: &str| -> TestResult<bool> {
        let mut client = ArcClient::connect(&node)?;
        let welcome = client.complete_registration("reader")?;
        client.quit("bye")?;
        Ok(welcome.iter().any(|line| line.ends_with(name)))
    };
    assert!(is_welcome_to(":Welcome to FixtureNode")?);
    node.replace_in_config("FixtureNode", "Renamed")?;
    daemon.hang_up()?;
    wait_until("the relay has its new name", || {
        is_welcome_to(":Welcome to Renamed")
    })?;
    daemon.shut_down(&node, "tested")
}

/// The service manager takes a relay that SIGHUP ended for one that has stopped as it should.
#[test]
fn a_hangup_does_not_end_a_relay_that_is_starting() -> TestResult {
    let node = NodeFixture::standalone()?;
    let mut daemon = start_node(&node)?;
    let has_logged = |event: &str| Ok(node.log_text().contains(&format!("event={event} ")));
    wait_until("the relay opens its database", || {
        has_logged("process_started")
    })?;
    daemon.hang_up()?;
    wait_until("the relay has read its configuration again", || {
        has_logged("reload_applied")
    })?;
    daemon.shut_down(&node, "tested")
}

/// The storage, the encrypted chats and the log get their limits at the start. They have to hear of
/// other ones too.
#[test]
fn new_limits_reach_all_parts_of_a_running_relay() -> TestResult {
    let node = NodeFixture::standalone()?;
    let logs = log_directory(&node.data_dir);
    let hour = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs() / SECONDS_PER_HOUR;
    let old_log = logs.join(format!("arcd-{}.log", hour - 6));
    let mut private = DirBuilder::new();
    private.recursive(true).mode(0o700).create(&logs)?;
    write_private(&old_log, b"")?;
    let mut daemon = start_node(&node)?;
    let mut operator = AdminClient::connect(&node)?;
    assert!(old_log.exists());

    for (old, new) in [
        (
            "database_max_bytes = 1073741824",
            "database_max_bytes = 2000000000",
        ),
        ("total_max_bytes = 536870912", "total_max_bytes = 700000000"),
        ("log_retention_hours = 24", "log_retention_hours = 3"),
    ] {
        node.replace_in_config(old, new)?;
    }
    operator.run("REHASH :new limits")?;
    for (selector, figure, value) in [
        ("STORAGE", "database_max_bytes", 2_000_000_000),
        ("CONVERSATIONS", "conversation_max_bytes", 700_000_000),
    ] {
        let figures = operator.stats(selector)?;
        let expected = (figure.to_owned(), value);
        assert!(figures.contains(&expected), "{figures:?}");
    }
    wait_until("the old log is deleted", || Ok(!old_log.exists()))?;
    daemon.shut_down(&node, "tested")
}

/// Somebody who fills a relay with accounts can be connected already.
#[test]
fn an_operator_stops_new_accounts_without_a_restart() -> TestResult {
    let node = NodeFixture::standalone()?;
    let mut daemon = start_node(&node)?;
    let mut stranger = ArcClient::connect(&node)?;
    stranger.negotiate_sasl()?;
    node.replace_in_config("registration = \"open\"", "registration = \"closed\"")?;
    AdminClient::connect(&node)?.run("REHASH :no new accounts")?;
    let account = NewAccount {
        login: ACCOUNT_LOGIN,
        root: [0; 32],
        invitation: None,
    };
    assert!(matches!(
        stranger.request_account(&node, account)?,
        AccountAnswer::CreationRefused(CreationRefusal::Closed)
    ));
    daemon.shut_down(&node, "tested")
}

/// Only the operator decides when a relay stops, and the exit code tells the service manager not
/// to start it again.
#[test]
fn clients_that_do_not_talk_or_read_cannot_hold_up_a_relay_that_stops() -> TestResult {
    let node = NodeFixture::standalone()?;
    let motd = node.root.path().join("motd");
    let line = "x".repeat(8_000);
    write_private(&motd, [line.as_str(); 8].join("\n").as_bytes())?;
    let setting = format!("motd_file = \"{}\"", protected_path_text(&motd)?);
    node.replace_in_config("\n[privacy]\n", &format!("\n[privacy]\n{setting}\n"))?;
    let mut daemon = start_node(&node)?;
    let _silent = connect_tcp(node.public_address)?;
    let mut client = ArcClient::connect(&node)?;
    client.complete_registration("reader")?;

    // So much waits only if the operating system takes no more for this client.
    let mut operator = AdminClient::connect(&node)?;
    wait_until("the client is stuck", || {
        client.send("MOTD")?;
        let figures = operator.stats("QUEUES")?;
        let mut waiting = figures
            .iter()
            .filter(|(name, _)| name == "client_queued_bytes");
        Ok(waiting.any(|(_, bytes)| *bytes > 200_000))
    })?;
    daemon.shut_down(&node, "tested")
}
