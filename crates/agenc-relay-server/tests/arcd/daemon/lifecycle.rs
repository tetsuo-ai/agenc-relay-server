//! A daemon served by every kind of session, restarted, and stopped.

use agenc_relay_types::{AccountId, AccountRandomId, ChannelInstanceId, ServerId, UserId};

use super::{connect_registered_account, connect_registered_guest, exercise_account_client};
use crate::support::{
    AdminClient, ArcClient, DaemonProcess, NodeFixture, TestError, TestResult, arcd,
    assert_contains, failure,
};

const SOFTWARE_NAME: &str = concat!("arcd-", env!("CARGO_PKG_VERSION"));

fn exercise_client(fixture: &NodeFixture) -> TestResult<ArcClient> {
    let mut client = connect_registered_guest(fixture, "LiveUser")?;

    let public_oper = client.send_until("OPER root password", " 481 ")?;
    assert_contains(&public_oper, " 481 ")?;
    assert_contains(&client.send_until("MOTD", " 422 ")?, " 422 ")?;
    assert_contains(&client.send_until("VERSION", " 374 ")?, SOFTWARE_NAME)?;
    assert_contains(&client.send_until("TIME", " 391 ")?, " 391 ")?;
    assert_contains(&client.send_until("INFO", " 374 ")?, " 374 ")?;
    assert_contains(
        &client.send_until("LINKS", " 374 ")?,
        "topology is not publicly exposed",
    )?;
    assert_contains(&client.send_until("LUSERS", " 255 ")?, " 255 ")?;

    assert_contains(&client.send_until("JOIN #live", " 366 ")?, " 366 ")?;
    assert_contains(&client.send_until("MODE #live", " 329 ")?, " 324 ")?;
    assert_contains(
        &client.send_until("MODE #live +imt", " MODE #live ")?,
        " MODE #live ",
    )?;
    assert_contains(
        &client.send_until("TOPIC #live :retained topic", " TOPIC #live ")?,
        " TOPIC #live ",
    )?;
    assert_contains(&client.send_until("TOPIC #live", " 333 ")?, " 332 ")?;
    assert_contains(&client.send_until("NAMES #live", " 366 ")?, " 353 ")?;
    // A concealed or missing target answers no earlier than
    // the configured floor, and the delayed answer keeps its place in the
    // connection's order: the refusal precedes the next command's reply.
    client.send("TOPIC #absent")?;
    client.send("PING :floor-order")?;
    let floored = client.read_until(|line| line.ends_with("PONG :floor-order"))?;
    let refusal = floored.iter().position(|line| line.contains("#absent"));
    let pong = floored
        .iter()
        .position(|line| line.ends_with("PONG :floor-order"));
    assert!(
        refusal.is_some() && pong.is_some() && refusal < pong,
        "the floored refusal must precede the next reply: {floored:?}"
    );
    assert_contains(&client.send_until("LIST", " 323 ")?, " 322 ")?;
    assert_contains(&client.send_until("WHO #live", " 315 ")?, " 352 ")?;
    assert_contains(&client.send_until("WHOIS LiveUser", " 318 ")?, " 311 ")?;
    assert_contains(&client.send_until("WHOWAS Nobody", " 369 ")?, " 406 ")?;
    assert_contains(
        &client.send_until("ISON LiveUser Nobody", " 303 ")?,
        "LiveUser",
    )?;
    assert_contains(
        &client.send_until("USERHOST LiveUser", " 302 ")?,
        "LiveUser",
    )?;
    assert_contains(&client.send_until("MODE LiveUser", " 221 ")?, " 221 ")?;

    assert_contains(
        &client.send_until("PRIVMSG #live :hello channel", " PRIVMSG #live ")?,
        "hello channel",
    )?;
    assert_contains(
        &client.send_until("NOTICE #live :notice channel", " NOTICE #live ")?,
        "notice channel",
    )?;
    assert_contains(
        &client.send_until("@+typing=active TAGMSG #live", " TAGMSG #live")?,
        " TAGMSG #live",
    )?;
    assert_contains(&client.send_until("AWAY :out to lunch", " 306 ")?, " 306 ")?;
    assert_contains(&client.send_until("AWAY", " 305 ")?, " 305 ")?;
    assert_contains(
        &client.send_until("SETNAME :Live Operator", " SETNAME ")?,
        "Live Operator",
    )?;
    assert_contains(
        &client.send_until("NICK LiveRenamed", " NICK ")?,
        "LiveRenamed",
    )?;
    assert_contains(
        &client.send_until("PART #live :leaving now", " PART #live ")?,
        "leaving now",
    )?;
    assert_contains(&client.send_until("JOIN #live", " 366 ")?, " 366 ")?;
    Ok(client)
}

fn exercise_admin(fixture: &NodeFixture, live_account: AccountId) -> TestResult<AdminClient<'_>> {
    let mut admin = AdminClient::connect(fixture)?;
    assert_eq!(admin.command_line("PING live")?, "PONG :live");
    admin.send("PONG live")?;
    assert_eq!(admin.command_line("PING after-pong")?, "PONG :after-pong");

    assert_eq!(admin.command_line("MOTD")?, "422 * :MOTD File is missing");
    assert_contains(&admin.command_until("VERSION", " 374 ")?, SOFTWARE_NAME)?;
    assert_contains(&[admin.command_line("TIME")?], " 391 ")?;
    let info = admin.command_until("INFO", " 374 ")?;
    assert_eq!(info.len(), 2);
    assert_eq!(
        info.first().map(String::as_str),
        Some(":arcd 371 * :health readiness=1 liveness=1")
    );
    assert_contains(
        &admin.command_until("LINKS", " 374 ")?,
        "topology is not exposed",
    )?;

    for (selector, fields) in [
        ("RUNTIME", 9_usize),
        ("STORAGE", 14),
        ("FEDERATION", 6),
        ("QUEUES", 10),
        ("RATES", 8),
    ] {
        let lines = admin.command_batch(&format!("STATS {selector}"))?;
        assert_eq!(lines.len(), fields + 2);
        assert_contains(&lines, &format!("agenc.ag/stats {selector} {fields} "))?;
    }

    let user = UserId::from_bytes([31; 16]).to_base64url();
    assert_contains(
        &[admin.command_line(&format!("KILL {user} :test target"))?],
        "FAIL KILL INVALID_TARGET",
    )?;
    let account = AccountRandomId::from_bytes([32; 16])
        .to_account_id()
        .to_text();
    assert_contains(
        &[admin.command_line(&format!("ACCOUNT SUSPEND {account} 60 :test target"))?],
        "FAIL ACCOUNT INVALID_TARGET",
    )?;
    assert_contains(
        &[admin.command_line(&format!("ACCOUNT RESTORE {account} :test target"))?],
        "FAIL ACCOUNT INVALID_TARGET",
    )?;
    assert_eq!(
        admin.command_line(&format!(
            "ACCOUNT SUSPEND {} 60 :live policy test",
            live_account.to_text()
        ))?,
        "NOTE ACCOUNT OK :Account suspended"
    );
    assert_eq!(
        admin.command_line(&format!(
            "ACCOUNT RESTORE {} :live policy test",
            live_account.to_text()
        ))?,
        "NOTE ACCOUNT OK :Account restored"
    );
    let channel = ChannelInstanceId::from_bytes([33; 16]).to_base64url();
    assert_contains(
        &[admin.command_line(&format!("CHANNEL QUARANTINE {channel} :test target"))?],
        "FAIL CHANNEL INVALID_TARGET",
    )?;
    let peer = ServerId::from_bytes([34; 16]).to_base64url();
    for (verb, command) in [
        ("CONNECT", format!("CONNECT {peer} :test target")),
        ("SQUIT", format!("SQUIT {peer} :test target")),
        ("PEER", format!("PEER QUARANTINE {peer} :test target")),
    ] {
        assert_eq!(
            admin.command_line(&command)?,
            format!("FAIL {verb} UNAVAILABLE :Command unavailable")
        );
    }

    assert_eq!(
        admin.command_line("REHASH :test reload")?,
        "NOTE REHASH OK :Configuration unchanged"
    );
    assert_eq!(
        admin.command_line("BACKUP CREATE :test backup")?,
        "NOTE BACKUP OK :Backup created"
    );
    let export = admin.command_batch("AUDIT EXPORT 0 0")?;
    assert_contains(&export, "agenc.ag/audit 0 0")?;
    Ok(admin)
}

fn with_log(fixture: &NodeFixture, step: &str, error: &TestError) -> TestError {
    failure(format!(
        "{step} failed: {error}; log: {}",
        fixture.log_text()
    ))
}

#[test]
fn a_node_serves_restarts_reconciles_and_stops() -> TestResult {
    let fixture = NodeFixture::standalone()?;
    let mut first = DaemonProcess::start(&fixture.config_path)?;
    let mut client = exercise_client(&fixture)?;
    let (mut account_client, account_id) = exercise_account_client(&fixture)
        .map_err(|error| with_log(&fixture, "account transcript", &error))?;
    let mut admin = exercise_admin(&fixture, account_id)?;
    account_client.expect_closed_without_output()?;
    let mut restored_account = connect_registered_account(&fixture, "AccountRestored", account_id)
        .map_err(|error| with_log(&fixture, "account reconnect after restore", &error))?;

    let disposable = AdminClient::connect(&fixture)?;
    disposable.quit()?;
    admin.confirm_process("RESTART :test restart")?;
    let shutdown = client.shutdown_lines()?;
    assert_contains(&shutdown, "ERROR :Server shutting down")?;
    let account_shutdown = restored_account.shutdown_lines()?;
    assert_contains(&account_shutdown, "ERROR :Server shutting down")?;
    let restart_status = first.wait()?;
    if restart_status.code() != Some(75) {
        return Err(failure(format!(
            "restart exited with {restart_status}; logs: {}",
            fixture.log_text()
        )));
    }

    let mut second = DaemonProcess::start(&fixture.config_path)?;
    let mut persisted_account =
        connect_registered_account(&fixture, "AccountPersisted", account_id)
            .map_err(|error| with_log(&fixture, "account reconnect after restart", &error))?;
    let mut admin = AdminClient::connect(&fixture)?;
    let info = admin.command_until("INFO", " 374 ")?;
    assert_eq!(
        info.first().map(String::as_str),
        Some(":arcd 371 * :health readiness=1 liveness=1")
    );
    admin.confirm_process("DIE :test shutdown")?;
    let account_shutdown = persisted_account.shutdown_lines()?;
    assert_contains(&account_shutdown, "ERROR :Server shutting down")?;
    assert!(second.wait()?.success());

    let onboarding = arcd()
        .arg("print-onboarding")
        .arg("--config")
        .arg(&fixture.config_path)
        .output()?;
    assert!(onboarding.status.success());
    assert!(onboarding.stderr.is_empty());
    assert_contains(
        &[String::from_utf8(onboarding.stdout)?],
        &fixture.network_id.to_base64url(),
    )?;
    Ok(())
}
