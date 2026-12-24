//! Channel history through the daemon and across restarts.

mod disabled;
mod purge;

use super::{connect_registered_account, exercise_account_client};
use crate::support::{ArcClient, DaemonProcess, NodeFixture, TestResult, assert_contains, failure};

pub(super) fn enable_history(fixture: &NodeFixture) -> TestResult {
    fixture.replace_in_config("history_enabled = false", "history_enabled = true")
}

fn request_history(client: &mut ArcClient) -> TestResult {
    client.request_capabilities("batch server-time message-tags message-ids draft/chathistory labeled-response account-tag standard-replies agenc.ag/account-controls agenc.ag/channel-controls")
}

fn history(client: &mut ArcClient, command: &str) -> TestResult<Vec<String>> {
    client.send(command)?;
    client.read_until(|line| line.contains(" BATCH -"))
}

fn message_rows(lines: &[String]) -> Vec<&str> {
    lines
        .iter()
        .filter(|line| line.contains(" PRIVMSG #history ") || line.contains(" NOTICE #history "))
        .map(String::as_str)
        .collect()
}

#[test]
fn plaintext_history_preserves_identity_pages_and_policy_across_restart() -> TestResult {
    let fixture = NodeFixture::standalone()?;
    enable_history(&fixture)?;
    let mut first = DaemonProcess::start(&fixture.config_path)?;
    let (mut client, account) = exercise_account_client(&fixture)?;
    request_history(&mut client)?;
    let setup = client.send_and_sync(&[
        "JOIN #history",
        "CHANCTL REGISTER #history",
        "CHANCTL HISTORY #history ON",
    ])?;
    assert_contains(&setup, "NOTE CHANCTL UPDATED")?;
    let messages: Vec<_> = (0..10)
        .map(|number| format!("@+example/tag=value{number} PRIVMSG #history :message-{number:02}"))
        .collect();
    let _sent = client.send_and_sync(&messages)?;
    let initial = history(
        &mut client,
        "@label=history-test CHATHISTORY LATEST #history * 100",
    )?;
    assert_eq!(message_rows(&initial).len(), 10, "{initial:?}");
    assert_eq!(
        initial
            .iter()
            .filter(|line| line.contains(" BATCH +"))
            .count(),
        1
    );
    assert_eq!(
        initial
            .iter()
            .filter(|line| line.contains(" BATCH -"))
            .count(),
        1
    );
    assert_contains(&initial, "label=history-test")?;
    assert_contains(&initial, "+example/tag=value0")?;
    assert_contains(&initial, "AccountLive!")?;
    let originals: Vec<_> = message_rows(&initial)
        .iter()
        .map(|line| {
            line.split_once(" PRIVMSG #history :")
                .map(|(_, body)| body.to_owned())
                .ok_or_else(|| failure("missing history body"))
        })
        .collect::<TestResult<_>>()?;
    assert_eq!(originals.first().map(String::as_str), Some("message-00"));
    assert_eq!(originals.last().map(String::as_str), Some("message-09"));
    let _renamed = client.send_and_sync(&["NICK Changed"])?;
    let again = history(&mut client, "CHATHISTORY LATEST #history * 100")?;
    assert_contains(&again, "AccountLive!")?;
    assert!(!again.iter().any(|line| line.contains("Changed!")));
    let unknown = history(
        &mut client,
        "CHATHISTORY BEFORE #history msgid=AAAAAAAAAAAAAAAAAAAAAA 100",
    )?;
    assert!(message_rows(&unknown).is_empty());
    first.shut_down(&fixture, "history restart")?;
    drop(client);
    let mut second = DaemonProcess::start(&fixture.config_path)?;
    let mut reader = connect_registered_account(&fixture, "AfterRestart", account)?;
    request_history(&mut reader)?;
    let _joined = reader.send_and_sync(&["JOIN #history"])?;
    let restored = history(&mut reader, "CHATHISTORY LATEST #history * 100")?;
    assert_eq!(message_rows(&restored).len(), 10, "{restored:?}");
    assert_contains(&restored, "AccountLive!")?;
    let off = reader.send_and_sync(&[
        "CHANCTL HISTORY #history OFF",
        "CHATHISTORY LATEST #history * 100",
    ])?;
    assert!(message_rows(&off).is_empty());
    assert_contains(&off, " 481 AfterRestart :Command is unavailable")?;
    second.shut_down(&fixture, "history complete")?;
    Ok(())
}
