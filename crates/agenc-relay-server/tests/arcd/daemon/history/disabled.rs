//! Retained rows outlive a restart that serves without history.

use agenc_relay_types::AccountId;

use super::super::{connect_registered_account, exercise_account_client};
use super::{enable_history, history, message_rows, request_history};
use crate::support::{ArcClient, DaemonProcess, NodeFixture, TestResult, assert_contains, failure};

fn set_enabled(fixture: &NodeFixture, enabled: bool) -> TestResult {
    fixture.replace_in_config(
        &format!("history_enabled = {}", !enabled),
        &format!("history_enabled = {enabled}"),
    )
}

fn logical_rows(lines: &[String]) -> TestResult<Vec<String>> {
    message_rows(lines)
        .into_iter()
        .map(|line| {
            let (tags, message) = line
                .split_once(' ')
                .ok_or_else(|| failure("history row omitted tags"))?;
            let tags = tags
                .trim_start_matches('@')
                .split(';')
                .filter(|tag| !tag.starts_with("batch="))
                .collect::<Vec<_>>()
                .join(";");
            Ok(format!("@{tags} {message}"))
        })
        .collect()
}

fn seed_rows(fixture: &NodeFixture) -> TestResult<(AccountId, Vec<String>)> {
    enable_history(fixture)?;
    let mut daemon = DaemonProcess::start(&fixture.config_path)?;
    let (mut client, account) = exercise_account_client(fixture)?;
    request_history(&mut client)?;
    let _setup = client.send_and_sync(&[
        "JOIN #history",
        "CHANCTL REGISTER #history",
        "CHANCTL HISTORY #history ON",
        "@+example/preserved=first PRIVMSG #history :retained-first",
        "NOTICE #history :retained-second",
    ])?;
    let rows = logical_rows(&history(&mut client, "CHATHISTORY LATEST #history * 100")?)?;
    assert_eq!(rows.len(), 2);
    daemon.shut_down(fixture, "disabled history restart")?;
    Ok((account, rows))
}

fn serve_without_history(fixture: &NodeFixture, account: AccountId) -> TestResult {
    let mut daemon = DaemonProcess::start(&fixture.config_path)?;
    let offered = ArcClient::connect(fixture)?.capabilities()?;
    assert!(
        !offered
            .iter()
            .any(|line| line.contains("draft/chathistory"))
    );
    let mut client = connect_registered_account(fixture, "DisabledHistory", account)?;
    let output = client.send_and_sync(&[
        "JOIN #history",
        "PRIVMSG #history :not-retained-while-disabled",
        "CHATHISTORY LATEST #history * 100",
    ])?;
    assert!(message_rows(&output).is_empty(), "{output:?}");
    assert_contains(&output, " 481 DisabledHistory :Permission denied")?;
    daemon.shut_down(fixture, "disabled history restart")
}

#[test]
fn a_restart_without_history_preserves_the_retained_rows() -> TestResult {
    let fixture = NodeFixture::standalone()?;
    let (account, original) = seed_rows(&fixture)?;
    set_enabled(&fixture, false)?;
    serve_without_history(&fixture, account)?;
    set_enabled(&fixture, true)?;
    let mut daemon = DaemonProcess::start(&fixture.config_path)?;
    let mut client = connect_registered_account(&fixture, "RestoredHistory", account)?;
    request_history(&mut client)?;
    client.send_and_sync(&["JOIN #history"])?;
    let restored = history(&mut client, "CHATHISTORY LATEST #history * 100")?;
    assert_eq!(logical_rows(&restored)?, original);
    daemon.shut_down(&fixture, "disabled history complete")
}
