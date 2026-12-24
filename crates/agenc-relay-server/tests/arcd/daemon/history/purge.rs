//! Signed purge confirmation, physical deletion, and restart behavior.

use agenc_relay_storage::TableId;
use agenc_relay_storage::history_records::HistoryControlRecord;
use agenc_relay_types::ChannelInstanceId;

use super::super::{connect_registered_account, exercise_account_client};
use super::{enable_history, message_rows, request_history};
use crate::support::{
    AdminClient, ArcClient, DaemonProcess, NodeDatabase, NodeFixture, TestResult, assert_contains,
    failure,
};

fn retained(client: &mut ArcClient, phase: &str) -> TestResult<Vec<String>> {
    client.send("CHATHISTORY LATEST #history * 100")?;
    let lines = client
        .read_until(|line| line.contains(" BATCH -") || line.contains("FAIL CHATHISTORY"))
        .map_err(|error| failure(format!("{phase}: {error}")))?;
    if lines.iter().any(|line| line.contains("FAIL CHATHISTORY")) {
        return Err(failure(format!("{phase}: {lines:?}")));
    }
    Ok(lines)
}

fn until(client: &mut ArcClient, command: &str, ending: &str) -> TestResult<Vec<String>> {
    client
        .send_until(command, ending)
        .map_err(|error| failure(format!("{command}: {error}")))
}

/// The one stored channel and how many of its messages are retained.
fn stored_history(fixture: &NodeFixture) -> TestResult<(ChannelInstanceId, usize)> {
    let database = NodeDatabase::open(fixture)?;
    let channels = database.values(TableId::Channel)?;
    let [(channel, _)] = channels.as_slice() else {
        return Err(failure(format!("{} channels are stored", channels.len())));
    };
    let channel = ChannelInstanceId::from_bytes(channel.as_slice().try_into()?);
    let state = database.state().state_generation();
    let mut messages = 0;
    for (key, value) in database.values(TableId::History)? {
        if key.get(16..) != Some(&[0; 8]) {
            messages += 1;
            continue;
        }
        let control = HistoryControlRecord::decode(value.body())?;
        assert!(control.history_authorization_generation <= state);
        assert!(control.high_water_sequence <= state);
    }
    database.close()?;
    Ok((channel, messages))
}

#[test]
fn confirmed_history_purge_deletes_rows_before_success_and_preserves_new_messages() -> TestResult {
    let fixture = NodeFixture::standalone()?;
    enable_history(&fixture)?;
    let mut first = DaemonProcess::start(&fixture.config_path)?;
    let (mut client, account) = exercise_account_client(&fixture)?;
    request_history(&mut client)?;
    let _joined = until(&mut client, "JOIN #history", " 366 ")?;
    for command in ["CHANCTL REGISTER #history", "CHANCTL HISTORY #history ON"] {
        let setup = until(&mut client, command, "CHANCTL")?;
        assert_contains(&setup, "NOTE CHANCTL UPDATED")?;
    }
    let _captured = client.send_and_sync(&["PRIVMSG #history :before-purge"])?;
    assert_eq!(
        message_rows(&retained(&mut client, "initial capture")?).len(),
        1
    );
    first.shut_down(&fixture, "identify history instance")?;
    drop(client);
    let (channel, rows) = stored_history(&fixture)?;
    assert_eq!(rows, 1);

    let mut second = DaemonProcess::start(&fixture.config_path)?;
    let mut client = connect_registered_account(&fixture, "PurgeReader", account)
        .map_err(|error| failure(format!("restart before purge: {error}")))?;
    request_history(&mut client)?;
    let _joined = until(&mut client, "JOIN #history", " 366 ")?;
    let mut admin = AdminClient::connect(&fixture)?;
    let command = format!(
        "CHANNEL HISTORY PURGE {} :delete retained plaintext",
        channel.to_base64url()
    );
    let token = admin.request_confirmation(&command)?;
    // A purge that was never confirmed does not hide or delete retained messages.
    assert_eq!(
        message_rows(&retained(&mut client, "unconfirmed purge")?).len(),
        1
    );
    let result = admin.confirm(&command, &token)?;
    assert!(
        result.contains("NOTE CHANNEL OK :Channel history purged"),
        "{result}"
    );
    assert!(message_rows(&retained(&mut client, "completed purge")?).is_empty());
    admin.confirm_process("DIE :verify physical purge")?;
    assert!(second.wait()?.success(), "{}", fixture.log_text());
    drop(client);
    assert_eq!(stored_history(&fixture)?.1, 0);

    let mut third = DaemonProcess::start(&fixture.config_path)?;
    let mut client = connect_registered_account(&fixture, "AfterPurge", account)
        .map_err(|error| failure(format!("restart after purge: {error}")))?;
    request_history(&mut client)?;
    let _joined = until(&mut client, "JOIN #history", " 366 ")?;
    let _captured = client.send_and_sync(&["PRIVMSG #history :after-purge"])?;
    let current = retained(&mut client, "new message after restart")?;
    assert_eq!(message_rows(&current).len(), 1);
    assert_contains(&current, "after-purge")?;
    assert!(!current.iter().any(|line| line.contains("before-purge")));
    third.shut_down(&fixture, "purge test complete")?;
    Ok(())
}
