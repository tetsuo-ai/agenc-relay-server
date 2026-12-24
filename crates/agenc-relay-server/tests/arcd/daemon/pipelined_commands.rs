//! Pipelined commands are processed in order, never refused for
//! being in flight, and a server-initiated close names its reason.

use std::io::Write as _;

use super::exercise_account_client;
use crate::support::{ArcClient, DaemonProcess, NodeFixture, TestResult, assert_contains};

const CHANNEL: &str = "#pipeline";

/// Registers `nickname` and joins the shared channel.
fn member(fixture: &NodeFixture, nickname: &str) -> TestResult<ArcClient> {
    let mut client = ArcClient::connect(fixture)?;
    let registered = client.complete_registration(nickname)?;
    assert_contains(&registered, &format!(" 001 {nickname} "))?;
    client.send_until(&format!("JOIN {CHANNEL}"), " 366 ")?;
    Ok(client)
}

/// Writes every line plus the marker `PING` with one transport write.
fn write_pipelined(client: &mut ArcClient, lines: &[String]) -> TestResult {
    let mut bytes = Vec::new();
    for line in lines {
        bytes.extend_from_slice(line.as_bytes());
        bytes.extend_from_slice(b"\r\n");
    }
    bytes.extend_from_slice(b"PING :pipelined\r\n");
    client.reader.get_mut().write_all(&bytes)?;
    client.reader.get_mut().flush()?;
    Ok(())
}

fn bodies(count: usize) -> Vec<String> {
    (0..count)
        .map(|index| format!("burst-{index:02}"))
        .collect()
}

/// Raises the two per-sender message buckets to their largest
/// values, so the burst sizes below measure the output path and not the
/// sender rate limit.
fn fixture_with_wide_message_buckets() -> TestResult<NodeFixture> {
    let fixture = NodeFixture::standalone()?;
    fixture.replace_in_config("\n[limits.rate.preauth_command]",
        "\n[limits.rate.guest_message]\nrefill_tokens = 5\nrefill_seconds = 1\nburst = 20\n\n[limits.rate.account_message]\nrefill_tokens = 20\nrefill_seconds = 1\nburst = 100\n\n[limits.rate.preauth_command]",)?;
    Ok(fixture)
}

fn privmsgs(expected: &[String]) -> Vec<String> {
    expected
        .iter()
        .map(|body| format!("PRIVMSG {CHANNEL} :{body}"))
        .collect()
}

fn delivered_bodies(received: &[String]) -> Vec<String> {
    received
        .iter()
        .filter_map(|line| line.split_once(" :burst-"))
        .map(|(_, tail)| format!("burst-{tail}"))
        .collect()
}

/// The sender pipelines `count` PRIVMSGs and a marker in one write; the
/// second member receives every message in order, the sender receives only
/// its `PONG`, and nobody is closed.
fn assert_pipelined_delivery(
    fixture: &NodeFixture,
    sender: &mut ArcClient,
    count: usize,
) -> TestResult {
    let mut receiver = member(fixture, "PipeRecv")?;
    sender.read_until(|line| line.contains(" JOIN "))?;
    let expected = bodies(count);
    write_pipelined(sender, &privmsgs(&expected))?;
    let replies = sender.read_leniently(|line| line.ends_with("PONG :pipelined"));
    let last = expected.last().cloned().unwrap_or_default();
    let received = receiver.read_leniently(|line| line.ends_with(&last));
    assert_eq!(
        delivered_bodies(&received),
        expected,
        "sender saw {replies:?}; {}",
        fixture.log_text()
    );
    assert_eq!(replies.len(), 1, "sender saw {replies:?}");
    assert_contains(&replies, "PONG :pipelined")?;
    assert!(
        !fixture.log_text().contains("slow_consumer"),
        "{}",
        fixture.log_text()
    );
    Ok(())
}

fn guest_pipelines(count: usize) -> TestResult {
    let fixture = fixture_with_wide_message_buckets()?;
    let mut daemon = DaemonProcess::start(&fixture.config_path)?;
    let mut sender = member(&fixture, "PipeSend")?;
    assert_pipelined_delivery(&fixture, &mut sender, count)?;
    daemon.shut_down(&fixture, "pipelined commands complete")
}

#[test]
fn five_pipelined_privmsgs_are_all_delivered_in_order() -> TestResult {
    guest_pipelines(5)
}

#[test]
fn nine_pipelined_privmsgs_are_all_delivered_in_order() -> TestResult {
    guest_pipelines(9)
}

/// Thirty-two exceeds every permitted guest bucket, so the
/// sender is an authenticated account under the account-message bucket.
#[test]
fn thirty_two_pipelined_privmsgs_are_all_delivered_in_order() -> TestResult {
    let fixture = fixture_with_wide_message_buckets()?;
    let mut daemon = DaemonProcess::start(&fixture.config_path)?;
    let (mut sender, _) = exercise_account_client(&fixture)?;
    sender.send_until(&format!("JOIN {CHANNEL}"), " 366 ")?;
    assert_pipelined_delivery(&fixture, &mut sender, 32)?;
    daemon.shut_down(&fixture, "pipelined commands complete")
}

/// The guest-message bucket holds four tokens by default, so it admits four
/// messages and refuses the other five with the `SERVER_BUSY` numeric. Those
/// one-line refusals never count as open response batches, so the sender
/// stays connected and its marker is answered.
#[test]
fn rate_limited_pipelined_refusals_never_close_the_sender() -> TestResult {
    let fixture = NodeFixture::standalone()?;
    let mut daemon = DaemonProcess::start(&fixture.config_path)?;
    let mut sender = member(&fixture, "PipeSend")?;
    let mut receiver = member(&fixture, "PipeRecv")?;
    sender.read_until(|line| line.contains(" JOIN "))?;
    let expected = bodies(9);
    write_pipelined(&mut sender, &privmsgs(&expected))?;
    let replies = sender.read_leniently(|line| line.ends_with("PONG :pipelined"));
    let refused = replies.iter().filter(|line| line.contains(" 481 ")).count();
    assert_eq!(refused, 5, "sender saw {replies:?}");
    assert_contains(&replies, "PONG :pipelined")?;
    let received = receiver.read_leniently(|line| line.ends_with("burst-03"));
    assert_eq!(
        delivered_bodies(&received),
        expected.get(..4).unwrap_or(&[])
    );
    sender.send_until("PING :alive", "PONG :alive")?;
    daemon.shut_down(&fixture, "pipelined commands complete")
}

/// A client that pipelines several JOINs with its registration, as ordinary
/// clients do on connect, joins every channel.
#[test]
fn pipelined_joins_on_connect_all_succeed() -> TestResult {
    let fixture = NodeFixture::standalone()?;
    let mut daemon = DaemonProcess::start(&fixture.config_path)?;
    let mut client = ArcClient::connect(&fixture)?;
    let names: Vec<String> = (0..8).map(|index| format!("#onconnect{index}")).collect();
    let mut lines = vec![
        "NICK PipeJoin".to_owned(),
        "USER PipeJoin 0 * :Pipelined Join".to_owned(),
    ];
    lines.extend(names.iter().map(|name| format!("JOIN {name}")));
    write_pipelined(&mut client, &lines)?;
    let replies = client.read_leniently(|line| line.ends_with("PONG :pipelined"));
    for name in &names {
        assert_contains(&replies, &format!(" 366 PipeJoin {name} "))?;
    }
    assert_contains(&replies, "PONG :pipelined")?;
    daemon.shut_down(&fixture, "pipelined commands complete")
}
