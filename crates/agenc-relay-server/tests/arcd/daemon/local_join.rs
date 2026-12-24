//! A lone JOIN of a local `&` channel is answered, and the commands behind it
//! on the same connection still run.

use crate::support::{ArcClient, DaemonProcess, NodeFixture, TestResult, assert_contains};

/// A `&` channel is never persisted, so the JOIN projects no durable write and
/// the node applies it in the same step that admits it. Its
/// NAMES snapshot must still open, or every later registered command on the
/// connection would wait behind the JOIN; a `PING` never waits for one, so
/// only the `TIME` below shows it.
#[test]
fn a_lone_local_join_is_answered_and_the_next_command_still_runs() -> TestResult {
    let fixture = NodeFixture::standalone()?;
    let mut daemon = DaemonProcess::start(&fixture.config_path)?;
    let mut client = ArcClient::connect(&fixture)?;
    let registered = client.complete_registration("LocalJoin")?;
    assert_contains(&registered, " 001 LocalJoin ")?;

    let joined = client.send_until("JOIN &plain", " 366 ")?;
    assert_contains(&joined, " JOIN &plain")?;
    assert_contains(&joined, " 353 LocalJoin = &plain :")?;
    assert_contains(&client.send_until("TIME", " 391 ")?, " 391 LocalJoin ")?;

    client.send_until("CAP REQ :message-tags batch labeled-response", " ACK ")?;
    let joined = client.send_until("@label=join JOIN &labeled", " BATCH -")?;
    assert_contains(&joined, "@label=join ")?;
    assert_contains(&joined, " JOIN &labeled")?;
    assert_contains(&joined, " 353 LocalJoin = &labeled :")?;
    assert_contains(&joined, " 366 LocalJoin &labeled ")?;
    let time = client.send_until("@label=time TIME", " 391 ")?;
    assert_contains(&time, "@label=time ")?;

    daemon.shut_down(&fixture, "local join regression complete")?;
    Ok(())
}
