//! A member lists everybody in a large channel, on every relay with the default limits.
#![forbid(unsafe_code)]

use std::collections::BTreeSet;

use agenc_relay_client_wire::{MAX_CHANNEL_BYTES, MAX_NICKNAME_BYTES, VisibleCloak, numeric_reply};
use agenc_relay_config::{LimitKey, LimitValues};
use agenc_relay_types::MAX_DISPLAY_NAME_BYTES;

use super::super::*;
use super::stage::run_single;
use crate::connection::ClientQueueSnapshot;
use crate::query_pages::rows_of;
use crate::runtime_config::RuntimeResourceLimits;
use crate::state_core::local_join::kept_bytes;
use crate::test_support::seed_channels;

/// The members besides the one who asks. To bring in as many as the default limits allow takes
/// half a minute.
const OTHERS: u16 = 1_023;

/// Gives a relay the default limits, and the channel if it keeps the state itself.
fn prepare(fixture: &mut StateCoreFixture) -> TestResult {
    let is_edge = fixture.identity.server_id == EDGE;
    let context = fixture.context_mut()?;
    context.use_default_limits_for_test()?;
    if is_edge {
        return Ok(());
    }
    seed_channels(context, &["#crowd"], OTHERS)
}

async fn list_the_crowd(relay: Relay, name: &str) -> TestResult {
    let mut amy = register_when_available(&relay.inbox, 1, "amy", None).await?;
    amy.line("JOIN #crowd").await?;
    amy.wait_for(" 366 amy #crowd ").await?;
    amy.line("WHO #crowd").await?;
    let lines = amy.wait_for(" 315 amy #crowd ").await?;
    let everybody = usize::from(OTHERS) + 1;
    let names = lines
        .iter()
        .filter_map(|line| line.split_once(" 353 amy = #crowd :"));
    let names: BTreeSet<_> = names.flat_map(|(_, names)| names.split(' ')).collect();
    assert_eq!(names.len(), everybody);
    let row = format!(":{name} 352 amy #crowd ");
    let rows: BTreeSet<_> = lines.iter().filter(|line| line.starts_with(&row)).collect();
    assert_eq!(rows.len(), everybody);
    Ok(())
}

#[tokio::test]
async fn a_client_of_a_node_lists_a_large_channel() -> TestResult {
    run_single(prepare, |node| list_the_crowd(node, HUB_NAME)).await
}

#[tokio::test]
async fn a_client_of_an_edge_lists_a_large_channel() -> TestResult {
    run_network(prepare, |_, edge| list_the_crowd(edge, EDGE_NAME)).await
}

/// The longest rows of the largest channel, for as many answers as one client may have at once.
#[test]
fn the_default_limits_hold_the_longest_who() -> TestResult {
    let values = LimitValues::defaults();
    let members = usize::try_from(values.get(LimitKey::MembersPerChannel))?;
    let answer: Vec<_> = (0..=members)
        .map(|_| longest_row())
        .collect::<TestResult<_>>()?;
    let rows = u64::try_from(rows_of(&answer))?;
    let bytes = u64::try_from(kept_bytes(&answer)?)?;
    let others = values.get(LimitKey::QuerySnapshotsPerSession) - 1;
    let kept = ClientQueueSnapshot::with_query_usage(
        0,
        0,
        others,
        others * rows,
        others * bytes,
        rows,
        others,
    );
    let limits = RuntimeResourceLimits::defaults().ok_or("the defaults are refused")?;
    assert!(
        limits.admits_query(kept, kept, rows, bytes),
        "{bytes} bytes"
    );
    Ok(())
}

fn longest_row() -> TestResult<WireMessage> {
    let relay = "s".repeat(127);
    let nickname = "n".repeat(MAX_NICKNAME_BYTES);
    let channel = "c".repeat(MAX_CHANNEL_BYTES);
    let cloak = VisibleCloak::new(&cloak(1)?)?;
    let middle = [
        channel.as_str(),
        cloak.user(),
        cloak.host(),
        &relay,
        &nickname,
        "G@",
    ];
    let text = format!("0 {}", "d".repeat(MAX_DISPLAY_NAME_BYTES));
    Ok(numeric_reply(&relay, 352, &nickname, &middle, Some(&text))?)
}
