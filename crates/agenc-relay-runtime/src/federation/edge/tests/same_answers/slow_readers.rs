//! A client reads a long history at its own speed, on every relay.
#![forbid(unsafe_code)]

use super::super::logins::Visitor;
use super::super::scripted::commands;
use super::super::*;
use super::failures::install;
use super::stage::run_single;
use crate::admission::RateLimits;
use crate::registration::long_answers::IDLE_MILLIS;
use crate::state_core::history::HISTORY_PAGE_MESSAGES;
use crate::test_support::{AccountClient, SteppedClock};

/// Many pages.
const MESSAGES: usize = 6 * HISTORY_PAGE_MESSAGES;
const CAPABILITIES: &str =
    "batch labeled-response message-tags message-ids server-time draft/chathistory";

fn prepare(fixture: &mut StateCoreFixture) -> TestResult {
    fixture.keep_history()?;
    let buckets = fixture.context_mut()?.buckets_mut();
    buckets.reload(RateLimits::generous());
    Ok(())
}

/// Amy, who has said a lot in her channel `#kept`.
async fn talkative(relay: &Relay) -> TestResult<Client> {
    let mut visitor = Visitor::connect(relay.inbox.clone(), 1).await?;
    let accounts = AccountClient::new(NETWORK)?;
    visitor.create_account(&accounts, "amy").await?;
    visitor.enter("amy").await?;
    let mut amy = visitor.client;
    amy.wait_for(" 001 amy ").await?;
    amy.line("CAP REQ :agenc.ag/channel-controls").await?;
    amy.line("JOIN #kept").await?;
    amy.line("CHANCTL REGISTER #kept").await?;
    amy.line("CHANCTL HISTORY #kept ON").await?;
    for number in 0..MESSAGES {
        amy.line(&format!("PRIVMSG #kept :message {number}"))
            .await?;
        amy.line(&format!("PING said-{number}")).await?;
        amy.wait_for(&format!(" :said-{number}")).await?;
    }
    amy.line(&format!("CAP REQ :{CAPABILITIES}")).await?;
    amy.wait_for(&format!(" ACK :{CAPABILITIES}")).await?;
    Ok(amy)
}

/// Checks that the answer is one batch with everything that was said.
fn assert_whole(answer: &[String]) {
    let mut expected = vec!["BATCH"];
    expected.extend(["PRIVMSG"; MESSAGES]);
    expected.push("BATCH");
    assert_eq!(commands(answer), expected);
    let opening = answer.first().map(String::as_str);
    let is_history = opening.is_some_and(|line| line.ends_with(" chathistory #kept"));
    assert!(is_history, "{opening:?}");
    for (number, line) in answer.iter().skip(1).take(MESSAGES).enumerate() {
        assert!(line.ends_with(&format!(" :message {number}")), "{line}");
        assert!(line.contains("msgid=") && line.contains("time="), "{line}");
    }
}

/// Bob reads everything while amy has not read more than the first page.
async fn read_together(relay: Relay) -> TestResult {
    let mut bob = register_when_available(&relay.inbox, 2, "bob", Some(CAPABILITIES)).await?;
    let mut amy = talkative(&relay).await?;
    bob.line("JOIN #kept").await?;
    bob.wait_for(" 366 bob #kept ").await?;

    amy.sink.set_congested(true);
    amy.line("@label=slow CHATHISTORY LATEST #kept * 100")
        .await?;
    amy.line("@label=next TIME").await?;
    let last_of_the_page = HISTORY_PAGE_MESSAGES - 1;
    amy.wait_for(&format!(" :message {last_of_the_page}"))
        .await?;
    bob.line("@label=fast CHATHISTORY LATEST #kept * 100")
        .await?;
    assert_whole(&labelled_reply(&bob, "fast").await?);
    let next_page = format!(" :message {HISTORY_PAGE_MESSAGES}");
    assert!(!amy.sink.has_line(&next_page), "it is too much for her");
    assert!(!amy.sink.has_line(" 391 "), "her answers keep their order");

    amy.sink.set_congested(false);
    assert_whole(&labelled_reply(&amy, "slow").await?);
    labelled_reply(&amy, "next").await?;
    Ok(())
}

#[tokio::test]
async fn a_client_of_a_node_reads_history_at_its_own_speed() -> TestResult {
    run_single(prepare, read_together).await
}

#[tokio::test]
async fn a_client_of_a_coordinator_reads_history_at_its_own_speed() -> TestResult {
    run_network(prepare, |coordinator, _| read_together(coordinator)).await
}

#[tokio::test]
async fn a_client_of_an_edge_reads_history_at_its_own_speed() -> TestResult {
    run_network(prepare, |_, edge| read_together(edge)).await
}

/// The relay that keeps the messages loses the date when amy has had the first page, so it cannot
/// know any more which of them are still kept. She hears at once that there is no more, not when her
/// time for the next page is over.
async fn read_until_the_date_is_lost(relay: Relay, clock: SteppedClock) -> TestResult {
    // Once somebody has registered, an edge has its network.
    register_when_available(&relay.inbox, 2, "bob", None).await?;
    let mut amy = talkative(&relay).await?;
    amy.sink.set_congested(true);
    amy.line("@label=read CHATHISTORY LATEST #kept * 100")
        .await?;
    let last_of_the_page = HISTORY_PAGE_MESSAGES - 1;
    amy.wait_for(&format!(" :message {last_of_the_page}"))
        .await?;
    clock.lose_date();
    amy.sink.set_congested(false);
    let at_once = std::time::Duration::from_millis(IDLE_MILLIS / 2);
    let answer = tokio::time::timeout(at_once, labelled_reply(&amy, "read")).await??;
    let mut expected = vec!["BATCH"];
    expected.extend(["PRIVMSG"; HISTORY_PAGE_MESSAGES]);
    expected.extend(["FAIL", "BATCH"]);
    assert_eq!(commands(&answer), expected);
    let expired = |line: &String| line.contains(" FAIL CHATHISTORY QUERY_EXPIRED ");
    assert!(answer.iter().any(expired), "{answer:?}");
    Ok(())
}

#[tokio::test]
async fn a_history_ends_at_once_when_a_relay_loses_the_date() -> TestResult {
    let with = |clock: &SteppedClock| {
        let install = install(clock.clone(), HUB_NAME);
        move |fixture: &mut StateCoreFixture| {
            prepare(fixture)?;
            install(fixture)
        }
    };
    let clock = SteppedClock::start();
    let node = with(&clock);
    run_single(node, |node| read_until_the_date_is_lost(node, clock)).await?;
    let clock = SteppedClock::start();
    let network = with(&clock);
    run_network(network, |hub, _| read_until_the_date_is_lost(hub, clock)).await?;
    let clock = SteppedClock::start();
    let network = with(&clock);
    run_network(network, |_, edge| read_until_the_date_is_lost(edge, clock)).await
}
