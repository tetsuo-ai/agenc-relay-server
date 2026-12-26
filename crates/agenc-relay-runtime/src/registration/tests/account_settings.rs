//! The answer to `ACCT SETTINGS` of a node that owns the state: whole when it
//! fits one response batch, otherwise in pages that share one labeled batch.
#![forbid(unsafe_code)]

use agenc_relay_domain::{AccountCommand, MAX_CONTACTS_PER_ACCOUNT};
use agenc_relay_testkit::DomainTestIdentity;
use agenc_relay_types::Nickname;

use super::support::{Node, TestResult, batched, lines_through, saw};
use super::*;
use crate::test_support::{FrameSink, change_account, fill_account};

const CAPABILITIES: &str =
    "message-tags batch labeled-response sasl standard-replies agenc.ag/account-controls";

/// Registers connection 1 as `alice`, who has just created an account.
async fn logged_in(node: &mut Node) -> TestResult<(Arc<FrameSink>, DomainTestIdentity)> {
    let sink = node.negotiate(1, CAPABILITIES)?;
    let account = node.create_account(1, "alice", [9; 32]).await?;
    node.enter(1, "alice").await?;
    let session = node.session(1)?;
    let identity = DomainTestIdentity {
        session_id: session.session_id,
        user_id: session.user_id,
        account_id: Some(account),
    };
    Ok((sink, identity))
}

#[tokio::test]
async fn settings_that_fit_one_response_batch_are_sent_whole() -> TestResult {
    let mut node = Node::new()?;
    let (sink, alice) = logged_in(&mut node).await?;
    let before = sink.lines().len();
    node.line(1, "@label=fresh ACCT SETTINGS")?;
    assert_eq!(
        sink.lines().get(before..).ok_or("no reply")?,
        [
            "@label=fresh :server.example NOTE ACCT SETTINGS * PRIVATE DENY ALLOW \
          :Account settings"
        ],
        "one line carries the label itself"
    );

    change_account(node.context()?, alice, &|| {
        Ok(AccountCommand::NickReserve(Nickname::parse("Alice")?))
    })?;
    let before = sink.lines().len();
    node.line(1, "@label=named ACCT SETTINGS")?;
    let reply = lines_through(&sink.lines(), before, " BATCH -")?;
    assert_eq!(
        batched(&reply, "named")?,
        [
            ":server.example NOTE ACCT SETTINGS * PRIVATE DENY ALLOW :Account settings",
            ":server.example NOTE ACCT NICKNAME Alice :Reserved nickname",
        ]
    );
    Ok(())
}

/// The largest account has more lines than one send accepts. Its answer comes
/// in pages, still in one batch, and the command sent behind it waits.
#[tokio::test]
async fn the_settings_of_the_largest_account_arrive_in_pages_of_one_batch() -> TestResult {
    let mut node = Node::new()?;
    let (sink, alice) = logged_in(&mut node).await?;
    fill_account(node.context()?, alice)?;
    let before = sink.lines().len();
    node.line(1, "@label=all ACCT SETTINGS")?;
    node.line(1, "TIME")?;
    node.deliver_until(&sink, " 391 alice ")?;
    let reply = lines_through(&sink.lines(), before, " 391 alice ")?;
    let (_time, reply) = reply.split_last().ok_or("no reply")?;
    let lines = batched(reply, "all")?;
    let contact = ":server.example NOTE ACCT CONTACT a_";
    let (head, contacts) = lines.split_at_checked(6).ok_or("too few lines")?;
    assert!(head.first().is_some_and(|line| line.contains(" SETTINGS ")));
    assert_eq!(
        head.iter()
            .filter(|line| line.contains(" NICKNAME held"))
            .count(),
        5
    );
    assert_eq!(contacts.len(), MAX_CONTACTS_PER_ACCOUNT);
    assert!(contacts.iter().all(|line| line.starts_with(contact)));
    assert!(
        contacts.is_sorted_by(|left, right| left < right),
        "every contact once, in order"
    );
    assert!(node.is_open(1)?);
    assert!(!node.holds_seed(1)?);
    Ok(())
}

#[tokio::test]
async fn settings_without_a_free_query_snapshot_are_refused_as_busy() -> TestResult {
    let mut node = Node::new()?;
    let (sink, alice) = logged_in(&mut node).await?;
    fill_account(node.context()?, alice)?;
    let reservations = node.context()?.query_reservations(alice.user_id);
    let held: Vec<_> = (0..64)
        .map_while(|_| reservations.reserve_snapshot(1, 0).ok())
        .collect();
    let before = sink.lines().len();
    node.line(1, "@label=busy ACCT SETTINGS")?;
    let refusal = sink.lines().get(before..).ok_or("no reply")?.to_vec();
    assert_eq!(refusal.len(), 1, "{refusal:?}");
    assert!(
        refusal.first().is_some_and(
            |line| line.starts_with("@label=busy :server.example FAIL ACCT SERVER_BUSY ")
        ),
        "{refusal:?}"
    );
    assert!(node.is_open(1)?, "a refused query keeps its connection");

    drop(held);
    node.line(1, "@label=again ACCT SETTINGS")?;
    node.deliver_until(&sink, " BATCH -")?;
    assert!(saw(&sink, "@label=again "));
    Ok(())
}
