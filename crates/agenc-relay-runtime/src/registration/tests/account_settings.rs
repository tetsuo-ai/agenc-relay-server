//! The answer to `ACCT SETTINGS` of a node that owns the state: whole when it
//! fits one response batch, otherwise in pages that share one labeled batch.
#![forbid(unsafe_code)]

use agenc_relay_domain::{AccountCommand, MAX_CONTACTS_PER_ACCOUNT, NicknameValue};
use agenc_relay_testkit::DomainTestIdentity;

use super::explicit_names_tests::{Node, lines_through};
use super::test_harness::{TestResult, saw};
use super::*;
use crate::test_support::{FrameSink, apply_live_plan, change_account, fill_account, seed_account};

const CAPABILITIES: &str =
    "message-tags batch labeled-response standard-replies agenc.ag/account-controls";

/// Registers connection 1 as `alice` and logs its session in to a new account.
async fn logged_in(node: &mut Node) -> TestResult<(Arc<FrameSink>, DomainTestIdentity)> {
    let sink = node.register(CAPABILITIES).await?;
    let context = node.context()?;
    let account = seed_account(context, 9, 1)?;
    let user_id = context
        .domain()
        .resolve_nickname(&NicknameValue::parse("alice")?)
        .ok_or("no user")?;
    let guest = context.domain().session(user_id).ok_or("no session")?;
    let plan =
        context
            .domain()
            .plan_session_account_switch(user_id, guest.generation(), Some(account))?;
    apply_live_plan(context, plan)?;
    let session = context.domain().session(user_id).ok_or("no session")?;
    let identity = DomainTestIdentity {
        session_id: session.session_id(),
        user_id,
        generation: session.generation(),
        account_id: session.account_id(),
    };
    Ok((sink, identity))
}

/// The lines of one labeled batch without their batch tags.
fn batched(reply: &[String], label: &str) -> TestResult<Vec<String>> {
    let opening = reply.first().ok_or("no reply")?;
    let id = opening
        .strip_prefix(&format!("@label={label} :server.example BATCH +"))
        .and_then(|rest| rest.strip_suffix(" labeled-response"))
        .ok_or_else(|| format!("not a labeled batch: {opening}"))?;
    assert_eq!(reply.last(), Some(&format!(":server.example BATCH -{id}")));
    let tag = format!("@batch={id} ");
    let inside = reply.get(1..reply.len() - 1).ok_or("an unclosed batch")?;
    inside
        .iter()
        .map(|line| {
            line.strip_prefix(&tag)
                .map(str::to_owned)
                .ok_or_else(|| format!("outside the batch: {line}").into())
        })
        .collect()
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
            "@label=fresh :server.example NOTE ACCT SETTINGS * PRIVATE ALLOW ALLOW \
          :Account settings"
        ],
        "one line carries the label itself"
    );

    change_account(node.context()?, alice, &|| {
        NicknameValue::parse("Alice").map(AccountCommand::NickReserve)
    })?;
    let before = sink.lines().len();
    node.line(1, "@label=named ACCT SETTINGS")?;
    let reply = lines_through(&sink.lines(), before, " BATCH -")?;
    assert_eq!(
        batched(&reply, "named")?,
        [
            ":server.example NOTE ACCT SETTINGS * PRIVATE ALLOW ALLOW :Account settings",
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
