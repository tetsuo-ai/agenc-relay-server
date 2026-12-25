//! Explicit NAMES, WHO and LIST replies larger than one response batch,
//! through the state core and the production registration router at the
//! response batch ceiling a configured node uses by default (65,536 bytes).
#![forbid(unsafe_code)]

use std::collections::BTreeSet;

use agenc_relay_domain::{
    CanonicalCommand, ChannelNameValue, ChannelTarget, DomainError, NicknameValue, PlanDecision,
    TopicText,
};
use agenc_relay_testkit::DomainTestIdentity;
use agenc_relay_types::ControlPolicy;

use super::support::{Node, TestResult, batch_opened_with, batched, lines_through, saw};
use super::*;
use crate::state_core::StateCoreContext;
use crate::test_support::{
    FrameSink, apply_live_plan, plan_live, seed_channels, seed_member, seed_session,
};

/// Registers connection 1 as `alice` and joins it to `channels`, until it has all their names.
async fn member(
    node: &mut Node,
    capabilities: &str,
    channels: &[&str],
) -> TestResult<Arc<FrameSink>> {
    let sink = node.negotiate(1, capabilities)?;
    node.enter(1, "alice").await?;
    node.line(1, &format!("JOIN {}", channels.join(",")))?;
    node.settle().await?;
    for channel in channels {
        node.deliver_until(&sink, &format!(" 366 alice {channel} "))?;
    }
    Ok(sink)
}

/// The channel and the tokens of a 353 line, after any tag section.
fn names_line(line: &str) -> TestResult<(&str, Vec<&str>)> {
    let line = line
        .strip_prefix('@')
        .and_then(|tagged| tagged.split_once(' '))
        .map_or(line, |(_, rest)| rest);
    let (head, text) = line.split_once(" :").ok_or("a NAMES line without tokens")?;
    let channel = head
        .split(' ')
        .nth(4)
        .ok_or("a NAMES line without its channel")?;
    Ok((channel, text.split(' ').collect()))
}

/// Every NAMES token of `reply` is a framed mask that its channel lists
/// once, and no line lists more than 512; returns how many there are.
fn framed_tokens(reply: &[String]) -> TestResult<usize> {
    let mut seen = BTreeSet::new();
    for line in reply.iter().filter(|line| line.contains(" 353 ")) {
        let (channel, tokens) = names_line(line)?;
        assert!(tokens.len() <= 512, "{} tokens in one line", tokens.len());
        for token in tokens {
            assert!(
                token.contains("!u-") && token.ends_with(".invalid"),
                "{token}"
            );
            assert!(
                seen.insert((channel.to_owned(), token.to_owned())),
                "{channel} lists {token} twice"
            );
        }
    }
    Ok(seen.len())
}

/// With `userhost-in-names` the names of 1,400 members take about 69 KB, more than one response
/// batch. They arrive in pages, every member once and one 366, and the command sent behind the
/// NAMES runs afterwards.
#[tokio::test]
async fn an_explicit_names_beyond_one_response_batch_arrives_in_pages() -> TestResult {
    let mut node = Node::new()?;
    seed_channels(node.context()?, &["#paged"], 1_399)?;
    let sink = member(&mut node, "userhost-in-names", &["#paged"]).await?;
    let before = sink.lines().len();
    node.line(1, "NAMES #paged")?;
    node.line(1, "TIME")?;
    assert!(
        node.is_open(1)?,
        "a NAMES beyond one response batch keeps its connection"
    );
    node.deliver_until(&sink, " 391 alice ")?;
    let reply = lines_through(&sink.lines(), before, " 391 alice ")?;
    let (time, names) = reply.split_last().ok_or("no reply")?;
    assert!(time.contains(" 391 alice "), "{time}");
    let (end, chunks) = names.split_last().ok_or("no NAMES reply")?;
    assert!(end.contains(" 366 alice #paged "), "{end}");
    assert!(
        chunks
            .iter()
            .all(|line| line.contains(" 353 alice = #paged :")),
        "lines: {reply:?}"
    );
    assert_eq!(framed_tokens(chunks)?, 1_400);
    let rendered: usize = chunks.iter().map(|line| line.len() + 2).sum();
    assert!(rendered > 65_536, "the reply is only {rendered} bytes");
    assert!(node.is_open(1)?);
    assert!(!node.holds_seed(1)?);
    Ok(())
}

/// A labeled explicit NAMES in pages keeps one `labeled-response` batch from
/// its first page to its last, opened with the request's label; a NAMES that
/// fits one response batch is sent whole, in a batch of the same form.
#[tokio::test]
async fn a_labeled_names_in_pages_keeps_one_batch_and_a_small_one_is_sent_whole() -> TestResult {
    let mut node = Node::new()?;
    seed_channels(node.context()?, &["#paged"], 1_399)?;
    let sink = member(
        &mut node,
        "message-tags batch labeled-response userhost-in-names",
        &["#paged", "#small"],
    )
    .await?;
    let before = sink.lines().len();
    node.line(1, "@label=whole NAMES #small")?;
    let whole = lines_through(&sink.lines(), before, "BATCH -")?;
    assert_eq!(whole.len(), 4, "lines: {whole:?}");
    let whole_id = batch_opened_with(whole.first().ok_or("no reply")?, "whole")?;
    let before = sink.lines().len();
    node.line(1, "@label=paged NAMES #paged")?;
    node.line(1, "TIME")?;
    node.deliver_until(&sink, " 391 alice ")?;
    let reply = lines_through(&sink.lines(), before, " 391 alice ")?;
    let id = batch_opened_with(reply.first().ok_or("no reply")?, "paged")?;
    assert_ne!(id, whole_id);
    let closing = format!(":server.example BATCH -{id}");
    let close = reply
        .iter()
        .position(|line| *line == closing)
        .ok_or_else(|| format!("no {closing:?}: {reply:?}"))?;
    let inside = reply.get(1..close).ok_or("an empty batch")?;
    let tag = format!("@batch={id} ");
    assert!(
        inside.iter().all(|line| line.starts_with(&tag)),
        "lines: {reply:?}"
    );
    let (end, chunks) = inside.split_last().ok_or("no NAMES reply")?;
    assert!(end.contains(" 366 alice #paged "), "{end}");
    assert_eq!(framed_tokens(chunks)?, 1_400);
    assert_eq!(close + 2, reply.len(), "lines: {reply:?}");
    Ok(())
}

/// Many ordinary JOIN plans on one domain create channels with distinct identities.
#[tokio::test]
async fn independently_seeded_names_channels_have_distinct_live_identities() -> TestResult {
    let mut node = Node::new()?;
    let context = node.context()?;
    let mut ids = BTreeSet::new();
    for index in 1..=33 {
        let name = ChannelNameValue::parse(&format!("#independent{index:02}"))?;
        seed_member(context, index, std::slice::from_ref(&name))?;
        assert!(
            ids.insert(
                context
                    .domain()
                    .resolve_channel(&name)
                    .ok_or("missing seeded channel")?
            )
        );
    }
    assert_eq!(ids.len(), 33);
    Ok(())
}

/// A bare `NAMES` lists every joined channel in one reply. Twenty channels of
/// 71 seeded members and the requester exceed one response batch together;
/// every 366 follows every 353, on the last page.
#[tokio::test]
async fn a_bare_names_across_joined_channels_arrives_in_pages() -> TestResult {
    let names: Vec<String> = (0..20).map(|index| format!("#p{index:02}")).collect();
    let names: Vec<&str> = names.iter().map(String::as_str).collect();
    let mut node = Node::new()?;
    seed_channels(node.context()?, &names, 71)?;
    let sink = member(&mut node, "userhost-in-names", &names).await?;
    let before = sink.lines().len();
    node.line(1, "NAMES")?;
    node.line(1, "TIME")?;
    node.deliver_until(&sink, " 391 alice ")?;
    let reply = lines_through(&sink.lines(), before, " 391 alice ")?;
    let first_end = reply
        .iter()
        .position(|line| line.contains(" 366 alice "))
        .ok_or("no 366")?;
    let (chunks, rest) = reply.split_at_checked(first_end).ok_or("no 366")?;
    let (time, endings) = rest.split_last().ok_or("no 391")?;
    assert!(time.contains(" 391 alice "), "{time}");
    assert!(chunks.iter().all(|line| line.contains(" 353 alice = #p")));
    let ended: BTreeSet<&str> = endings
        .iter()
        .filter_map(|line| line.split(' ').nth(3))
        .collect();
    assert_eq!(endings.len(), 20, "lines: {endings:?}");
    assert_eq!(ended, names.iter().copied().collect());
    assert_eq!(framed_tokens(chunks)?, 20 * 72, "lines: {chunks:?}");
    let rendered: usize = reply.iter().map(|line| line.len() + 2).sum();
    assert!(rendered > 65_536, "the reply is only {rendered} bytes");
    Ok(())
}

/// A NAMES deferred behind a refusal held by the secret-lookup response floor
/// runs when the floor's timer resumes its connection, and its snapshot opens
/// in that same step: no later line or commit is needed to answer it or the
/// command behind it.
#[tokio::test]
async fn a_paged_names_released_by_a_response_floor_opens_in_that_step() -> TestResult {
    let mut node = Node::new()?;
    seed_channels(node.context()?, &["#paged"], 1_399)?;
    let sink = member(&mut node, "userhost-in-names", &["#paged"]).await?;
    let before = sink.lines().len();
    node.line(1, "TOPIC #missing")?;
    node.line(1, "NAMES #paged")?;
    node.line(1, "TIME")?;
    assert_eq!(sink.lines().len(), before, "lines: {:?}", sink.lines());
    node.advance(crate::state_core::timers::SECRET_CHANNEL_FLOOR_MILLIS)?;
    let lines = sink.lines();
    let after = lines.get(before..).ok_or("too few lines")?;
    let refused = after
        .iter()
        .position(|line| line.contains(" 403 alice #missing "));
    let first = after
        .iter()
        .position(|line| line.contains(" 353 alice = #paged "));
    assert!(
        refused.is_some() && refused < first,
        "the refusal, then the first page in the same step: {after:?}"
    );
    assert!(!node.holds_seed(1)?, "the NAMES snapshot opened");
    node.deliver_until(&sink, " 391 alice ")?;
    let reply = lines_through(&sink.lines(), before, " 391 alice ")?;
    assert_eq!(
        reply
            .iter()
            .filter(|line| line.contains(" 366 alice #paged "))
            .count(),
        1
    );
    Ok(())
}

/// Sends `line` under a label with a TIME behind it, and returns the lines of
/// the batch that is all the client gets before the time.
fn batched_answer(node: &mut Node, sink: &FrameSink, line: &str) -> TestResult<Vec<String>> {
    let before = sink.lines().len();
    node.line(1, &format!("@label=long {line}"))?;
    node.line(1, "TIME")?;
    node.deliver_until(sink, " 391 alice ")?;
    let reply = lines_through(&sink.lines(), before, " 391 alice ")?;
    let (_time, reply) = reply.split_last().ok_or("no reply")?;
    assert!(node.is_open(1)?);
    assert!(!node.holds_seed(1)?);
    batched(reply, "long")
}

/// A WHO has a line for each member, so the one of a large channel has more
/// lines than one send accepts.
#[tokio::test]
async fn a_who_of_a_large_channel_arrives_in_pages_of_one_batch() -> TestResult {
    let mut node = Node::new()?;
    seed_channels(node.context()?, &["#paged"], 1_399)?;
    let sink = member(
        &mut node,
        "message-tags batch labeled-response",
        &["#paged"],
    )
    .await?;
    let lines = batched_answer(&mut node, &sink, "WHO #paged")?;
    let (end, rows) = lines.split_last().ok_or("no reply")?;
    assert_eq!(end, ":server.example 315 alice #paged :End of WHO list");
    let row = ":server.example 352 alice #paged ";
    assert!(rows.iter().all(|line| line.starts_with(row)), "{rows:?}");
    assert_eq!(rows.len(), 1_400);
    assert_eq!(rows.iter().collect::<BTreeSet<_>>().len(), 1_400);
    Ok(())
}

/// Creates `count` channels for each of the four founders `f1` to `f4`, every
/// one with a topic of 1,000 bytes, and returns the names in order.
fn seed_topics(context: &mut StateCoreContext, count: usize) -> TestResult<Vec<String>> {
    let topic = "t".repeat(1_000);
    let mut names = Vec::new();
    for seed in 1..=4 {
        let founder = seed_session(context, seed, &format!("f{seed}"), None)?;
        for index in 0..count {
            let name = format!("#topics{seed}-{index:02}");
            let channel = ChannelNameValue::parse(&name)?;
            names.push(name);
            change(context, founder, &|| {
                CanonicalCommand::join(vec![ChannelTarget::new(channel.clone(), false)])
            })?;
            change(context, founder, &|| {
                TopicText::try_from_str(&topic, ControlPolicy::RejectAll)
                    .map(|topic| CanonicalCommand::topic_set(channel.clone(), topic))
                    .map_err(|_| DomainError::InvalidArgument)
            })?;
        }
    }
    Ok(names)
}

fn change(
    context: &mut StateCoreContext,
    identity: DomainTestIdentity,
    command: &dyn Fn() -> Result<CanonicalCommand, DomainError>,
) -> TestResult {
    let PlanDecision::Mutation(plan) = plan_live(context, identity, command)? else {
        return Err("a command that changes nothing".into());
    };
    apply_live_plan(context, plan)
}

/// Eighty topics of 1,000 bytes have few lines, but more bytes than one
/// response batch.
#[tokio::test]
async fn a_list_with_long_topics_arrives_in_pages_of_one_batch() -> TestResult {
    let mut node = Node::new()?;
    let names = seed_topics(node.context()?, 20)?;
    let sink = member(
        &mut node,
        "message-tags batch labeled-response",
        &["#topics1-00"],
    )
    .await?;
    let lines = batched_answer(&mut node, &sink, "LIST")?;
    let [start, rows @ .., end] = lines.as_slice() else {
        return Err(format!("too few lines: {lines:?}").into());
    };
    assert_eq!(start, ":server.example 321 alice Channel :Users Name");
    assert_eq!(end, ":server.example 323 alice :End of LIST");
    let listed: BTreeSet<_> = rows
        .iter()
        .filter_map(|line| line.strip_prefix(":server.example 322 alice "))
        .filter_map(|row| row.split(' ').next())
        .collect();
    assert_eq!(rows.len(), names.len());
    assert_eq!(listed, names.iter().map(String::as_str).collect());
    Ok(())
}

#[tokio::test]
async fn a_paged_who_without_a_free_query_snapshot_is_refused_as_busy() -> TestResult {
    let mut node = Node::new()?;
    seed_channels(node.context()?, &["#paged"], 1_399)?;
    let sink = member(
        &mut node,
        "message-tags batch labeled-response standard-replies",
        &["#paged"],
    )
    .await?;
    let context = node.context()?;
    let alice = context
        .domain()
        .resolve_nickname(&NicknameValue::parse("alice")?)
        .ok_or("no user")?;
    let reservations = context.query_reservations(alice);
    let held: Vec<_> = (0..64)
        .map_while(|_| reservations.reserve_snapshot(1, 0).ok())
        .collect();
    let before = sink.lines().len();
    node.line(1, "@label=busy WHO #paged")?;
    assert_eq!(
        sink.lines().get(before..).ok_or("no reply")?,
        ["@label=busy :server.example FAIL WHO SERVER_BUSY :Server is busy"]
    );
    assert!(node.is_open(1)?);

    drop(held);
    node.line(1, "@label=again WHO #paged")?;
    node.deliver_until(&sink, " BATCH -")?;
    assert!(saw(&sink, "@label=again "));
    Ok(())
}
