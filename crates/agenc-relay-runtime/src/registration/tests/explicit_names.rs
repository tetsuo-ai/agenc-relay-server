//! Answers to NAMES, WHO and LIST that are too long to be sent at once. A relay sends them in
//! pages.
#![forbid(unsafe_code)]

use std::collections::BTreeSet;

use agenc_relay_domain::{CanonicalCommand, ChannelTarget, DomainError, PlanDecision, TopicText};
use agenc_relay_testkit::DomainTestIdentity;
use agenc_relay_types::{ChannelName, ControlPolicy, Nickname};

use super::support::{Node, TestResult, batch_opened_with, batched, lines_through, saw};
use super::*;
use crate::state_core::StateCoreContext;
use crate::test_support::{FrameSink, apply_live_plan, plan_live, seed_channels, seed_session};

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

/// How many people the 353 lines of `reply` name, each with the whole mask. No channel names one
/// twice, and no line has more than 512.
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

/// With `userhost-in-names` the names of 1,400 members take about 69 KB, more than is sent at once.
/// The command behind the NAMES runs when all pages have been sent.
#[tokio::test]
async fn the_names_of_a_large_channel_arrive_in_pages() -> TestResult {
    let mut node = Node::new()?;
    seed_channels(node.context()?, &["#paged"], 1_399)?;
    let sink = member(&mut node, "userhost-in-names", &["#paged"]).await?;
    let before = sink.lines().len();
    node.line(1, "NAMES #paged")?;
    node.line(1, "TIME")?;
    assert!(node.is_open(1)?, "the connection has ended");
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
    assert!(rendered > 65_536, "the answer has only {rendered} bytes");
    assert!(node.is_open(1)?);
    assert!(!node.holds_seed(1)?);
    Ok(())
}

/// All pages are in one batch that has the label of the command.
#[tokio::test]
async fn the_pages_of_an_answer_with_a_label_are_in_one_batch() -> TestResult {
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

/// Without a name the command is for all channels of the client. Twenty with 72 members each are
/// too much to be sent at once. No list ends before all people are named.
#[tokio::test]
async fn the_names_of_all_channels_of_a_client_arrive_in_pages() -> TestResult {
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
    assert!(rendered > 65_536, "the answer has only {rendered} bytes");
    Ok(())
}

/// Nothing else has to happen for the lines behind an answer that has to wait.
#[tokio::test]
async fn a_long_answer_begins_with_the_end_of_one_that_has_to_wait() -> TestResult {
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
        "the refusal, and then the first page: {after:?}"
    );
    assert!(!node.holds_seed(1)?);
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

/// A WHO has a line for each member, and only so many lines are sent at once.
#[tokio::test]
async fn a_who_of_a_large_channel_arrives_in_pages() -> TestResult {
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
            let channel = ChannelName::parse(&name)?;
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

/// Eighty topics of 1,000 bytes are few lines, but too many bytes to be sent at once.
#[tokio::test]
async fn a_list_with_long_topics_arrives_in_pages() -> TestResult {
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
async fn a_long_answer_is_refused_if_there_is_no_room_to_keep_it() -> TestResult {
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
        .resolve_nickname(&Nickname::parse("alice")?)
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
