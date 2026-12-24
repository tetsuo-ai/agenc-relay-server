//! A history read that cannot go on says so in its answer, inside the batch
//! when a page was sent before.
#![forbid(unsafe_code)]

use agenc_relay_domain::{
    CanonicalCommand, ChannelCommand, ChannelNameValue, ChannelTarget, HistoryPolicy, PlanDecision,
};
use agenc_relay_storage::StorageError;

use super::test_harness::{Harness, Role, TestResult};
use super::*;
use crate::bridge::StorageReadCompletionMessage;
use crate::test_support::{
    FrameSink, apply_live_plan, labelled_answer, plan_live, seed_account, seed_session,
};

/// Messages a client may send at once.
const BURST: usize = 4;
/// How long a read may take.
const READ_DEADLINE_MILLIS: u64 = 30_000;

/// Opens `#kept`, a channel of somebody else that keeps its messages.
fn open_channel(harness: &mut Harness) -> TestResult {
    let context = harness.fixture.context_mut()?;
    context.enable_history_for_test(true);
    let account = seed_account(context, 20, 1)?;
    let owner = seed_session(context, 21, "owner", Some(account))?;
    let name = ChannelNameValue::parse("#kept")?;
    let join = || {
        let target = ChannelTarget::new(ChannelNameValue::parse("#kept")?, false);
        CanonicalCommand::join(vec![target])
    };
    let PlanDecision::Mutation(plan) = plan_live(context, owner, &join)? else {
        return Err("the channel is not created".into());
    };
    apply_live_plan(context, plan)?;
    let channel = context.domain().resolve_channel(&name).ok_or("channel")?;
    for command in [
        ChannelCommand::Register(channel),
        ChannelCommand::History(channel, HistoryPolicy::OneHour),
    ] {
        let command = || Ok(CanonicalCommand::channel(command));
        let PlanDecision::Mutation(plan) = plan_live(context, owner, &command)? else {
            return Err("the channel is not changed".into());
        };
        apply_live_plan(context, plan)?;
    }
    Ok(())
}

/// Two members of `#kept` that said more than one page holds. The first can
/// read it.
async fn reader() -> TestResult<(Harness, Arc<FrameSink>)> {
    let Harness { fixture, router } = Harness::new(Role::Plain)?;
    let router = router.with_history()?;
    let mut harness = Harness { fixture, router };
    open_channel(&mut harness)?;
    let sink = harness.register(1, "ann").await?;
    let _other = harness.register(2, "bob").await?;
    for number in [1, 2] {
        harness.line(number, "JOIN #kept")?;
        harness.settle().await?;
        for text in 0..BURST {
            harness.line(number, &format!("PRIVMSG #kept :{text}"))?;
            harness.settle().await?;
        }
    }
    harness.line(
        1,
        "CAP REQ :batch labeled-response message-tags server-time",
    )?;
    harness.line(1, "CAP REQ :message-ids draft/chathistory")?;
    Ok((harness, sink))
}

fn deliver(harness: &mut Harness, read: StorageReadCompletionMessage) -> TestResult {
    let context = harness.fixture.context_mut()?;
    harness.router.storage_read_completed(context, read);
    Ok(())
}

/// The commands of the lines after the first `before` ones, which must be
/// the answer to `label`.
fn answer_after(sink: &FrameSink, before: usize, label: &str) -> TestResult<Vec<String>> {
    let lines = sink.lines();
    let answer = labelled_answer(&lines, label).ok_or(format!("no answer: {lines:?}"))?;
    assert_eq!(Some(answer.as_slice()), lines.get(before..));
    Ok(answer
        .iter()
        .map(|line| {
            let line = line.strip_prefix('@').map_or(line.as_str(), |tagged| {
                tagged.split_once(' ').map_or("", |(_, line)| line)
            });
            line.split(' ').nth(1).unwrap_or_default().to_owned()
        })
        .collect())
}

#[tokio::test]
async fn a_read_that_fails_after_its_first_page_ends_inside_its_batch() -> TestResult {
    let (mut harness, sink) = Box::pin(reader()).await?;
    let before = sink.lines().len();
    harness.line(1, "@label=read CHATHISTORY LATEST #kept * 100")?;
    assert_eq!(sink.lines().get(before..), Some([].as_slice()));
    let first = harness.fixture.next_storage_read().await?;
    deliver(&mut harness, first)?;
    let mut second = harness.fixture.next_storage_read().await?;
    second.result = Err(StorageError::Unavailable);
    deliver(&mut harness, second)?;
    let commands = answer_after(&sink, before, "read")?;
    let mut expected = vec!["BATCH"];
    expected.extend(["PRIVMSG"; crate::state_core::history::HISTORY_PAGE_MESSAGES]);
    expected.extend(["FAIL", "BATCH"]);
    assert_eq!(commands, expected);
    assert!(
        sink.lines()
            .iter()
            .any(|line| line.contains(" FAIL CHATHISTORY QUERY_EXPIRED "))
    );
    Ok(())
}

#[tokio::test]
async fn a_read_that_takes_too_long_is_answered_once() -> TestResult {
    let (mut harness, sink) = Box::pin(reader()).await?;
    let before = sink.lines().len();
    harness.line(1, "@label=read CHATHISTORY LATEST #kept * 100")?;
    assert_eq!(sink.lines().get(before..), Some([].as_slice()));
    let late = harness.fixture.next_storage_read().await?;
    let now = harness.fixture.context_mut()?.now().get();
    harness.fire_timers_at(now + READ_DEADLINE_MILLIS)?;
    assert_eq!(answer_after(&sink, before, "read")?, ["FAIL"]);
    let answered = sink.lines().len();
    deliver(&mut harness, late)?;
    assert_eq!(sink.lines().len(), answered);
    Ok(())
}
