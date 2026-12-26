//! Reads of history: the messages have the times that they had when they came. Some reads wait for
//! their turn, and some cannot go on. Such a one says so in its answer, inside the batch when a page
//! was sent before.
#![forbid(unsafe_code)]

use agenc_relay_domain::{
    CanonicalCommand, ChannelCommand, ChannelTarget, HistoryPolicy, PlanDecision,
};
use agenc_relay_storage::{ReadPlan, StorageError, StoredKey, TableId};
use agenc_relay_types::ChannelName;

use super::support::{Harness, Options, Role, TestResult, commands};
use super::*;
use crate::bridge::{MAX_STORAGE_READS, StorageReadCompletionMessage};
use crate::test_support::{
    FrameSink, apply_live_plan, labelled_answer, plan_live, seed_account, seed_session,
};

/// Messages a client may send at once.
const BURST: usize = 4;
/// How long a read may take.
const READ_DEADLINE_MILLIS: u64 = 600_000;
/// How long a client may take to read a page.
const PAGE_DEADLINE_MILLIS: u64 = 60_000;
/// The clients that ask at the same time. Storage does not read for so many at a time.
const READERS: std::ops::Range<u64> = 10..30;

/// Opens `#kept`, a channel of somebody else that keeps its messages.
fn open_channel(harness: &mut Harness) -> TestResult {
    let context = harness.fixture.context_mut()?;
    context.enable_history_for_test(true);
    let account = seed_account(context, 20, 1)?;
    let owner = seed_session(context, 21, "owner", Some(account))?;
    let name = ChannelName::parse("#kept")?;
    let join = || {
        let target = ChannelTarget::new(ChannelName::parse("#kept")?, false);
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
    let mut harness = Harness::with(Options {
        has_history: true,
        ..Options::role(Role::Plain)
    })?;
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
    harness.line(1, "CAP REQ :message-ids draft/chathistory standard-replies")?;
    Ok((harness, sink))
}

/// The ID, the time and the text of every message in these lines.
fn messages(lines: &[String]) -> TestResult<Vec<[&str; 3]>> {
    let messages = lines
        .iter()
        .filter(|line| line.contains(" PRIVMSG #kept :"));
    let parts = messages.map(|line| {
        let tag = |name: &str| {
            let tags = line.strip_prefix('@')?.split(' ').next()?;
            tags.split(';').find_map(|tag| tag.strip_prefix(name))
        };
        let (_, text) = line.rsplit_once(':')?;
        Some([tag("msgid=")?, tag("time=")?, text])
    });
    let parts: Option<Vec<_>> = parts.collect();
    parts.ok_or_else(|| format!("a message without its tags: {lines:?}").into())
}

/// The clock of the computer goes back by an hour, and later on it is right again. The relay goes
/// on running, or it starts again each time and trusts the clock.
#[tokio::test]
async fn a_message_never_has_an_earlier_time_than_the_one_before_it() -> TestResult {
    for set_clock in [
        StateCoreContext::set_untrusted_wall_milliseconds_for_test,
        StateCoreContext::set_wall_milliseconds_for_test,
    ] {
        Box::pin(messages_while_the_clock_changes(set_clock)).await?;
    }
    Ok(())
}

/// A member of `#kept` who hears what it says itself, with the time.
async fn writer() -> TestResult<(Harness, Arc<FrameSink>)> {
    let mut harness = Harness::with(Options {
        has_history: true,
        ..Options::role(Role::Plain)
    })?;
    open_channel(&mut harness)?;
    let sink = harness.register(1, "ann").await?;
    harness.line(1, "CAP REQ :message-tags server-time message-ids")?;
    harness.line(1, "CAP REQ :batch draft/chathistory echo-message")?;
    harness.line(1, "JOIN #kept")?;
    harness.settle().await?;
    Ok((harness, sink))
}

/// A Saturday in March 2024, at four o'clock and a quarter of a second.
const FOUR_OCLOCK: u64 = 1_710_000_000_250;

type ClockEdit = fn(&mut StateCoreContext, u64);

async fn messages_while_the_clock_changes(set_clock: ClockEdit) -> TestResult {
    let (mut harness, sink) = writer().await?;
    let [earlier, a_little_earlier] = [FOUR_OCLOCK - 3_600_000, FOUR_OCLOCK - 1];
    for time in [FOUR_OCLOCK, earlier, a_little_earlier, FOUR_OCLOCK + 5] {
        set_clock(harness.fixture.context_mut()?, time);
        harness.line(1, &format!("PRIVMSG #kept :{time}"))?;
        harness.settle().await?;
    }
    let live = sink.lines();
    let live = messages(&live)?;
    let [first, behind, still_behind, right] = live.as_slice() else {
        return Err(format!("four messages: {live:?}").into());
    };
    assert_eq!([first[1], behind[1]], ["2024-03-09T16:00:00.250Z"; 2]);
    assert_eq!(still_behind[1], first[1]);
    assert_eq!(right[1], "2024-03-09T16:00:00.255Z");

    let before = sink.lines().len();
    harness.line(1, "CHATHISTORY LATEST #kept * 100")?;
    let read = harness.fixture.next_storage_read().await?;
    deliver(&mut harness, read)?;
    let answer = sink.lines().split_off(before);
    assert_eq!(messages(&answer)?, live);
    Ok(())
}

#[tokio::test]
async fn a_message_can_be_read_until_its_time_is_over() -> TestResult {
    let (mut harness, sink) = Box::pin(writer()).await?;
    let context = harness.fixture.context_mut()?;
    context.set_wall_milliseconds_for_test(FOUR_OCLOCK);
    harness.line(1, "PRIVMSG #kept :hello")?;
    harness.settle().await?;
    // The channel keeps messages for an hour.
    let end = FOUR_OCLOCK + 3_600_000;
    for (time, is_there) in [(end - 1, true), (end, false)] {
        let context = harness.fixture.context_mut()?;
        context.set_wall_milliseconds_for_test(time);
        let before = sink.lines().len();
        harness.line(1, "CHATHISTORY LATEST #kept * 100")?;
        if is_there {
            let read = harness.fixture.next_storage_read().await?;
            deliver(&mut harness, read)?;
        }
        let answer = sink.lines().split_off(before);
        assert_eq!(commands(&answer).last(), Some(&"BATCH"), "{answer:?}");
        assert_eq!(messages(&answer)?.len(), usize::from(is_there), "{time}");
    }
    Ok(())
}

/// Everybody asks for the two pages of `#kept`.
async fn many_readers() -> TestResult<(Harness, Vec<Arc<FrameSink>>)> {
    let (mut harness, _) = Box::pin(reader()).await?;
    let mut sinks = Vec::new();
    for number in READERS {
        sinks.push(harness.register(number, &format!("reader{number}")).await?);
        harness.line(number, "JOIN #kept")?;
        harness.settle().await?;
        harness.line(number, "CAP REQ :batch labeled-response message-tags")?;
        harness.line(number, "CAP REQ :server-time message-ids draft/chathistory")?;
        harness.line(number, "CAP REQ :standard-replies")?;
    }
    for number in READERS {
        let outcome = harness.line(number, "@label=read CHATHISTORY LATEST #kept * 100")?;
        assert_eq!(outcome, RouteOutcome::Continue, "reader {number}");
    }
    Ok((harness, sinks))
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
    Ok(commands(&answer).into_iter().map(str::to_owned).collect())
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
    later(&mut harness, READ_DEADLINE_MILLIS - 1)?;
    assert!(labelled_answer(&sink.lines(), "read").is_none());
    later(&mut harness, 1)?;
    let answer = labelled_answer(&sink.lines(), "read").ok_or("no answer")?;
    assert_eq!(commands(&answer), ["FAIL"]);
    let answered = sink.lines().len();
    deliver(&mut harness, late)?;
    assert_eq!(sink.lines().len(), answered);
    Ok(())
}

#[tokio::test]
async fn a_page_that_comes_too_late_is_not_shown_in_the_next_answer() -> TestResult {
    let (mut harness, sink) = Box::pin(reader()).await?;
    harness.line(1, "@label=first CHATHISTORY LATEST #kept * 100")?;
    let late = harness.fixture.next_storage_read().await?;
    later(&mut harness, READ_DEADLINE_MILLIS)?;
    let context = harness.fixture.context_mut()?;
    let date = context.utc_now()?.get() + READ_DEADLINE_MILLIS / 1_000;
    context.set_wall_for_test(date);
    let before = sink.lines().len();
    harness.line(1, "@label=second CHATHISTORY LATEST #kept * 100")?;
    deliver(&mut harness, late)?;
    assert_eq!(sink.lines().get(before..), Some([].as_slice()));
    for _ in 0..2 {
        let page = harness.fixture.next_storage_read().await?;
        deliver(&mut harness, page)?;
    }
    let mut expected = vec!["BATCH"];
    expected.extend(["PRIVMSG"; 2 * BURST]);
    expected.push("BATCH");
    assert_eq!(answer_after(&sink, before, "second")?, expected);
    Ok(())
}

/// A client that has asked for the two pages of `#kept` and does not read the first one.
async fn slow_reader() -> TestResult<(Harness, Arc<FrameSink>, usize)> {
    let (mut harness, sink) = Box::pin(reader()).await?;
    let before = sink.lines().len();
    sink.set_congested(true);
    harness.line(1, "@label=read CHATHISTORY LATEST #kept * 100")?;
    let first = harness.fixture.next_storage_read().await?;
    deliver(&mut harness, first)?;
    Ok((harness, sink, before))
}

fn later(harness: &mut Harness, millis: u64) -> TestResult {
    let now = harness.fixture.context_mut()?.now().get();
    harness.fire_timers_at(now + millis)?;
    Ok(())
}

#[tokio::test]
async fn the_next_page_waits_until_the_client_has_read_enough() -> TestResult {
    let (mut harness, sink, before) = Box::pin(slow_reader()).await?;
    later(&mut harness, PAGE_DEADLINE_MILLIS - 100)?;
    assert!(
        harness.router.is_settled(),
        "storage reads nothing, and a stop need not wait for the client"
    );
    sink.set_congested(false);
    later(&mut harness, 50)?;
    let second = harness.fixture.next_storage_read().await?;
    deliver(&mut harness, second)?;
    let mut expected = vec!["BATCH"];
    expected.extend(["PRIVMSG"; 2 * BURST]);
    expected.push("BATCH");
    assert_eq!(answer_after(&sink, before, "read")?, expected);
    Ok(())
}

#[tokio::test]
async fn a_client_that_does_not_read_a_page_hears_that_its_read_has_expired() -> TestResult {
    let (mut harness, sink, before) = Box::pin(slow_reader()).await?;
    later(&mut harness, PAGE_DEADLINE_MILLIS)?;
    let mut expected = vec!["BATCH"];
    expected.extend(["PRIVMSG"; crate::state_core::history::HISTORY_PAGE_MESSAGES]);
    expected.extend(["FAIL", "BATCH"]);
    assert_eq!(answer_after(&sink, before, "read")?, expected);
    Ok(())
}

/// Its session ends only when they are carried out.
#[tokio::test]
async fn the_lines_behind_a_read_run_although_the_client_has_left() -> TestResult {
    let (mut harness, _sink, _) = Box::pin(slow_reader()).await?;
    harness.send(1, "PART #kept")?;
    harness.leave(1)?;
    later(&mut harness, 50)?;
    let context = harness.fixture.context_mut()?;
    assert!(context.is_storing(), "the PART is staged");
    harness.settle().await?;
    let context = harness.fixture.context_mut()?;
    let generation = ConnectionGeneration::new(1);
    assert!(!harness.router.works_for(context, generation));
    Ok(())
}

#[tokio::test]
async fn everybody_who_asks_at_the_same_time_gets_the_history() -> TestResult {
    let (mut harness, mut sinks) = Box::pin(many_readers()).await?;
    let (_gone, last) = (sinks.pop(), READERS.end - 1);
    harness.close(last)?;
    for _ in 0..2 * sinks.len() {
        let read = harness.fixture.next_storage_read().await?;
        deliver(&mut harness, read)?;
    }
    for sink in sinks {
        let answer = labelled_answer(&sink.lines(), "read").ok_or("no answer")?;
        let mut expected = vec!["BATCH"];
        expected.extend(["PRIVMSG"; 2 * BURST]);
        expected.push("BATCH");
        assert_eq!(commands(&answer), expected);
    }
    Ok(())
}

/// They have half of the places of storage, so that a login need not wait for them.
#[tokio::test]
async fn a_login_is_read_before_most_of_those_who_want_history() -> TestResult {
    let (mut harness, _sinks) = Box::pin(many_readers()).await?;
    let context = harness.fixture.context_mut()?;
    let login = ReadPlan::exact(TableId::OpaqueRecord, StoredKey::new(vec![1])?);
    let login = context.submit_storage_read(login)?;
    for _ in 0..MAX_STORAGE_READS / 2 {
        let read = harness.fixture.next_storage_read().await?;
        assert_ne!(read.read_id, login);
        deliver(&mut harness, read)?;
    }
    let read = harness.fixture.next_storage_read().await?;
    assert_eq!(read.read_id, login);
    Ok(())
}

/// Otherwise clients that ask and leave could take the places of everybody else.
#[tokio::test]
async fn a_page_takes_its_place_until_it_is_read_even_if_the_client_has_left() -> TestResult {
    let (mut harness, _sinks) = Box::pin(many_readers()).await?;
    let at_a_time = MAX_STORAGE_READS / 2;
    for number in READERS.take(at_a_time) {
        harness.close(number)?;
    }
    let read = harness.fixture.next_storage_read().await?;
    deliver(&mut harness, read)?;
    let context = harness.fixture.context_mut()?;
    let login = ReadPlan::exact(TableId::OpaqueRecord, StoredKey::new(vec![1])?);
    let login = context.submit_storage_read(login)?;
    for _ in 0..at_a_time {
        let read = harness.fixture.next_storage_read().await?;
        assert_ne!(read.read_id, login);
        deliver(&mut harness, read)?;
    }
    let read = harness.fixture.next_storage_read().await?;
    assert_eq!(read.read_id, login);
    Ok(())
}

#[tokio::test]
async fn a_client_without_standard_replies_reads_a_numeric_when_its_answer_ends_early() -> TestResult
{
    let (mut harness, sink) = Box::pin(reader()).await?;
    harness.line(1, "CAP REQ :-standard-replies")?;
    let before = sink.lines().len();
    harness.line(1, "@label=read CHATHISTORY LATEST #kept * 100")?;
    let mut read = harness.fixture.next_storage_read().await?;
    read.result = Err(StorageError::Unavailable);
    deliver(&mut harness, read)?;
    let expired = "@label=read :server.example 263 ann CHATHISTORY :Query snapshot expired";
    assert_eq!(sink.lines().get(before..), Some(&[expired.to_owned()][..]));
    Ok(())
}

#[tokio::test]
async fn history_waits_until_storage_has_room() -> TestResult {
    let (mut harness, sink) = Box::pin(reader()).await?;
    let before = sink.lines().len();
    harness.fixture.occupy_storage()?;
    harness.line(1, "@label=read CHATHISTORY LATEST #kept * 100")?;
    assert_eq!(sink.lines().get(before..), Some([].as_slice()));
    for _ in 0..MAX_STORAGE_READS + 2 {
        let read = harness.fixture.next_storage_read().await?;
        deliver(&mut harness, read)?;
    }
    let commands = answer_after(&sink, before, "read")?;
    let messages = commands.iter().filter(|command| *command == "PRIVMSG");
    assert_eq!(messages.count(), 2 * BURST);
    Ok(())
}

#[tokio::test]
async fn a_client_whose_turn_comes_too_late_is_answered_once() -> TestResult {
    let (mut harness, sinks) = Box::pin(many_readers()).await?;
    later(&mut harness, READ_DEADLINE_MILLIS)?;
    for _ in 0..MAX_STORAGE_READS / 2 {
        assert!(!harness.router.is_settled());
        let late = harness.fixture.next_storage_read().await?;
        deliver(&mut harness, late)?;
    }
    for sink in sinks {
        let answer = labelled_answer(&sink.lines(), "read").ok_or("no answer")?;
        assert_eq!(commands(&answer), ["FAIL"]);
    }
    assert!(harness.router.is_settled(), "nobody reads any more");
    Ok(())
}
