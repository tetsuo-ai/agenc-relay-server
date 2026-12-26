//! Lines of clients through the whole state core, where each one is charged and counted, and where
//! some have to wait.
#![forbid(unsafe_code)]

use agenc_relay_config::RateKey;

use super::support::{Harness, Node, Role, TestResult, line_index, saw};
use super::*;
use crate::admission::BucketKey;
use crate::budget::{ALLOCATION_BOOKKEEPING_BYTES, MEMORY_QUANTUM_BYTES, MemoryPermit};
use crate::connection::ReaderLimits;
use crate::state_core::inbox::MAX_PARSED_ARENA_BYTES;
use crate::state_core::timers::SECRET_CHANNEL_FLOOR_MILLIS;
use crate::test_support::{FrameSink, labelled_answer};

/// How often the names after a JOIN look whether the client has room for them.
const QUEUE_CHECK_MILLIS: u64 = 50;

/// Requires that the client has got lines with these texts, in this order.
fn assert_order(sink: &FrameSink, texts: &[&str]) {
    let lines = sink.lines();
    let places: Option<Vec<usize>> = texts.iter().map(|text| line_index(&lines, text)).collect();
    let in_order = places.is_some_and(|places| places.is_sorted_by(|one, next| one < next));
    assert!(in_order, "{texts:?} in {lines:?}");
}

#[tokio::test]
async fn preauth_lines_beyond_the_burst_are_told_to_wait() -> TestResult {
    let mut node = Node::new()?;
    let sink = node.open(1)?;
    node.line(1, "CAP LIST")?;
    assert!(!saw(&sink, " 263 "), "{:?}", sink.lines());
    for _ in 0..4_096 {
        if saw(&sink, " 263 ") {
            break;
        }
        node.line(1, "CAP LIST")?;
    }
    let wait = " 263 * CAP :Please wait a while and try again.";
    assert!(saw(&sink, wait), "{:?}", sink.lines());
    let before = sink.lines().len();
    node.line(1, "NOTICE someone :quiet")?;
    assert_eq!(sink.lines().len(), before, "a NOTICE is never answered");
    Ok(())
}

/// The clock stands still, so a spent rate does not come back.
#[tokio::test]
async fn labelled_lines_beyond_the_burst_are_answered_under_their_labels() -> TestResult {
    const COMMANDS: [&str; 6] = [
        "CAP LIST",
        "TIME",
        "BOGUS",
        "PRIVMSG",
        "PRIVMSG peer :hello",
        "NOTICE peer :hello",
    ];
    let mut node = Node::new()?;
    let sink = node.register(1, "quick").await?;
    let _peer = node.register(2, "peer").await?;
    node.line(1, "CAP REQ :batch labeled-response")?;
    let mut answers = Vec::new();
    for (number, command) in COMMANDS.iter().cycle().take(600).enumerate() {
        let before = sink.lines().len();
        let label = format!("line-{number}");
        node.line(1, &format!("@label={label} {command}"))?;
        let lines = sink.lines();
        let answer = labelled_answer(&lines, &label).ok_or(format!("{command}: {lines:?}"))?;
        assert_eq!(lines.get(before..), Some(answer.as_slice()), "{command}");
        answers.push(answer.concat());
    }
    let [cap, time, _, _, _, notice] = answers.last_chunk().ok_or("too few answers")?;
    assert!(cap.contains(" 263 "), "the rate is spent: {cap}");
    assert!(!time.contains(" 391 "), "{time}");
    assert!(notice.ends_with(" ACK"), "{notice}");
    Ok(())
}

#[tokio::test]
async fn a_registered_client_pays_once_for_each_line() -> TestResult {
    for line in [
        "CAP LIST",
        "AUTHENTICATE *",
        "PASS word",
        "BOGUS",
        "NICK payer",
        "TIME",
    ] {
        let mut node = Node::new()?;
        let sink = node.register(1, "payer").await?;
        let user = node.session(1)?.user_id;
        let context = node.context()?;
        let now = context.now();
        let (kind, key) = (RateKey::RegisteredCommand, BucketKey::Session(user));
        let before = context.buckets_mut().available(now, kind, key);
        node.line(1, line)?;
        let context = node.context()?;
        let after = context.buckets_mut().available(now, kind, key);
        assert_eq!(before - after, 1, "{line}: {:?}", sink.lines());
    }
    Ok(())
}

/// The connection hands such a line on only while the client may not send objects.
#[tokio::test]
async fn a_line_of_an_object_that_is_not_allowed_is_refused_like_an_unknown_command() -> TestResult
{
    let mut node = Node::new()?;
    let stranger = node.open(1)?;
    let reader = node.register(2, "reader").await?;
    for (number, sink, name, code) in [(1, stranger, "*", "451"), (2, reader, "reader", "421")] {
        for command in ["CONV", "BOGUS"] {
            node.line(number, &format!("{command} 1 1 0 :AA"))?;
            let lines = sink.lines();
            let refusal = lines.last().ok_or("no answer")?;
            assert!(
                refusal.contains(&format!(" {code} {name} ")),
                "{command}: {refusal}"
            );
        }
    }
    Ok(())
}

#[tokio::test]
async fn lines_behind_a_registration_run_after_the_welcome() -> TestResult {
    let mut node = Node::new()?;
    let sink = node.open(1)?;
    node.line(1, "NICK early")?;
    node.line(1, "USER early 0 * :Early")?;
    node.line(1, "PING first")?;
    node.line(1, "NICK")?;
    assert!(!saw(&sink, "PONG"), "{:?}", sink.lines());
    node.settle().await?;
    assert_order(&sink, &[" 001 early ", " PONG ", " 431 early :"]);
    Ok(())
}

#[tokio::test]
async fn a_command_behind_a_join_waits_for_its_answer() -> TestResult {
    let mut node = Node::new()?;
    let sink = node.register(1, "joiner").await?;
    node.line(1, "JOIN #room")?;
    node.line(1, "TOPIC #room")?;
    assert!(!saw(&sink, " 331 "), "{:?}", sink.lines());
    node.settle().await?;
    let lines = sink.lines();
    let topics: Vec<usize> = (0..lines.len())
        .filter(|index| {
            let line = lines.get(*index);
            line.is_some_and(|line| line.contains(" 331 joiner #room "))
        })
        .collect();
    let names_end = line_index(&lines, " 366 joiner #room ").ok_or("no names")?;
    let [of_join, of_topic] = topics.as_slice() else {
        return Err(format!("the JOIN and the TOPIC answer once each: {lines:?}").into());
    };
    assert!(
        *of_join < names_end && names_end < *of_topic,
        "lines: {lines:?}"
    );
    Ok(())
}

/// The refusal of a missing channel is held back, and the JOIN waits behind it.
#[tokio::test]
async fn a_join_behind_a_held_refusal_is_answered_after_it() -> TestResult {
    let mut node = Node::new()?;
    let sink = node.register(1, "floored").await?;
    node.line(1, "TOPIC #missing")?;
    node.line(1, "JOIN #room")?;
    assert!(!saw(&sink, " 403 "), "{:?}", sink.lines());
    node.advance(SECRET_CHANNEL_FLOOR_MILLIS)?;
    node.settle().await?;
    assert_order(&sink, &[" 403 floored #missing ", " 366 floored #room "]);
    assert!(!node.holds_seed(1)?);
    Ok(())
}

/// A worker checks the key of the channel.
#[tokio::test]
async fn a_join_with_a_key_is_answered_once_the_key_is_checked() -> TestResult {
    let mut node = Node::new()?;
    let owner = node.register(1, "owner").await?;
    node.line(1, "JOIN #locked")?;
    node.settle().await?;
    node.line(1, "MODE #locked +k secretkey")?;
    node.finish_work().await?;
    node.settle().await?;
    assert!(saw(&owner, " MODE #locked +k"), "{:?}", owner.lines());

    let joiner = node.register(2, "joiner").await?;
    node.line(2, "JOIN #locked secretkey")?;
    assert!(!saw(&joiner, " JOIN #locked"), "{:?}", joiner.lines());
    node.finish_work().await?;
    node.settle().await?;
    assert_order(&joiner, &[" JOIN #locked", " 366 joiner #locked "]);
    assert!(!node.holds_seed(2)?);
    Ok(())
}

#[tokio::test]
async fn a_line_behind_a_refused_batch_is_answered_after_the_refusal() -> TestResult {
    let mut node = Node::new()?;
    let sink = node.register(1, "refused").await?;
    node.fill_database()?;
    node.line(1, "JOIN #room")?;
    node.line(1, "TIME")?;
    assert!(!saw(&sink, " 391 "), "{:?}", sink.lines());
    node.submit()?;
    assert!(!saw(&sink, " 366 refused #room "), "{:?}", sink.lines());
    assert_order(&sink, &["JOIN", " 391 refused "]);
    assert!(!node.holds_seed(1)?);
    Ok(())
}

#[tokio::test]
async fn a_join_behind_names_that_had_to_wait_is_answered_after_them() -> TestResult {
    let mut node = Node::new()?;
    let sink = congested_join(&mut node).await?;
    node.line(1, "JOIN #room")?;
    assert!(!saw(&sink, " JOIN #room"), "{:?}", sink.lines());
    sink.set_congested(false);
    node.advance(QUEUE_CHECK_MILLIS)?;
    node.settle().await?;
    assert_order(&sink, &[" 366 waiter #slow ", " 366 waiter #room "]);
    assert!(!node.holds_seed(1)?);
    Ok(())
}

#[tokio::test]
async fn lines_behind_a_join_are_answered_in_their_order() -> TestResult {
    let mut node = Node::new()?;
    let sink = node.register(1, "piper").await?;
    node.line(1, "JOIN #room")?;
    node.line(1, "JOIN #hall")?;
    node.line(1, "TIME")?;
    assert!(!saw(&sink, " 366 "), "{:?}", sink.lines());
    node.settle().await?;
    assert!(!saw(&sink, " 366 piper #hall "), "{:?}", sink.lines());
    node.settle().await?;
    assert_order(
        &sink,
        &[" 366 piper #room ", " 366 piper #hall ", " 391 piper "],
    );
    assert!(!node.holds_seed(1)?);
    Ok(())
}

#[tokio::test]
async fn a_join_before_the_welcome_is_answered_right_after_it() -> TestResult {
    let mut node = Node::new()?;
    let sink = node.open(1)?;
    node.line(1, "NICK early")?;
    node.line(1, "USER early 0 * :Early")?;
    node.line(1, "JOIN #room")?;
    node.line(1, "TIME")?;
    // The session of the guest is stored first and then the JOIN.
    node.settle().await?;
    node.settle().await?;
    assert_order(&sink, &[" 001 early ", " 366 early #room ", " 391 early "]);
    assert!(!node.holds_seed(1)?);
    Ok(())
}

/// The owner of `#locked`, for whose new key a worker makes the hash.
async fn pending_key(node: &mut Node) -> TestResult<Arc<FrameSink>> {
    let sink = node.register(1, "owner").await?;
    node.line(1, "JOIN #locked")?;
    node.settle().await?;
    node.line(1, "MODE #locked +k secretkey")?;
    assert_eq!(node.context()?.crypto_mut().in_flight(), 1);
    Ok(sink)
}

#[tokio::test]
async fn a_channel_key_is_set_once_its_hash_is_made_and_the_next_one_after_it() -> TestResult {
    let mut node = Node::new()?;
    let sink = pending_key(&mut node).await?;
    let before = sink.lines().len();
    node.line(1, "MODE #locked +k otherkey")?;
    for changes in 1..=2 {
        node.finish_work().await?;
        node.settle().await?;
        let lines = sink.lines();
        let news = lines.get(before..).ok_or("lines are gone")?;
        assert_eq!(news.len(), changes, "{news:?}");
        assert!(news.iter().all(|line| line.contains(" MODE #locked +k")));
    }
    Ok(())
}

#[tokio::test]
async fn a_channel_key_whose_hash_cannot_be_made_is_refused() -> TestResult {
    let mut node = Node::new()?;
    let sink = pending_key(&mut node).await?;
    let before = sink.lines().len();
    node.fail_work().await?;
    assert!(sink.lines().len() > before, "{:?}", sink.lines());
    assert!(!saw(&sink, "+k"), "{:?}", sink.lines());
    Ok(())
}

#[tokio::test]
async fn a_channel_key_whose_hash_takes_too_long_is_refused() -> TestResult {
    let mut node = Node::new()?;
    let sink = pending_key(&mut node).await?;
    let before = sink.lines().len();
    node.advance(30_010)?;
    let after = sink.lines().len();
    assert!(after > before, "{:?}", sink.lines());
    // The worker still has the job, and its result makes room for the next one.
    node.finish_work().await?;
    assert_eq!(node.context()?.crypto_mut().in_flight(), 0);
    assert_eq!(sink.lines().len(), after, "{:?}", sink.lines());
    assert!(!saw(&sink, "+k"), "{:?}", sink.lines());
    Ok(())
}

/// How many can wait is up to the reader of the connection.
#[tokio::test]
async fn lines_behind_a_join_wait_however_many_there_are() -> TestResult {
    let mut node = Node::new()?;
    let sink = node.register(1, "stacker").await?;
    node.line(1, "JOIN #stack")?;
    let before = sink.lines().len();
    for number in 1..=128 {
        node.line(1, &format!("PING {number}"))?;
    }
    node.line(1, "QUIT :Enough")?;
    assert_eq!(sink.lines().len(), before);
    assert!(node.is_open(1)?);
    node.settle().await?;
    let lines = sink.lines();
    let names_end = line_index(&lines, " 366 stacker #stack ").ok_or("no names")?;
    let mut expected: Vec<String> = (1..=128)
        .map(|number| format!(":server.example PONG :{number}"))
        .collect();
    expected.push(":server.example ERROR :Enough".to_owned());
    assert_eq!(lines.get(names_end + 1..), Some(expected.as_slice()));
    assert!(!node.is_open(1)?);
    Ok(())
}

/// Those that wait and the one that they wait for count together.
#[tokio::test]
async fn the_reader_of_a_connection_stops_while_enough_lines_are_not_answered() -> TestResult {
    let mut node = Node::new()?;
    let sink = node.register(1, "piper").await?;
    let pings: String = (1..=9).map(|number| format!("PING {number}\r\n")).collect();
    let limits = ReaderLimits::new(4, MAX_PARSED_ARENA_BYTES)?;
    let mut lines = node.read(1, format!("JOIN #room\r\n{pings}"), limits)?;
    for _ in 0..4 {
        node.step(lines.recv().await.ok_or("no line")?)?;
    }
    for _ in 0..100 {
        tokio::task::yield_now().await;
    }
    assert!(lines.try_recv().is_err());
    assert!(!saw(&sink, " PONG "), "{:?}", sink.lines());

    node.settle().await?;
    while node.is_open(1)? {
        node.step(lines.recv().await.ok_or("no line")?)?;
    }
    let pongs: Vec<String> = (1..=9).map(|number| format!(" PONG :{number}")).collect();
    assert_order(&sink, &pongs.iter().map(String::as_str).collect::<Vec<_>>());
    Ok(())
}

/// It may have closed only its side, and still read. That it did so is no command.
#[tokio::test]
async fn a_client_that_sends_nothing_more_gets_the_answers_to_all_its_lines() -> TestResult {
    for (goodbye, words, reason) in [
        ("", "connection closed", CloseReason::TransportLoss),
        ("QUIT :Bye\r\n", "Bye", CloseReason::SessionEnded),
    ] {
        let mut node = Node::new()?;
        let friend = node.register(1, "friend").await?;
        node.line(1, "JOIN #room")?;
        node.settle().await?;

        let sink = node.open(2)?;
        let observed = node.observe()?;
        let lines = format!("NICK ann\r\nUSER ann 0 * :Ann\r\nJOIN #room\r\nTIME\r\n{goodbye}");
        let mut lines = node.read(2, lines, ReaderLimits::DEFAULT)?;
        for _ in 0..5 {
            node.step(lines.recv().await.ok_or("no line")?)?;
        }
        assert_eq!(sink.closed(), None);
        // First its session is stored, and then what it has joined.
        node.settle().await?;
        node.settle().await?;
        let farewell = format!(" ERROR :{words}");
        assert_order(
            &sink,
            &[" 001 ann ", " 366 ann #room ", " 391 ann ", &farewell],
        );
        assert_eq!(sink.closed(), Some(reason));
        let quits = u64::from(reason == CloseReason::SessionEnded);
        assert_eq!(observed.rate("client_commands_60s")?, 4 + quits);
        assert_eq!(observed.rate("client_commands_failed_60s")?, 0);

        node.close(2)?;
        node.settle().await?;
        assert!(saw(&friend, &format!(" QUIT :{words}")));
    }
    Ok(())
}

/// They count as little as what still arrives.
#[tokio::test]
async fn lines_that_wait_are_dropped_when_the_relay_ends_the_connection() -> TestResult {
    let mut node = Node::new()?;
    let friend = node.register(1, "friend").await?;
    node.line(1, "JOIN #room")?;
    node.settle().await?;
    node.register(2, "talker").await?;
    node.line(2, "JOIN #room")?;
    node.line(2, "PRIVMSG #room :hello")?;
    let talker = ConnectionGeneration::new(2);
    let context = node.context()?;
    context.close_connection(talker, CloseReason::SlowConsumer);
    node.settle().await?;
    assert!(saw(&friend, " JOIN #room"), "{:?}", friend.lines());
    assert!(!saw(&friend, " PRIVMSG "), "{:?}", friend.lines());
    Ok(())
}

/// Takes the memory of the relay, except for `spare` bytes.
fn take_memory(harness: &mut Harness, spare: u64) -> TestResult<MemoryPermit> {
    let context = harness.fixture.context_mut()?;
    let free = context.backing_budget_for_test().available();
    let taken = usize::try_from(free - spare - ALLOCATION_BOOKKEEPING_BYTES)?;
    Ok(context.reserve_output_backing(taken)?)
}

#[tokio::test]
async fn a_line_that_cannot_wait_for_want_of_memory_is_refused() -> TestResult {
    let mut harness = Harness::new(Role::Plain)?;
    let sink = harness.register(1, "keeper").await?;
    harness.send(1, "JOIN #full")?;
    let before = sink.lines().len();
    let memory = take_memory(&mut harness, 2 * MEMORY_QUANTUM_BYTES)?;
    harness.send(1, &format!("PRIVMSG #full :{}", "x".repeat(8_000)))?;
    let refusal = ":server.example 263 keeper PRIVMSG :Please wait a while and try again.";
    assert_eq!(sink.lines().get(before..), Some(&[refusal.to_owned()][..]));

    // It could wait, but nothing can follow it.
    drop(memory);
    let _memory = take_memory(&mut harness, 0)?;
    let outcome = harness.send(1, "QUIT :Enough")?;
    assert_eq!(outcome, RouteOutcome::Close(CloseReason::SessionEnded));
    Ok(())
}

#[tokio::test]
async fn a_client_can_quit_without_memory_while_its_session_is_stored() -> TestResult {
    let mut harness = Harness::new(Role::Plain)?;
    let _sink = harness.open(1, true)?;
    harness.send(1, "NICK newcomer")?;
    harness.send(1, "USER newcomer 0 * :Newcomer")?;
    let _memory = take_memory(&mut harness, 0)?;
    let outcome = harness.send(1, "QUIT :Enough")?;
    assert_eq!(outcome, RouteOutcome::Close(CloseReason::SessionEnded));
    Ok(())
}

fn memory_in_use(node: &mut Node) -> TestResult<u64> {
    let budget = node.context()?.backing_budget_for_test();
    Ok(budget.charged())
}

#[tokio::test]
async fn a_line_takes_memory_from_the_budget_while_it_waits() -> TestResult {
    let mut node = Node::new()?;
    let sink = node.register(1, "keeper").await?;
    node.line(1, "JOIN #first")?;
    node.settle().await?;
    let idle = memory_in_use(&mut node)?;
    node.line(1, "JOIN #kept")?;
    let joining = memory_in_use(&mut node)?;
    let words = "x".repeat(4_000);
    node.line(1, &format!("PRIVMSG nobody :{words}"))?;
    assert!(memory_in_use(&mut node)? >= joining + 4_000);
    node.settle().await?;
    assert!(saw(&sink, " 417 keeper "), "{:?}", sink.lines());
    assert_eq!(memory_in_use(&mut node)?, idle);
    Ok(())
}

/// A client that has joined a channel and has no room for its names.
async fn congested_join(node: &mut Node) -> TestResult<Arc<FrameSink>> {
    let sink = node.register(1, "waiter").await?;
    sink.set_congested(true);
    node.line(1, "JOIN #slow")?;
    node.settle().await?;
    assert!(saw(&sink, "JOIN"), "{:?}", sink.lines());
    assert!(!saw(&sink, " 366 "), "{:?}", sink.lines());
    Ok(sink)
}

#[tokio::test]
async fn names_that_wait_too_long_for_room_are_given_up_with_a_word() -> TestResult {
    let mut node = Node::new()?;
    let sink = congested_join(&mut node).await?;
    node.line(1, "TIME")?;
    node.advance(QUEUE_CHECK_MILLIS)?;
    assert!(!saw(&sink, " 366 "), "{:?}", sink.lines());
    assert!(!saw(&sink, " 263 "), "{:?}", sink.lines());
    node.advance(60_000)?;
    assert!(!saw(&sink, " 366 "), "{:?}", sink.lines());
    let given_up = " 263 waiter JOIN :Query snapshot expired";
    assert_order(&sink, &[given_up, " 391 waiter "]);
    assert!(node.is_open(1)?);
    Ok(())
}

#[tokio::test]
async fn names_that_wait_are_sent_once_there_is_room() -> TestResult {
    let mut node = Node::new()?;
    let sink = congested_join(&mut node).await?;
    sink.set_congested(false);
    node.advance(QUEUE_CHECK_MILLIS)?;
    assert!(saw(&sink, " 366 waiter #slow "), "{:?}", sink.lines());
    assert!(node.is_open(1)?);
    Ok(())
}
