//! A refusal that would tell whether a channel exists is held back for a
//! while. It keeps its label, and the commands behind it follow it.
#![forbid(unsafe_code)]

use agenc_relay_auth::LoginAction;

use super::support::{Harness, Node, Role, TestResult};
use super::*;
use crate::state_core::timers::SECRET_CHANNEL_FLOOR_MILLIS;
use crate::test_support::{FrameSink, labelled_answer};

fn pass_the_floor(harness: &mut Harness) -> TestResult {
    let now = harness.fixture.context_mut()?.now().get();
    harness.fire_timers_at(now + SECRET_CHANNEL_FLOOR_MILLIS)?;
    Ok(())
}

/// Requires that the lines after the first `before` ones are the answers to
/// `labels`, in this order, and returns the answers.
fn answers_after(sink: &FrameSink, before: usize, labels: &[&str]) -> TestResult<Vec<Vec<String>>> {
    let lines = sink.lines();
    let answers = labels
        .iter()
        .map(|label| labelled_answer(&lines, label).ok_or(format!("no {label}: {lines:?}")))
        .collect::<Result<Vec<_>, _>>()?;
    assert_eq!(answers.concat(), lines.get(before..).ok_or("no answers")?);
    Ok(answers)
}

async fn labelling_client(harness: &mut Harness) -> TestResult<Arc<FrameSink>> {
    let sink = harness.register(1, "ann").await?;
    harness.line(1, "CAP REQ :batch labeled-response")?;
    Ok(sink)
}

#[tokio::test]
async fn a_held_refusal_and_the_commands_behind_it_keep_their_labels() -> TestResult {
    let mut harness = Harness::new(Role::Plain)?;
    let sink = labelling_client(&mut harness).await?;
    let before = sink.lines().len();
    harness.line(1, "@label=held MODE #gone")?;
    harness.line(1, "@label=waits TIME")?;
    harness.line(1, "@label=ping PING :now")?;
    assert_eq!(sink.lines().len(), before);
    pass_the_floor(&mut harness)?;
    let answers = answers_after(&sink, before, &["held", "waits", "ping"])?;
    let named: Vec<bool> = answers
        .iter()
        .zip([" 403 ", " 391 ", " PONG "])
        .map(|(answer, command)| answer.iter().any(|line| line.contains(command)))
        .collect();
    assert_eq!(named, [true, true, true], "{answers:?}");
    Ok(())
}

#[tokio::test]
async fn a_client_that_quits_still_reads_a_held_refusal() -> TestResult {
    let mut harness = Harness::new(Role::Plain)?;
    let sink = harness.register(1, "ann").await?;
    let before = sink.lines().len();
    harness.send(1, "MODE #gone")?;
    let quits = harness.send(1, "QUIT :Bye")?;
    assert_eq!(quits, RouteOutcome::Continue, "it waits for the refusal");
    pass_the_floor(&mut harness)?;
    let last = [
        ":server.example 403 ann #gone :No such channel",
        ":server.example ERROR :Bye",
    ];
    assert_eq!(
        sink.lines().get(before..),
        Some(&last.map(str::to_owned)[..])
    );
    assert_eq!(sink.closed(), Some(CloseReason::SessionEnded));
    Ok(())
}

/// Whoever ends the connection does not wait until the time is over.
#[tokio::test]
async fn a_client_whose_connection_the_relay_ends_still_reads_a_held_refusal() -> TestResult {
    let mut harness = Harness::new(Role::Plain)?;
    let sink = harness.register(1, "ann").await?;
    let before = sink.lines().len();
    harness.send(1, "MODE #gone")?;
    let text = "Server shutting down";
    let farewell = WireMessage::new("server.example", "ERROR", &[], Some(text))?;
    let generation = ConnectionGeneration::new(1);
    let context = harness.fixture.context_mut()?;
    context.part_with(generation, Some(farewell), CloseReason::Shutdown);
    let last = [
        ":server.example 403 ann #gone :No such channel",
        ":server.example ERROR :Server shutting down",
    ];
    assert_eq!(
        sink.lines().get(before..),
        Some(&last.map(str::to_owned)[..])
    );
    assert_eq!(sink.closed(), Some(CloseReason::Shutdown));
    Ok(())
}

/// Here the last line comes with the change that ends the session.
#[tokio::test]
async fn a_held_refusal_does_not_follow_the_last_line_of_a_session() -> TestResult {
    let mut node = Node::new()?;
    let sink = node.negotiate(1, "sasl")?;
    node.create_account(1, "quinn", [5; 32]).await?;
    node.enter(1, "quinn").await?;
    node.line(1, "MODE #gone")?;
    let generation = ConnectionGeneration::new(1);
    assert!(node.context()?.secret_floor_pending(generation));

    node.negotiate(2, "sasl")?;
    node.log_in(2, "quinn", LoginAction::DeleteAccount).await?;
    let last = sink.lines().last().cloned();
    let expected = ":server.example ERROR :account deleted";
    assert_eq!(last.as_deref(), Some(expected));
    Ok(())
}

/// Nobody waits for the lines behind the refusal then. The session has to end all the same.
#[tokio::test]
async fn a_client_is_forgotten_although_its_lines_waited_for_a_held_refusal() -> TestResult {
    let mut node = Node::new()?;
    let _sink = node.register(1, "ann").await?;
    node.line(1, "MODE #gone")?;
    node.line(1, "TIME")?;
    let context = node.context()?;
    context.close_connection(ConnectionGeneration::new(1), CloseReason::EndedByOperator);
    node.advance(SECRET_CHANNEL_FLOOR_MILLIS)?;
    node.close(1)?;
    assert!(node.context()?.is_storing(), "its end is staged");
    node.settle().await?;
    assert_eq!(node.context()?.domain().session_count(), 0);
    Ok(())
}

#[tokio::test]
async fn a_line_that_is_given_up_with_its_connection_counts_as_a_command() -> TestResult {
    let mut node = Node::new()?;
    let _sink = node.register(1, "ann").await?;
    let observed = node.observe()?;
    node.line(1, "MODE #gone")?;
    node.line(1, "TIME")?;
    let context = node.context()?;
    context.close_connection(ConnectionGeneration::new(1), CloseReason::EndedByOperator);
    node.close(1)?;
    assert_eq!(observed.rate("client_commands_60s")?, 2);
    Ok(())
}

#[tokio::test]
async fn answers_held_back_that_cannot_be_sent_end_their_connection() -> TestResult {
    let mut harness = Harness::new(Role::Plain)?;
    let _sink = labelling_client(&mut harness).await?;
    harness.line(1, "@label=held MODE #gone")?;
    let text = "x".repeat(400);
    let notices = (0..60)
        .map(|_| WireMessage::new("server.example", "NOTICE", &["ann"], Some(&text)))
        .collect::<Result<Vec<_>, _>>()?;
    let context = harness.fixture.context_mut()?;
    let behind = context.send_to(ConnectionGeneration::new(1), notices);
    assert!(behind.is_ok());
    let memory: Vec<_> = (0..40_u32)
        .rev()
        .filter_map(|shift| context.reserve_output_backing(1_usize << shift).ok())
        .collect();
    assert!(!memory.is_empty());
    assert!(!harness.sink_gone(1)?);
    pass_the_floor(&mut harness)?;
    assert!(harness.sink_gone(1)?);
    Ok(())
}

/// The edge does not know the channels of the network, so the coordinator
/// has to answer, not the edge.
#[tokio::test]
async fn a_command_behind_a_held_refusal_on_an_edge_needs_the_coordinator() -> TestResult {
    let mut harness = Harness::new(Role::Edge)?;
    let sink = harness.open(1, true)?;
    harness.line(1, "NICK ann")?;
    let event_generation = harness.commit(1, "USER ann 0 * :Real")?;
    let generation = ConnectionGeneration::new(1);
    let session = harness.guest(48, "ann")?;
    harness.session_opened(1, event_generation, session)?;
    harness.line(1, "CAP REQ :batch labeled-response")?;
    let before = sink.lines().len();

    let refusal = agenc_relay_client_wire::numeric_reply(
        "server.example",
        403,
        "ann",
        &["#gone"],
        Some("No such channel"),
    )?;
    let context = harness.fixture.context_mut()?;
    context.begin_secret_floor(generation);
    let held = context.hold_secret_floor(generation, vec![refusal]);
    assert!(held.is_ok());
    harness.line(1, "@label=waits PRIVMSG #here :hello")?;
    assert_eq!(sink.lines().len(), before);
    pass_the_floor(&mut harness)?;
    let answers = answers_after(&sink, before + 1, &["waits"])?;
    assert!(
        answers
            .concat()
            .iter()
            .all(|line| line.contains(" 263 ann PRIVMSG :The network is unavailable")),
        "{answers:?}"
    );
    Ok(())
}
