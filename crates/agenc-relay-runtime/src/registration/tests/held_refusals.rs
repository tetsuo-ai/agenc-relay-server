//! A refusal that would tell whether a channel exists is held back for a
//! while. It keeps its label, and the commands behind it follow it.
#![forbid(unsafe_code)]

use agenc_relay_types::{SessionId, UserId};

use super::support::{Harness, Role, TestResult};
use super::*;
use crate::federation::edge::EdgeCompletion;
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
    let context = harness.fixture.context_mut()?;
    let registered = EdgeCompletion::SessionRegistered {
        generation,
        session_id: SessionId::from_bytes([47; 16]),
        user_id: UserId::from_bytes([48; 16]),
        event_generation,
        nickname: "ann".to_owned(),
    };
    harness.router.apply_edge_completion(context, registered);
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
