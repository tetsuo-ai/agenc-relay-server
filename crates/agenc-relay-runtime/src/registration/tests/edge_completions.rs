//! What a client of an edge hears once the coordinator has answered.
#![forbid(unsafe_code)]

use agenc_relay_client_wire::numeric_reply;
use agenc_relay_domain::federation::SessionHideKind;
use agenc_relay_types::{RecoveryEpoch, ServerIncarnation, SessionId, UserId};

use super::support::{Harness, NODE, Role, TestResult, saw};
use super::*;
use crate::federation::edge::{EdgeAnswer, EdgeCompletion};
use crate::federation::link::link_queue;
use crate::federation::{LinkId, LinkSession};
use crate::registration::session::NoSession;
use crate::test_support::{FrameSink, negotiated_capabilities, received};

/// The user that the coordinator makes of the client.
const USER: u8 = 42;
const CLIENT: ConnectionGeneration = ConnectionGeneration::new(1);
/// A connection that has ended.
const GONE: ConnectionGeneration = ConnectionGeneration::new(9);

/// Sends the lines up to the one that asks the coordinator for a session.
fn await_session(harness: &mut Harness, nick: &str) -> TestResult<u64> {
    harness.line(1, &format!("NICK {nick}"))?;
    harness.commit(1, &format!("USER {nick} 0 * :Real"))
}

/// An edge with one registered client.
fn edge_with_client(nick: &str) -> TestResult<(Harness, Arc<FrameSink>)> {
    let mut harness = Harness::new(Role::Edge)?;
    let sink = harness.open(1, true)?;
    let event_generation = await_session(&mut harness, nick)?;
    let session = harness.guest(USER, nick)?;
    harness.session_opened(1, event_generation, session)?;
    Ok((harness, sink))
}

#[tokio::test]
async fn a_client_is_welcomed_with_the_session_of_the_coordinator() -> TestResult {
    let (harness, sink) = edge_with_client("remote")?;
    assert!(saw(&sink, " 001 remote "), "{:?}", sink.lines());
    let state = harness.state(1)?;
    let user = UserId::from_bytes([USER; 16]);
    assert_eq!(state.bound.map(|bound| bound.user_id), Some(user));
    assert!(matches!(state.deadline, DeadlineState::Idle));
    assert!(harness.router.leases.is_empty());
    Ok(())
}

/// It is told the reason if that has nothing to do with the client or its account.
#[tokio::test]
async fn a_client_without_a_session_is_turned_away() -> TestResult {
    let unknown = "NOTICE refused :USER: The outcome of the command is not known";
    for (why, reason) in [
        (NoSession::NotAllowed, None),
        (
            NoSession::Unanswered(Unanswered::Busy),
            Some("263 refused USER :Server is busy"),
        ),
        (NoSession::Unanswered(Unanswered::LinkLost), Some(unknown)),
    ] {
        let mut harness = Harness::new(Role::Edge)?;
        let sink = harness.open(1, true)?;
        let event_generation = await_session(&mut harness, "refused")?;
        let refused = EdgeCompletion::RegistrationRefused {
            generation: CLIENT,
            event_generation,
            why,
        };
        harness.complete(refused)?;
        let told = reason.into_iter().chain(["ERROR :Registration rejected"]);
        let told: Vec<String> = told.map(|line| format!(":server.example {line}")).collect();
        assert_eq!(sink.lines(), told);
        assert!(harness.sink_gone(1)?);
        assert!(harness.state(1)?.bound.is_none());
    }
    Ok(())
}

#[tokio::test]
async fn a_client_whose_nickname_somebody_else_has_may_choose_another() -> TestResult {
    let mut harness = Harness::new(Role::Edge)?;
    let sink = harness.open(1, true)?;
    let event_generation = await_session(&mut harness, "taken")?;
    // The client does not wait for its welcome.
    harness.send(1, "JOIN #room")?;
    harness.send(1, "PING :still here")?;
    assert!(sink.lines().is_empty(), "{:?}", sink.lines());
    let refused = EdgeCompletion::RegistrationRefused {
        generation: CLIENT,
        event_generation,
        why: NoSession::NicknameInUse,
    };
    harness.complete(refused)?;
    let answers = [
        ":server.example 433 * taken :Nickname is already in use",
        ":server.example 451 * :You have not registered",
        ":server.example PONG :still here",
    ];
    assert_eq!(sink.lines(), answers);
    assert!(harness.router.leases.is_empty());
    assert!(!harness.sink_gone(1)?);
    let deadline = harness.state(1)?.deadline;
    assert!(matches!(deadline, DeadlineState::Registration));
    Ok(())
}

/// Nobody else may have a session on the connection.
#[tokio::test]
async fn a_session_for_a_connection_that_has_one_ends_the_connection() -> TestResult {
    let mut harness = Harness::new(Role::Edge)?;
    let sink = harness.open(1, true)?;
    let event_generation = await_session(&mut harness, "twice")?;
    let other = BoundSession {
        session_id: SessionId::from_bytes([7; 16]),
        user_id: UserId::from_bytes([8; 16]),
    };
    let sessions = harness.fixture.context_mut()?.sessions_mut();
    sessions.bind_session(CLIENT, other, negotiated_capabilities(&[])?)?;
    let session = harness.guest(USER, "twice")?;
    harness.session_opened(1, event_generation, session)?;
    assert!(harness.sink_gone(1)?);
    assert!(harness.state(1)?.bound.is_none());
    assert!(sink.lines().is_empty());
    Ok(())
}

#[tokio::test]
async fn a_client_whose_session_ends_reads_why() -> TestResult {
    let resync = "ERROR :Network state resynchronization required; reconnect";
    let endings = [
        (
            EdgeCompletion::Resync { generation: CLIENT },
            resync,
            CloseReason::NetworkReset,
        ),
        (
            ended(SessionHideKind::OriginExpired),
            "ERROR :connection closed",
            CloseReason::NetworkReset,
        ),
        (
            ended(SessionHideKind::OperatorRemoved),
            "ERROR :removed by operator",
            CloseReason::EndedByOperator,
        ),
        (
            ended(SessionHideKind::AccountDeleted),
            "ERROR :account deleted",
            CloseReason::SessionEnded,
        ),
        (
            ended(SessionHideKind::SessionReplaced),
            "ERROR :connection replaced",
            CloseReason::SessionEnded,
        ),
    ];
    for (completion, farewell, reason) in endings {
        let (mut harness, sink) = edge_with_client("leaver")?;
        harness.complete(completion)?;
        let last = sink.lines().pop();
        assert_eq!(last, Some(format!(":server.example {farewell}")));
        assert_eq!(sink.closed(), Some(reason));
        assert!(harness.sink_gone(1)?);
    }
    Ok(())
}

/// The coordinator does not answer it any more, and its connection has to end all the same.
#[tokio::test]
async fn a_client_that_has_to_come_back_while_it_registers_is_forgotten() -> TestResult {
    let mut harness = Harness::new(Role::Edge)?;
    let _sink = harness.open(1, true)?;
    await_session(&mut harness, "early")?;
    let context = harness.fixture.context_mut()?;
    assert!(harness.router.works_for(context, CLIENT));
    harness.complete(EdgeCompletion::Resync { generation: CLIENT })?;
    let context = harness.fixture.context_mut()?;
    assert!(!harness.router.works_for(context, CLIENT));
    Ok(())
}

const fn ended(kind: SessionHideKind) -> EdgeCompletion {
    EdgeCompletion::SessionEnded {
        generation: CLIENT,
        kind,
    }
}

fn refused(generation: ConnectionGeneration, line: &str) -> TestResult<EdgeCompletion> {
    refused_because(DomainError::ServerBusy, generation, line)
}

fn refused_because(
    error: DomainError,
    generation: ConnectionGeneration,
    line: &str,
) -> TestResult<EdgeCompletion> {
    Ok(EdgeCompletion::Refused {
        generation,
        message: Box::new(received(line.as_bytes())?),
        error,
    })
}

fn answer(
    generation: ConnectionGeneration,
    line: &str,
    lines: Vec<WireMessage>,
) -> TestResult<EdgeAnswer> {
    Ok(EdgeAnswer {
        generation,
        message: Box::new(received(line.as_bytes())?),
        lines,
        backing: Vec::new(),
    })
}

fn end_of_who() -> TestResult<WireMessage> {
    let line = numeric_reply(NODE, 315, "asker", &["#room"], Some("End of WHO list"));
    Ok(line?)
}

#[tokio::test]
async fn a_command_that_the_coordinator_cannot_carry_out_is_refused_with_one_line() -> TestResult {
    let (mut harness, sink) = edge_with_client("asker")?;
    for line in ["PRIVMSG nobody :hello", "JOIN #nowhere", "WHO #room"] {
        let before = sink.lines().len();
        harness.complete(refused(CLIENT, line)?)?;
        let lines = sink.lines();
        let command = line.split(' ').next().unwrap_or_default();
        let busy = format!(":{NODE} 263 asker {command} :Please wait a while and try again.");
        assert_eq!(lines.get(before..), Some([busy].as_slice()));
    }
    let before = sink.lines().len();
    harness.complete(refused(CLIENT, "NOTICE nobody :hello")?)?;
    assert_eq!(sink.lines().len(), before, "a NOTICE is never answered");
    assert!(!harness.sink_gone(1)?);
    Ok(())
}

#[tokio::test]
async fn a_client_loses_its_connection_when_the_coordinator_has_failed_at_its_command() -> TestResult
{
    for line in ["WHO #room", "NOTICE nobody :hello"] {
        let (mut harness, sink) = edge_with_client("asker")?;
        let before = sink.lines().len();
        let failure = DomainError::InvariantViolation;
        harness.complete(refused_because(failure, CLIENT, line)?)?;
        assert_eq!(sink.lines().len(), before);
        assert!(harness.sink_gone(1)?, "{line}");
    }
    Ok(())
}

#[tokio::test]
async fn an_answer_for_a_client_that_is_gone_is_dropped() -> TestResult {
    let (mut harness, sink) = edge_with_client("asker")?;
    let before = sink.lines().len();
    harness.drop_transport(1)?;
    for generation in [CLIENT, GONE] {
        let answered = answer(generation, "WHO #room", vec![end_of_who()?])?;
        harness.complete(refused(generation, "PRIVMSG nobody :hello")?)?;
        harness.complete(EdgeCompletion::Answered(answered))?;
    }
    let session = harness.guest(9, "ghost")?;
    harness.session_opened(GONE.get(), 1, session)?;
    assert_eq!(sink.lines().len(), before);
    assert!(harness.sink_gone(1)?);
    assert_eq!(harness.router.connections.len(), 1);
    Ok(())
}

/// A coordinator fills an answer to 65,536 bytes under its own name. Under a longer name the edge's
/// lines need more than one response batch.
#[tokio::test]
async fn an_answer_longer_than_one_response_batch_is_delivered_whole() -> TestResult {
    let (mut harness, sink) = edge_with_client("asker")?;
    let context = harness.fixture.context_mut()?;
    context.use_default_limits_for_test();
    let server_name = format!("{0}.{0}", "s".repeat(63));
    let numbers: Vec<String> = (0..512).map(|number: u32| number.to_string()).collect();
    let lines = numbers.iter().map(|number| {
        let middle = ["ACCT", "CONTACT", number];
        WireMessage::new(&server_name, "NOTE", &middle, Some("Contact"))
    });
    let answered = answer(CLIENT, "ACCT SETTINGS", lines.collect::<Result<_, _>>()?)?;
    let before = sink.lines().len();
    harness.complete(EdgeCompletion::Answered(answered))?;
    assert!(!harness.sink_gone(1)?);
    let lines = sink.lines();
    let answer = lines.get(before..).ok_or("no answer")?;
    let bytes: usize = answer.iter().map(|line| line.len() + 2).sum();
    assert!(bytes > 65_536, "the answer has only {bytes} bytes");
    let delivered = answer.iter().filter_map(|line| line.split(' ').nth(4));
    assert!(delivered.eq(numbers.iter().map(String::as_str)));
    Ok(())
}

/// The link is down, so there is nobody to ask for the rest.
#[tokio::test]
async fn an_answer_whose_rest_cannot_be_asked_for_ends_with_the_reason() -> TestResult {
    let topic = numeric_reply(NODE, 331, "asker", &["#room"], Some("No topic is set"))?;
    let asker = ["#room", "user", "host", NODE, "asker", "H"];
    let row = numeric_reply(NODE, 352, "asker", &asker, Some("0 Real"))?;
    let names = answer(CLIENT, "JOIN #room", vec![topic])?;
    let people = EdgeCompletion::PartAnswered {
        answer: answer(CLIENT, "WHO #room", vec![row])?,
        next: [4; 32],
    };
    for (unfinished, code, command) in [
        (EdgeCompletion::Answered(names), " 331 ", "JOIN"),
        (people, " 352 ", "WHO"),
    ] {
        let (mut harness, sink) = edge_with_client("asker")?;
        let before = sink.lines().len();
        harness.complete(unfinished)?;
        let lines = sink.lines();
        let [first, last] = lines.get(before..).unwrap_or_default() else {
            return Err(format!("two lines: {lines:?}").into());
        };
        assert!(first.contains(code), "{first}");
        let unknown = "The outcome of the command is not known";
        assert_eq!(*last, format!(":{NODE} NOTICE asker :{command}: {unknown}"));
        assert!(!harness.sink_gone(1)?);
        assert!(harness.state(1)?.long_answer.is_none());
    }
    Ok(())
}

/// The client has joined and reads slowly. Meanwhile the coordinator refuses to list the members.
#[tokio::test]
async fn an_answer_ends_with_the_reason_if_the_coordinator_has_no_room_for_the_rest() -> TestResult
{
    let (mut harness, sink) = edge_with_client("asker")?;
    let topic = numeric_reply(NODE, 331, "asker", &["#room"], Some("No topic is set"))?;
    let joined = answer(CLIENT, "JOIN #room", vec![topic])?;
    sink.set_congested(true);
    harness.complete(EdgeCompletion::Answered(joined))?;
    assert!(harness.state(1)?.long_answer.is_some());
    harness.complete(refused(CLIENT, "JOIN #room")?)?;
    let last = sink.lines().pop();
    let missing = ":server.example 263 asker JOIN :Query snapshot expired";
    assert_eq!(last.as_deref(), Some(missing));
    assert!(harness.state(1)?.long_answer.is_none());
    assert!(!harness.sink_gone(1)?);
    Ok(())
}

/// The edge has no session for this client. It cannot ask for the rest, and something is wrong.
#[tokio::test]
async fn a_client_loses_its_connection_when_the_edge_fails_at_the_rest_of_an_answer() -> TestResult
{
    let (mut harness, sink) = edge_with_client("asker")?;
    let (handle, _queue) = link_queue(1 << 20);
    let link = LinkSession {
        link: LinkId::new(1),
        peer: ServerId::from_bytes([2; 16]),
        peer_incarnation: ServerIncarnation::from_bytes([3; 16]),
        peer_recovery_epoch: RecoveryEpoch::from_bytes([4; 16]),
    };
    let edge = harness.router.edge.as_mut().ok_or("not an edge")?;
    edge.go_up_for_test(link, handle);
    let before = sink.lines().len();
    let part = EdgeCompletion::PartAnswered {
        answer: answer(CLIENT, "WHO #room", vec![end_of_who()?])?,
        next: [4; 32],
    };
    harness.complete(part)?;
    assert_eq!(sink.lines().len(), before + 1, "{:?}", sink.lines());
    assert!(harness.sink_gone(1)?);
    Ok(())
}

/// Only the names of channels that the client has joined follow the answer to its JOIN.
#[tokio::test]
async fn a_join_that_enters_no_channel_is_only_refused() -> TestResult {
    let (mut harness, sink) = edge_with_client("joiner")?;
    let text = Some("Cannot join channel (+i)");
    let refusal = numeric_reply(NODE, 473, "joiner", &["#closed"], text)?;
    for lines in [vec![refusal], Vec::new()] {
        let before = sink.lines().len();
        let count = lines.len();
        let answered = answer(CLIENT, "JOIN #closed", lines)?;
        harness.complete(EdgeCompletion::Answered(answered))?;
        assert_eq!(sink.lines().len(), before + count, "{:?}", sink.lines());
        assert!(harness.state(1)?.long_answer.is_none());
    }
    assert!(!harness.sink_gone(1)?);
    Ok(())
}

/// Neither the lines nor the time say whether a channel is hidden or not there.
#[tokio::test]
async fn an_answer_that_hides_a_channel_waits_for_the_floor() -> TestResult {
    let (mut harness, sink) = edge_with_client("asker")?;
    let hidden = numeric_reply(NODE, 403, "asker", &["#secret"], Some("No such channel"))?;
    let before = sink.lines().len();
    let answered = answer(CLIENT, "TOPIC #secret", vec![hidden])?;
    harness.complete(EdgeCompletion::Answered(answered))?;
    assert_eq!(sink.lines().len(), before, "{:?}", sink.lines());
    assert!(harness.fixture.context_mut()?.secret_floor_pending(CLIENT));
    Ok(())
}

/// A command whose answer has no line is acknowledged only under a label.
#[tokio::test]
async fn an_empty_answer_is_seen_only_under_a_label() -> TestResult {
    let (mut harness, sink) = edge_with_client("quiet")?;
    for (capabilities, expected) in [
        ("message-tags", None),
        (
            "batch labeled-response",
            Some("@label=one :server.example ACK"),
        ),
    ] {
        harness.line(1, &format!("CAP REQ :{capabilities}"))?;
        let before = sink.lines().len();
        let answered = EdgeAnswer {
            generation: CLIENT,
            message: harness.forwarded(1, "@label=one PART #room")?,
            lines: Vec::new(),
            backing: Vec::new(),
        };
        harness.complete(EdgeCompletion::Answered(answered))?;
        let lines = sink.lines();
        let heard = lines.get(before..).unwrap_or_default();
        assert_eq!(heard, Vec::from_iter(expected), "{capabilities}");
    }
    Ok(())
}
