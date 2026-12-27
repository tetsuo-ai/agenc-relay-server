#![forbid(unsafe_code)]

//! A client sees what the link brings in the order in which it came. A result waits for the
//! events ahead of it, and an event for the answer that comes before it.

use agenc_relay_domain::federation::SessionHideKind;
use agenc_relay_types::{FederationOpcode, PublicErrorCode};

use super::super::request_refusals::{CONNECTION, command, command_of};
use super::*;
use crate::federation::edge::link_loss::answer_waiting;

const BUSY: ResultArm = ResultArm::Failed(PublicErrorCode::SERVERBUSY);
const OTHER: ConnectionGeneration = ConnectionGeneration::new(2);

/// The recipient has asked who is in a channel. No event belongs to the answer.
fn asked() -> TestResult<(PrefixFixture, RequestId)> {
    let mut fixture = PrefixFixture::new()?;
    fixture.connect()?;
    let context = fixture.core.context_mut()?;
    assert_eq!(command(&mut fixture.edge, context, "WHO #room")?, Ok(()));
    let request = *fixture.edge.pending.keys().next().ok_or("request")?;
    Ok((fixture, request))
}

/// The same with a client whom the events do not concern.
fn asked_by_another() -> TestResult<(PrefixFixture, RequestId)> {
    let mut fixture = PrefixFixture::new()?;
    let context = fixture.core.context_mut()?;
    let client = seed_session(context, 2, "asker", None)?;
    bind_live_session(
        context,
        OTHER.get(),
        client,
        CapabilityState::default(),
        true,
    )?;
    fixture.edge.connection_opened(context, OTHER);
    let origin = fixture.edge.origins.get_mut(&OTHER).ok_or("origin")?;
    origin.session = Some((client.session_id, client.user_id));
    let sent = command_of(&mut fixture.edge, context, OTHER, "WHO #room")?;
    assert_eq!(sent, Ok(()));
    let request = *fixture.edge.pending.keys().next().ok_or("request")?;
    Ok((fixture, request))
}

fn assert_refusal(completions: &[EdgeCompletion], asker: ConnectionGeneration) {
    assert!(matches!(
        completions,
        [
            EdgeCompletion::Refused { generation: refused, .. },
            EdgeCompletion::Ready { generation: ready },
        ] if [refused, ready] == [&asker; 2]
    ));
}

#[tokio::test]
async fn a_result_is_taken_at_once_when_nothing_is_ahead_of_it() -> TestResult {
    let (mut fixture, request) = asked()?;
    assert_refusal(&fixture.receive_result(request, &BUSY)?, CONNECTION);
    assert!(!fixture.edge.has_work());
    assert_eq!(fixture.edge.pending.len(), 0);
    Ok(())
}

#[tokio::test]
async fn a_result_waits_for_the_events_ahead_of_it() -> TestResult {
    // The batch with the event is open already in one case.
    for is_open in [false, true] {
        let (mut fixture, request) = asked()?;
        fixture.receive(0)?;
        if is_open {
            fixture.take_up()?;
        }
        assert!(fixture.receive_result(request, &BUSY)?.is_empty());
        fixture.receive(1)?;
        fixture.take_up()?;
        fixture.core.commit_staged_batch().await?;
        fixture.settle_edge()?;
        assert_outputs(&fixture.sink, 1);
        assert!(fixture.edge.pending.contains_key(&request));

        let answers = fixture.edge.continue_work(fixture.core.context_mut()?);
        assert_refusal(&answers, CONNECTION);
        assert_outputs(&fixture.sink, 1);
        fixture.core.commit_staged_batch().await?;
        fixture.settle_edge()?;
        assert_outputs(&fixture.sink, 2);
        assert!(!fixture.edge.has_work());
    }
    Ok(())
}

#[tokio::test]
async fn what_waits_is_lost_with_its_link() -> TestResult {
    let (mut fixture, request) = asked()?;
    fixture.receive(0)?;
    assert!(fixture.receive_result(request, &BUSY)?.is_empty());
    let link = fixture.edge.link().ok_or("link")?;
    fixture.edge.link_closed(link);
    assert!(!fixture.edge.has_work());
    assert!(
        fixture.edge.pending.contains_key(&request),
        "the request is sent again over the next link"
    );
    Ok(())
}

/// The events ahead of it can be lost. The coordinator gives it again over the next link.
#[tokio::test]
async fn a_result_that_comes_after_the_end_of_its_link_is_left_alone() -> TestResult {
    let (mut fixture, request) = asked()?;
    let result = result_of(&fixture.edge, request, &BUSY)?;
    let late = FederationInbound {
        link: fixture.edge.link().ok_or("link")?,
        peer: COORDINATOR,
        event: LinkEvent::Object {
            carrier: ObjectCarrier::Result(result.descriptor),
            object: result.object,
        },
        charge: None,
    };
    fixture.receive(0)?;
    fixture.edge.fail_link(Violation::Phase);
    let completions = fixture.edge.take_in(fixture.core.context_mut()?, late);
    assert!(completions.is_empty());
    assert!(fixture.edge.pending.contains_key(&request));
    Ok(())
}

/// How many events the open batch has.
fn batched(edge: &EdgeFederation) -> TestResult<u64> {
    let first = edge.cursor.map_or(0, |(stored, _)| stored + 1);
    match &edge.commit {
        Some(PendingCommit::OrdinaryBatch(pending)) => Ok(pending.cursor.0 + 1 - first),
        _ => Err("the events share a batch".into()),
    }
}

/// The recipient writes to itself. Without a label there is nothing left to say when the message
/// is done.
#[tokio::test]
async fn a_batch_ends_only_before_an_event_that_follows_an_answer() -> TestResult {
    let end_of_who = numeric(315, &["#room"], "End of /WHO list")?;
    for (line, replies, stored) in [
        ("PRIVMSG recipient :one", vec![], 3),
        ("@label=m PRIVMSG recipient :one", vec![], 2),
        ("WHO #room", vec![end_of_who], 2),
    ] {
        let mut fixture = PrefixFixture::new()?;
        let session_id = fixture.connect()?;
        let request = fixture.ask(&said(session_id, line), command_in(line)?)?;
        fixture.receive(0)?;
        fixture.receive(1)?;
        let id = request.request_id;
        let result = result_with(&fixture.edge, id, &ResultArm::Answered, &replies)?;
        assert!(fixture.receive_read_result(result)?.is_empty());
        fixture.receive(2)?;
        fixture.take_up()?;
        assert_eq!(batched(&fixture.edge)?, stored, "{line}");
    }
    Ok(())
}

/// Nobody but the answered client hears of this event.
#[tokio::test]
async fn a_batch_ends_before_the_end_of_a_session_that_it_answers() -> TestResult {
    let (mut fixture, request) = asked()?;
    fixture.receive(0)?;
    fixture.receive(1)?;
    assert!(fixture.receive_result(request, &BUSY)?.is_empty());
    let source = source(fixture.recipient, "recipient", 1)?;
    let end = ProjectedEvent::SessionHidden {
        source,
        last_revision: Revision::new(1),
        kind: SessionHideKind::OperatorRemoved,
        channels: Vec::new(),
        reason: "removed by operator".to_owned(),
    };
    fixture.receive_event(2, 12, &end)?;
    fixture.take_up()?;
    assert_eq!(batched(&fixture.edge)?, 2);
    Ok(())
}

/// Only the answer says whose connection the new session has. What the batch showed it before
/// that would be lost.
#[tokio::test]
async fn a_batch_ends_before_what_a_new_session_is_shown() -> TestResult {
    let (mut fixture, request) = asked()?;
    let connection = CONNECTION;
    let origin = fixture.edge.origins.get_mut(&connection);
    let session = origin.and_then(|origin| origin.session.take());
    let (session_id, user_id) = session.ok_or("session")?;
    let pending = fixture.edge.pending.get_mut(&request).ok_or("request")?;
    pending.header.opcode = FederationOpcode::SessionOpen;
    pending.kind = request::PendingKind::SessionOpen {
        event_generation: 1,
    };
    fixture.receive(0)?;
    fixture.receive(1)?;
    let registered = ResultArm::SessionRegistered(SessionRegistered {
        session_id,
        user_id,
        account: None,
    });
    assert!(fixture.receive_result(request, &registered)?.is_empty());
    fixture.receive(2)?;
    fixture.take_up()?;
    assert_eq!(batched(&fixture.edge)?, 2);
    Ok(())
}

#[tokio::test]
async fn a_batch_takes_the_answers_of_other_clients_along() -> TestResult {
    let (mut fixture, request) = asked_by_another()?;
    fixture.receive(0)?;
    assert!(fixture.receive_result(request, &BUSY)?.is_empty());
    fixture.receive(1)?;
    fixture.take_up()?;
    assert!(!fixture.edge.has_work(), "nothing is left");
    fixture.core.commit_staged_batch().await?;
    let answers = fixture.edge.batch_applied(fixture.core.context_mut()?);
    assert_refusal(&answers, OTHER);
    assert_outputs(&fixture.sink, 2);
    assert_eq!(fixture.edge.pending.len(), 0);
    Ok(())
}

/// The coordinator carries out the request only once, and says the same again.
#[tokio::test]
async fn an_answer_goes_with_the_batch_that_cannot_be_stored() -> TestResult {
    let (mut fixture, request) = asked_by_another()?;
    fixture.receive(0)?;
    assert!(fixture.receive_result(request, &BUSY)?.is_empty());
    fixture.receive(1)?;
    fixture.take_up()?;
    let full = agenc_relay_storage::StorageError::LimitExceeded;
    let state = fixture.core.state_mut()?;
    state.reject_fixture_batch_before_submission(full)?;
    fixture.edge.batch_rejected();
    assert!(!fixture.edge.has_work());
    assert!(fixture.edge.pending.contains_key(&request));
    assert_outputs(&fixture.sink, 0);
    Ok(())
}

/// The end of the session is stored, and no other event says it again.
#[tokio::test]
async fn a_client_hears_that_its_session_has_ended_behind_a_result_that_does_not_fit() -> TestResult
{
    let (mut fixture, request) = asked_by_another()?;
    let pending = fixture.edge.pending.get_mut(&request).ok_or("request")?;
    let kind = std::mem::replace(&mut pending.kind, request::PendingKind::Unattended);
    let request::PendingKind::Command { message } = kind else {
        return Err("a command".into());
    };
    pending.kind = request::PendingKind::History { message };
    fixture.receive(0)?;
    let line = numeric(315, &["#room"], "End of /WHO list")?;
    let page = ResultArm::ReplyPage {
        snapshot_token: [5; 32],
        page_sequence: 0,
        next_cursor: None,
    };
    let result = result_with(&fixture.edge, request, &page, &[line])?;
    assert!(fixture.receive_read_result(result)?.is_empty());
    let source = source(fixture.recipient, "recipient", 1)?;
    let end = ProjectedEvent::SessionHidden {
        source,
        last_revision: Revision::new(1),
        kind: SessionHideKind::OperatorRemoved,
        channels: Vec::new(),
        reason: "removed by operator".to_owned(),
    };
    fixture.receive_event(1, 12, &end)?;
    fixture.take_up()?;
    fixture.core.commit_staged_batch().await?;
    let told = fixture.edge.batch_applied(fixture.core.context_mut()?);
    fixture.assert_link_failed()?;
    assert!(matches!(
        told.as_slice(),
        [EdgeCompletion::SessionEnded {
            generation: CONNECTION,
            ..
        }]
    ));
    Ok(())
}

/// The next link repeats only the requests whose results have not arrived.
#[tokio::test]
async fn an_answer_that_a_batch_has_taken_along_outlives_its_link() -> TestResult {
    let (mut fixture, request) = asked_by_another()?;
    fixture.receive(0)?;
    assert!(fixture.receive_result(request, &BUSY)?.is_empty());
    fixture.receive(1)?;
    fixture.take_up()?;
    let link = fixture.edge.link().ok_or("link")?;
    fixture.edge.link_closed(link);
    let told = answer_waiting(&mut fixture.edge);
    assert!(matches!(
        told.first(),
        Some(EdgeCompletion::Unanswered { .. })
    ));
    fixture.core.commit_staged_batch().await?;
    let answers = fixture.edge.batch_applied(fixture.core.context_mut()?);
    assert!(answers.iter().all(is_ready), "the client has its answer");
    assert_eq!(fixture.edge.pending.len(), 0);
    Ok(())
}

/// Whether a result continues a read of the history is only known when its turn has come.
#[tokio::test]
async fn a_result_that_does_not_fit_ends_the_link_after_its_batch() -> TestResult {
    let (mut fixture, request) = asked_by_another()?;
    let pending = fixture.edge.pending.get_mut(&request).ok_or("request")?;
    let kind = std::mem::replace(&mut pending.kind, request::PendingKind::Unattended);
    let request::PendingKind::Command { message } = kind else {
        return Err("a command".into());
    };
    pending.kind = request::PendingKind::History { message };
    fixture.receive(0)?;
    let page = ResultArm::ReplyPage {
        snapshot_token: [5; 32],
        page_sequence: 0,
        next_cursor: None,
    };
    let line = numeric(315, &["#room"], "End of /WHO list")?;
    let result = result_with(&fixture.edge, request, &page, &[line])?;
    assert!(fixture.receive_read_result(result)?.is_empty());
    fixture.receive(1)?;
    fixture.take_up()?;
    assert!(fixture.edge.live.is_some());
    fixture.core.commit_staged_batch().await?;
    let context = fixture.core.context_mut()?;
    assert!(fixture.edge.batch_applied(context).is_empty());
    fixture.assert_link_failed()?;
    assert_outputs(&fixture.sink, 2);
    Ok(())
}

/// The events before it are stored, and the copy is as good as before.
#[tokio::test]
async fn a_result_of_another_request_ends_the_link_when_its_turn_comes() -> TestResult {
    // Another event behind it makes it a part of a batch.
    for is_between in [false, true] {
        let (mut fixture, request) = asked_by_another()?;
        fixture.edge.installed = Some(COORDINATOR_DATABASE);
        fixture.receive(0)?;
        assert!(fixture.receive_result(request, &BUSY)?.is_empty());
        let pending = fixture.edge.pending.get_mut(&request).ok_or("request")?;
        pending.bytes.push(0);
        if is_between {
            fixture.receive(1)?;
        }
        fixture.store().await?;
        assert_outputs(&fixture.sink, 1);
        fixture.take_up()?;
        fixture.assert_link_failed()?;
        assert_outputs(&fixture.sink, 1);
        assert_eq!(fixture.edge.installed, Some(COORDINATOR_DATABASE));
        assert!(fixture.edge.pending.contains_key(&request));
    }
    Ok(())
}
