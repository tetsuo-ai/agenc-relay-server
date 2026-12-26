//! A coordinator whose database is as large as its limits allow. It stores no more, but its edges
//! keep their links, and what ends goes.
#![forbid(unsafe_code)]

use super::ended_edges::{HALF_THE_GRACE, is_linked, stay_away, with_clients};
use super::full_edges::is_busy;
use super::history_tests::complete;
use super::stepped_relay::SteppedRelay;
use super::*;

/// A coordinator without room, and an edge with three clients.
async fn full() -> TestResult<(SteppedRelay, Edge, Vec<Origin>)> {
    let (mut relay, edge, origins) = Box::pin(with_clients(3)).await?;
    relay.core.state_mut()?.fill_fixture_database();
    Ok((relay, edge, origins))
}

fn session(origin: &Origin) -> TestResult<(SessionId, UserId)> {
    Ok(origin.session.ok_or("session")?)
}

#[tokio::test]
async fn a_client_of_an_edge_can_ask_and_leave_without_room() -> TestResult {
    let (mut relay, mut edge, mut origins) = full().await?;
    let (session_id, user) = session(&origins[0])?;
    let end = FederatedOperation::SessionClose {
        session_id,
        reason: "enough".to_owned(),
    };
    let asked = async {
        let question = said(session_id, "WHOIS client-1");
        let answer = complete(&mut edge, &mut origins[0], &question).await?;
        assert_eq!(answer.header.result_kind, FederationResultKind::Answered);
        let ended = complete(&mut edge, &mut origins[0], &end).await?;
        assert_eq!(ended.header.result_kind, FederationResultKind::Answered);
        Ok(())
    };
    relay.serve(asked).await?;
    assert!(!relay.has_session(user)?);
    Ok(())
}

#[tokio::test]
async fn an_edge_that_stays_away_ends_without_room() -> TestResult {
    let (mut relay, edge, origins) = full().await?;
    stay_away(&mut relay, &edge).await?;
    relay.step(HALF_THE_GRACE).await?;
    for origin in &origins {
        let (_, user) = session(origin)?;
        assert!(!relay.has_session(user)?);
    }
    Ok(())
}

#[tokio::test]
async fn an_edge_learns_that_there_is_no_room_for_a_newcomer() -> TestResult {
    let (mut relay, mut edge, mut origins) = full().await?;
    let mut newcomer = Origin::new(90);
    let (session_id, _) = session(&origins[0])?;
    let asked = async {
        declare(&mut edge, &mut newcomer, false).await?;
        let refused = complete(&mut edge, &mut newcomer, &session_open("newcomer")).await?;
        assert!(is_busy(&refused));
        // The next requests of the newcomer and of others go over the same link.
        let refused = complete(&mut edge, &mut newcomer, &session_open("again")).await?;
        assert!(is_busy(&refused));
        let question = said(session_id, "WHOIS client-1");
        let answer = complete(&mut edge, &mut origins[0], &question).await?;
        assert_eq!(answer.header.result_kind, FederationResultKind::Answered);
        Ok(())
    };
    relay.serve(asked).await?;
    assert!(is_linked(&relay, &edge)?);
    Ok(())
}

/// A coordinator with an edge, whose request to change something is being stored.
async fn asked() -> TestResult<(SteppedRelay, Edge)> {
    let (mut relay, mut edge, mut origins) = Box::pin(with_clients(1)).await?;
    let (session_id, _) = session(&origins[0])?;
    let command = said(session_id, "NICK other");
    request(&mut edge, &mut origins[0], &command).await?;
    relay.take_in()?;
    Ok((relay, edge))
}

#[tokio::test]
async fn a_request_whose_refusal_cannot_be_stored_ends_the_link() -> TestResult {
    let (mut relay, edge) = asked().await?;
    // First the command, and then the answer that it is refused.
    for keeps_link in [true, false] {
        relay.refuse_batch()?;
        assert_eq!(is_linked(&relay, &edge)?, keeps_link);
    }
    Ok(())
}

/// It stores no answers any more, so the edge has to ask again after the next start. Nobody has
/// done anything wrong.
#[tokio::test]
async fn a_refused_request_ends_the_link_while_the_coordinator_stops() -> TestResult {
    let (mut relay, edge) = asked().await?;
    relay.core.context_mut()?.quiesce_for_test();
    relay.refuse_batch()?;
    assert!(!is_linked(&relay, &edge)?);
    assert_eq!(edge.queue.ended().await, LinkCloseReason::Cancelled);
    assert_eq!(relay.coordinator.counters().violations, 0);
    Ok(())
}
