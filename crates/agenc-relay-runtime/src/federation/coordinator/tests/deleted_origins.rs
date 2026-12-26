//! A deletion names what the coordinator holds of a live origin. The requests before it are still
//! carried out. Of an origin that has ended it changes nothing, and is acknowledged.
#![forbid(unsafe_code)]

use super::ended_edges::with_clients;
use super::history_tests::complete;
use super::result_order::fill;
use super::stepped_relay::SteppedRelay;
use super::*;

/// Runs one session open under `origin`'s generation zero, without the
/// update a registration declares next.
async fn run_one_request(edge: &mut Edge, origin: &mut Origin, nickname: &str) -> TestResult {
    request(edge, origin, &session_open(nickname)).await?;
    let answered = answer(edge, &mut Vec::new()).await?;
    if !matches!(answered.arm, ResultArm::SessionRegistered(_)) {
        return Err("the session open was refused".into());
    }
    origin.sequence += 1;
    Ok(())
}

/// Sends the edge's deletion of `origin` naming `generation` and
/// `next_sequence`, and requires its acknowledgement at that generation.
pub(super) async fn deleted(
    edge: &mut Edge,
    origin: &Origin,
    generation: u64,
    next_sequence: u64,
) -> TestResult {
    send_deletion(edge, origin, generation, next_sequence).await?;
    loop {
        match edge.next_frame().await? {
            FederationFrame::OriginAck {
                origin_id,
                generation: acked,
                object_id: None,
                ..
            } if origin_id == origin.id && acked == generation => return Ok(()),
            FederationFrame::Event { .. } => {}
            other => {
                return Err(format!("expected the deletion's ACK, got {:?}", other.kind()).into());
            }
        }
    }
}

async fn send_deletion(
    edge: &mut Edge,
    origin: &Origin,
    generation: u64,
    next_sequence: u64,
) -> TestResult {
    edge.frame(FederationFrame::OriginDel {
        coordinator_server_id: COORDINATOR,
        server_incarnation: edge.incarnation,
        origin_id: origin.id,
        generation,
        next_operation_sequence: next_sequence,
    })
    .await
}

#[tokio::test]
async fn a_deletion_of_an_ended_origin_is_acknowledged_whatever_it_names() -> TestResult {
    let identity = peer_identity(ServerId::from_bytes([56; 16]), "edge.example");
    run_coordinator(&[identity], |inbox| async move {
        let mut edge = Edge::new(inbox, 56);
        let mut origin = Origin::new(84);
        edge.establish().await?;
        synchronize_ok(&mut edge, &mut [&mut origin]).await?;
        run_one_request(&mut edge, &mut origin, "wren").await?;
        for (generation, next_sequence) in [(0, 1), (0, 1), (1, 0), (0, 0), (7, 7)] {
            deleted(&mut edge, &origin, generation, next_sequence).await?;
        }
        deleted(&mut edge, &Origin::new(86), 0, 0).await?;
        declare(&mut edge, &mut Origin::new(85), false).await?;
        Ok(())
    })
    .await
}

#[tokio::test]
async fn a_deletion_that_names_another_state_of_a_live_origin_closes_the_link() -> TestResult {
    for (seed, generation, next_sequence) in [(57, 1, 1), (58, 0, 0)] {
        let identity = peer_identity(ServerId::from_bytes([seed; 16]), "edge.example");
        run_coordinator(&[identity], |inbox| async move {
            let mut edge = Edge::new(inbox, seed);
            let mut origin = Origin::new(seed.wrapping_add(30));
            edge.establish().await?;
            synchronize_ok(&mut edge, &mut [&mut origin]).await?;
            run_one_request(&mut edge, &mut origin, "yara").await?;
            send_deletion(&mut edge, &origin, generation, next_sequence).await?;
            edge.expect_closed().await
        })
        .await?;
    }
    Ok(())
}

/// Sends two requests of a connection and its deletion. The link has no room for the answer to
/// the first request, so the second one still waits when the deletion arrives.
async fn delete_behind_requests(
    relay: &mut SteppedRelay,
    edge: &mut Edge,
    origin: &mut Origin,
    requests: [FederatedOperation; 2],
) -> TestResult {
    let lines = fill(relay, edge)?;
    for operation in requests {
        request(edge, origin, &operation).await?;
        origin.sequence += 1;
    }
    relay.settle().await?;
    for _ in 0..lines {
        edge.next_wire_frame().await?;
    }
    // Long work has just had its turn.
    relay.coordinator.prefers_traffic = true;
    send_deletion(edge, origin, origin.generation, origin.sequence).await
}

/// A client that has gone before it has a session. Its first nickname is in use, and with the
/// second one it can enter.
async fn with_a_late_session() -> TestResult<(SteppedRelay, Edge, Origin)> {
    let (mut relay, mut edge, _) = Box::pin(with_clients(1)).await?;
    let mut late = Origin::new(90);
    relay.serve(declare(&mut edge, &mut late, false)).await?;
    let requests = ["client-1", "late"].map(session_open);
    delete_behind_requests(&mut relay, &mut edge, &mut late, requests).await?;
    Ok((relay, edge, late))
}

#[tokio::test]
async fn a_session_ends_that_opens_after_its_connection_was_deleted() -> TestResult {
    let (mut relay, mut edge, _) = Box::pin(with_a_late_session()).await?;
    relay.settle().await?;
    let deleted = edge.next_wire_frame().await?;
    assert!(matches!(deleted, FederationFrame::OriginAck { .. }));
    let is_in_use = answer(&mut edge, &mut Vec::new()).await?;
    let bad_state = PublicErrorCode::BADSTATE;
    assert!(matches!(is_in_use.arm, ResultArm::Failed(code) if code == bad_state));
    let opened = answer(&mut edge, &mut Vec::new()).await?;
    let ResultArm::SessionRegistered(registered) = opened.arm else {
        return Err("no session".into());
    };
    assert!(!relay.has_session(registered.user_id)?);
    assert_eq!(relay.coordinator.counters().violations, 0);
    Ok(())
}

/// The relay ends between the deletion and the request that waits, and the edge asks again.
#[tokio::test]
async fn a_request_from_before_a_deletion_comes_too_late_after_a_start() -> TestResult {
    let (mut relay, mut edge, late) = Box::pin(with_a_late_session()).await?;
    relay.take_in()?;
    relay.store().await?;
    relay.core.context_mut()?.discard_pending_for_test();
    relay.restart()?;
    let ends_at = |relay: &SteppedRelay| {
        let mut held = relay.coordinator.held_origins.iter();
        let late = held.find(|(key, _)| key.origin_id == late.id);
        late.and_then(|(_, held)| held.expires_at)
    };
    let end = ends_at(&relay);
    assert!(end.is_some());
    relay.wait(100);
    let mut again = Origin {
        sequence: 1,
        ..late
    };
    let asked_again = async {
        edge.establish().await?;
        edge.buffered_events.clear();
        synchronize_ok(&mut edge, &mut []).await?;
        complete(&mut edge, &mut again, &session_open("late")).await
    };
    let answer = relay.serve(asked_again).await?;
    let expired = PublicErrorCode::ORIGINEXPIRED;
    assert!(matches!(answer.arm, ResultArm::Failed(code) if code == expired));
    assert_eq!(ends_at(&relay), end, "its day has begun with the deletion");
    assert_eq!(relay.coordinator.counters().violations, 0);
    Ok(())
}

#[tokio::test]
async fn requests_that_wait_are_answered_although_their_connection_is_deleted() -> TestResult {
    let (mut relay, mut edge, mut origins) = Box::pin(with_clients(1)).await?;
    let origin = &mut origins[0];
    let (session, _) = origin.session.ok_or("session")?;
    let requests = ["First", "Second"].map(|name| said(session, &format!("SETNAME :{name}")));
    delete_behind_requests(&mut relay, &mut edge, origin, requests).await?;
    relay.settle().await?;
    assert_eq!(relay.coordinator.counters().violations, 0);
    let answered = async {
        let deleted = edge.next_wire_frame().await?;
        assert!(matches!(deleted, FederationFrame::OriginAck { .. }));
        for sequence in 0..origin.sequence {
            let answer = answer(&mut edge, &mut Vec::new()).await?;
            assert_eq!(answer.header.replay_key.operation_sequence, sequence);
        }
        Ok(())
    };
    relay.serve(answered).await
}

/// The result that says which session was opened over the connection can be gone by then.
#[tokio::test]
async fn a_session_ends_even_if_only_the_deletion_of_its_connection_was_stored() -> TestResult {
    for has_asked_more in [false, true] {
        let (mut relay, mut edge, mut origins) = Box::pin(with_clients(1)).await?;
        let origin = &mut origins[0];
        let (session, user) = origin.session.ok_or("session")?;
        if has_asked_more {
            let more = said(session, "SETNAME :Somebody");
            relay.serve(complete(&mut edge, origin, &more)).await?;
        }
        send_deletion(&mut edge, origin, origin.generation, origin.sequence).await?;
        relay.take_in()?;
        relay.store().await?;
        relay.refuse_batch()?;
        relay.restart()?;
        assert!(relay.has_session(user)?);
        let again = async {
            edge.establish().await?;
            edge.buffered_events.clear();
            synchronize_ok(&mut edge, &mut []).await
        };
        relay.serve(again).await?;
        assert!(!relay.has_session(user)?);
    }
    Ok(())
}
