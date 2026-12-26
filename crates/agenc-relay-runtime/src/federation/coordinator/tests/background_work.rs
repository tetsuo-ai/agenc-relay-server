#![forbid(unsafe_code)]

//! The coordinator's own work goes to the storage one thing after the other, in a fixed order, and
//! everybody else has a turn in between.

use super::declared_together::linked;
use super::retention::{DAY, come_and_go};
use super::stepped_relay::SteppedRelay;
use super::*;
use crate::accounts::LoginReply;

const PEER: ServerId = ServerId::from_bytes([50; 16]);
const INCARNATION: ServerIncarnation = ServerIncarnation::from_bytes([51; 16]);

fn dirty(coordinator: &mut FederationCoordinator) -> TestResult {
    coordinator.peers.get_mut(&PEER).ok_or("peer")?.outbox.dirty = true;
    Ok(())
}

#[tokio::test]
async fn the_fence_of_an_edge_is_staged_before_any_other_background_row() -> TestResult {
    let mut fixture = StateCoreFixture::with_federation_coordinator(
        varied_entropy(),
        vec![peer_identity(PEER, "edge.example")],
    )?;
    let context = fixture.context_mut()?;
    let mut coordinator = standalone_coordinator(PEER);
    dirty(&mut coordinator)?;
    coordinator
        .peers
        .get_mut(&PEER)
        .ok_or("peer")?
        .fence_pending = true;
    coordinator.continue_background(context);
    assert!(matches!(
        coordinator.pending,
        Some(PendingCommit::EdgeFenced {
            peer: PEER,
            generation: 2,
        })
    ));
    assert!(context.is_storing());
    let state = coordinator.peers.get(&PEER).ok_or("peer")?;
    assert!(state.outbox.dirty, "the outbox row waits for the next slot");
    Ok(())
}

#[tokio::test]
async fn an_edge_that_has_declared_its_origins_is_answered_before_delivery_work() -> TestResult {
    let mut fixture = StateCoreFixture::with_registration_router(varied_entropy())?;
    let context = fixture.context_mut()?;
    let mut coordinator = standalone_coordinator(PEER);
    let (handle, _queue) = link_queue(1 << 20);
    coordinator.inbound(context, established(1, PEER, INCARNATION, handle));
    coordinator.origins.reset(PEER, INCARNATION)?;
    coordinator.continue_background(context);
    assert!(coordinator.pending.is_none(), "the edge still declares");
    coordinator.origins.declarations_ended(PEER, INCARNATION)?;
    coordinator.continue_background(context);
    assert!(matches!(
        coordinator.pending,
        Some(PendingCommit::OriginReady { peer: PEER, link }) if link == LinkId::new(1)
    ));
    assert!(context.is_storing());
    Ok(())
}

#[tokio::test]
async fn background_work_is_idle_when_no_peer_owes_a_row() -> TestResult {
    let mut fixture = StateCoreFixture::with_registration_router(varied_entropy())?;
    let context = fixture.context_mut()?;
    let mut coordinator = standalone_coordinator(PEER);
    coordinator.continue_background(context);
    assert!(coordinator.pending.is_none());
    assert!(!context.is_storing());
    assert!(coordinator.is_settled());
    coordinator.pending = Some(PendingCommit::OutboxRequired { peer: PEER });
    assert!(!coordinator.is_settled());
    coordinator.continue_background(context);
    assert!(matches!(
        coordinator.pending,
        Some(PendingCommit::OutboxRequired { peer: PEER })
    ));
    Ok(())
}

#[tokio::test]
async fn an_edge_ends_after_its_fence_and_after_its_last_session() -> TestResult {
    let mut fixture = StateCoreFixture::with_registration_router(varied_entropy())?;
    let user = host_session(&mut fixture, PEER, "kate").await?;
    let context = fixture.context_mut()?;
    let mut coordinator = standalone_coordinator(PEER);
    let state = coordinator.peers.get_mut(&PEER).ok_or("peer")?;
    state.fence_pending = true;
    coordinator.continue_background(context);
    coordinator.continue_background(context);
    assert!(context.is_storing(), "one batch at a time");
    assert!(matches!(
        coordinator.pending,
        Some(PendingCommit::EdgeFenced { peer: PEER, .. })
    ));
    fixture.commit_staged_batch().await?;
    coordinator.batch_applied(fixture.context_mut()?);
    assert!(matches!(coordinator.pending, Some(PendingCommit::Ended(_))));
    assert_eq!(peer_phase(&coordinator)?, PeerPhase::Expired);
    fixture.commit_staged_batch().await?;
    coordinator.batch_applied(fixture.context_mut()?);
    assert!(fixture.context_mut()?.domain().session(user).is_none());
    assert!(matches!(
        coordinator.pending,
        Some(PendingCommit::EdgeEnded { peer: PEER })
    ));
    assert_eq!(peer_phase(&coordinator)?, PeerPhase::Expired);
    fixture.commit_staged_batch().await?;
    coordinator.batch_applied(fixture.context_mut()?);
    assert!(coordinator.pending.is_none());
    assert_eq!(peer_phase(&coordinator)?, PeerPhase::Clean);
    Ok(())
}

fn peer_phase(coordinator: &FederationCoordinator) -> TestResult<PeerPhase> {
    Ok(coordinator.peers.get(&PEER).ok_or("peer")?.phase)
}

/// Many connections have ended a day ago. The first of two batches deletes their rows, and there
/// are two clients that have asked for nothing yet.
async fn sweeping() -> TestResult<(SteppedRelay, Edge, [Origin; 2])> {
    let (mut relay, mut edge) = SteppedRelay::start()?;
    linked(&mut relay, &mut edge).await?;
    let mut guests = [61, 62].map(Origin::new);
    for guest in &mut guests {
        relay.serve(declare(&mut edge, guest, false)).await?;
    }
    come_and_go(&mut relay, &mut edge, 400).await?;
    while edge.handle.queued_bytes() > 0 {
        edge.next_wire_frame().await?;
    }
    relay.step(DAY).await?;
    relay.coordinator.sweep(relay.core.context_mut()?);
    assert!(is_sweeping(&relay));
    Ok((relay, edge, guests))
}

fn is_sweeping(relay: &SteppedRelay) -> bool {
    matches!(relay.coordinator.pending, Some(PendingCommit::Swept(_)))
}

fn is_answering(relay: &SteppedRelay) -> bool {
    let pending = relay.coordinator.pending.as_ref();
    matches!(pending, Some(PendingCommit::Request { .. }))
}

#[tokio::test]
async fn requests_and_the_batches_of_long_work_take_turns() -> TestResult {
    let (mut relay, mut edge, [mut first, mut second]) = Box::pin(sweeping()).await?;
    request(&mut edge, &mut first, &session_open("first")).await?;
    request(&mut edge, &mut second, &session_open("second")).await?;
    relay.take_in()?;
    for is_turn_of in [is_answering, is_sweeping, is_answering] {
        relay.store().await?;
        assert!(is_turn_of(&relay));
    }
    Ok(())
}

#[tokio::test]
async fn long_work_waits_after_each_batch_while_others_wait() -> TestResult {
    let (mut relay, _edge, _guests) = Box::pin(sweeping()).await?;
    relay.core.context_mut()?.set_others_wait_for_test(true);
    relay.store().await?;
    assert!(relay.coordinator.pending.is_none());
    assert!(relay.coordinator.has_work());
    relay.coordinator.continue_work(relay.core.context_mut()?);
    assert!(is_sweeping(&relay));
    Ok(())
}

/// Otherwise the queue of the coordinator would fill up, or requests would never let long work go
/// on.
#[tokio::test]
async fn the_links_keep_their_messages_until_it_is_their_turn() -> TestResult {
    let (mut relay, mut edge, [mut first, mut second]) = Box::pin(sweeping()).await?;
    relay.core.context_mut()?.set_others_wait_for_test(true);
    relay.store().await?;
    assert!(relay.coordinator.takes_messages());
    request(&mut edge, &mut first, &session_open("first")).await?;
    request(&mut edge, &mut second, &session_open("second")).await?;
    relay.take_in()?;
    assert!(is_answering(&relay));
    relay.store().await?;
    assert!(!relay.coordinator.takes_messages(), "long work comes next");
    relay.coordinator.continue_work(relay.core.context_mut()?);
    assert!(is_sweeping(&relay));
    relay.store().await?;
    assert!(!relay.coordinator.takes_messages(), "a request still waits");
    relay.coordinator.continue_work(relay.core.context_mut()?);
    assert!(is_answering(&relay));
    relay.store().await?;
    assert!(!relay.coordinator.takes_messages(), "long work comes next");
    Ok(())
}

/// Otherwise new connections could hold it up until the longest work is done.
#[tokio::test]
async fn a_request_that_has_waited_comes_before_new_messages() -> TestResult {
    let (mut relay, mut edge, [mut first, mut second]) = Box::pin(sweeping()).await?;
    relay.core.context_mut()?.set_others_wait_for_test(true);
    relay.store().await?;
    request(&mut edge, &mut first, &login_of_nobody()?).await?;
    request(&mut edge, &mut second, &session_open("second")).await?;
    relay.take_in()?;
    assert!(is_sweeping(&relay));
    let (login, _) = relay.coordinator.take_questions().pop().ok_or("login")?;
    let context = relay.core.context_mut()?;
    let refused = LoginReply::Refused(Vec::new());
    relay.coordinator.login_answered(context, login, refused);
    relay.store().await?;
    assert!(!relay.coordinator.takes_messages());
    relay.coordinator.continue_work(relay.core.context_mut()?);
    assert!(is_answering(&relay));
    Ok(())
}
