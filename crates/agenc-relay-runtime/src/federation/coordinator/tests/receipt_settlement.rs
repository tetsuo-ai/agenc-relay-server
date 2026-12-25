#![forbid(unsafe_code)]

//! What a committed or refused batch publishes.

use agenc_relay_domain::federation::{OriginEntry, OriginPrincipal, OriginStatus};
use agenc_relay_types::OriginId;

use super::*;

const PEER: ServerId = ServerId::from_bytes([50; 16]);
const STRANGER: ServerId = ServerId::from_bytes([99; 16]);
const INCARNATION: ServerIncarnation = ServerIncarnation::from_bytes([51; 16]);

fn live(coordinator: &FederationCoordinator) -> TestResult<bool> {
    Ok(coordinator.peers.get(&PEER).ok_or("peer")?.live.is_some())
}

fn linked(
    context: &mut StateCoreContext,
) -> (FederationCoordinator, crate::federation::link::LinkQueue) {
    let mut coordinator = standalone_coordinator(PEER);
    let (handle, queue) = link_queue(1 << 20);
    coordinator.inbound(context, established(1, PEER, INCARNATION, handle));
    (coordinator, queue)
}

/// Declares the origin `staged_request` names, expecting its sequence next.
fn declare_staged_origin(coordinator: &mut FederationCoordinator) -> OriginKey {
    let key = OriginKey {
        home_server_id: PEER,
        server_incarnation: INCARNATION,
        origin_id: OriginId::from_bytes([77; 16]),
    };
    coordinator.origins.restore_origin(
        key,
        OriginEntry {
            generation: 1,
            next_sequence: 3,
            object_id: [1; 32],
            principal: OriginPrincipal::UNREGISTERED,
            status: OriginStatus::Live,
            deleted_after: None,
        },
    );
    key
}

#[tokio::test]
async fn a_committed_request_for_an_undeclared_origin_fails_its_link() -> TestResult {
    let mut fixture = StateCoreFixture::with_registration_router(varied_entropy())?;
    let context = fixture.context_mut()?;
    let (mut coordinator, _queue) = linked(context);
    coordinator.settle(context, staged_request(PEER, INCARNATION));
    assert_eq!(coordinator.counters().violations, 1);
    assert_eq!(coordinator.counters().requests_committed, 0);
    assert!(coordinator.retained.is_empty());
    assert!(!live(&coordinator)?);
    Ok(())
}

#[tokio::test]
async fn a_stored_request_counts_and_its_connection_has_the_session_that_it_opened() -> TestResult {
    let mut fixture = StateCoreFixture::with_registration_router(varied_entropy())?;
    let context = fixture.context_mut()?;
    let (mut coordinator, _queue) = linked(context);
    let key = declare_staged_origin(&mut coordinator);
    let user = UserId::from_bytes([80; 16]);
    let mut staged = staged_request(PEER, INCARNATION);
    if let PendingCommit::Request { opened, result, .. } = &mut staged {
        *opened = Some(user);
        *result = vec![1; 100];
    }
    coordinator.settle(context, staged);
    assert_eq!(coordinator.counters().violations, 0);
    assert_eq!(coordinator.counters().requests_committed, 1);
    assert_eq!(coordinator.retained.len(), 1);
    let entry = coordinator.origins.origin(&key).ok_or("origin")?;
    assert_eq!(entry.next_sequence, 4);
    let held = coordinator.held_origins.get(&key).ok_or("connection")?;
    assert_eq!(held.session, Some(user));
    Ok(())
}

#[tokio::test]
async fn a_receipt_of_another_kind_settles_no_request() -> TestResult {
    let mut fixture = StateCoreFixture::with_registration_router(varied_entropy())?;
    let context = fixture.context_mut()?;
    let (mut coordinator, _queue) = linked(context);
    let another = || PendingCommit::OldRows { edge: PEER };
    coordinator.settle_request(context, another());
    coordinator.reject_request_batch(context, another());
    assert_eq!(coordinator.counters(), CoordinatorCounters::default());
    assert!(live(&coordinator)?);
    assert!(coordinator.retained.is_empty());
    Ok(())
}

#[tokio::test]
async fn receipts_naming_an_unconfigured_peer_change_nothing() -> TestResult {
    let mut fixture = StateCoreFixture::with_registration_router(varied_entropy())?;
    let context = fixture.context_mut()?;
    let (mut coordinator, _queue) = linked(context);
    let state = coordinator.peers.get_mut(&PEER).ok_or("peer")?;
    state.phase = PeerPhase::Expired;
    state.outbox.dirty = true;
    for pending in [
        PendingCommit::EdgeEnded { peer: STRANGER },
        PendingCommit::OutboxRequired { peer: STRANGER },
    ] {
        coordinator.settle(context, pending);
    }
    outbox::sync_budget(&coordinator, context, STRANGER);
    let state = coordinator.peers.get(&PEER).ok_or("peer")?;
    assert_eq!(state.phase, PeerPhase::Expired);
    assert!(state.outbox.dirty);
    assert_eq!(state.outbox.cursor, None);
    Ok(())
}

#[tokio::test]
async fn an_edge_that_has_ended_is_clean() -> TestResult {
    let mut fixture = StateCoreFixture::with_registration_router(varied_entropy())?;
    let context = fixture.context_mut()?;
    let mut coordinator = standalone_coordinator(PEER);
    let state = coordinator.peers.get_mut(&PEER).ok_or("peer")?;
    state.phase = PeerPhase::Expired;
    coordinator.settle(context, PendingCommit::EdgeEnded { peer: PEER });
    let state = coordinator.peers.get(&PEER).ok_or("peer")?;
    assert_eq!(state.phase, PeerPhase::Clean);
    Ok(())
}

#[tokio::test]
async fn origin_ready_is_published_only_for_a_known_incarnation() -> TestResult {
    let mut fixture = StateCoreFixture::with_registration_router(varied_entropy())?;
    let context = fixture.context_mut()?;
    let (mut coordinator, mut queue) = linked(context);
    coordinator.publish_origin_ready(context, PEER, LinkId::new(1));
    let quiet = tokio::time::timeout(std::time::Duration::from_millis(50), queue.recv()).await;
    assert!(quiet.is_err(), "no incarnation was ever accepted");
    coordinator.peers.get_mut(&PEER).ok_or("peer")?.incarnation = Some(INCARNATION);
    coordinator.publish_origin_ready(context, PEER, LinkId::new(1));
    let line = tokio::time::timeout(std::time::Duration::from_secs(5), queue.recv())
        .await?
        .ok_or("ready line")?;
    let expected = FederationFrame::OriginReady {
        edge_server_id: PEER,
        server_incarnation: INCARNATION,
    }
    .render(COORDINATOR_NAME)?;
    assert_eq!(line.as_str(), expected.as_str());
    Ok(())
}

#[tokio::test]
async fn a_refused_origin_batch_for_a_superseded_link_spares_the_new_link() -> TestResult {
    let mut fixture = StateCoreFixture::with_registration_router(varied_entropy())?;
    let context = fixture.context_mut()?;
    let (mut coordinator, _queue) = linked(context);
    coordinator.pending = Some(PendingCommit::OriginReady {
        peer: PEER,
        link: LinkId::new(9),
    });
    coordinator.batch_rejected(context);
    assert!(coordinator.pending.is_none());
    assert_eq!(coordinator.counters().violations, 0);
    assert!(live(&coordinator)?);
    Ok(())
}
