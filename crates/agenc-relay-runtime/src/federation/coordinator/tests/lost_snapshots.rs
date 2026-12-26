//! The edge has stored a snapshot, but the coordinator does not know that or cannot use it any
//! more. The edge gets another one and goes on.
#![forbid(unsafe_code)]

use agenc_relay_domain::{MutationPlan, SessionSeed};
use agenc_relay_federation_wire::SnapshotIdentity;
use agenc_relay_storage::StorageError;
use agenc_relay_types::PublicCloak;

use super::declared_together::linked;
use super::old_generations::generations;
use super::retention::visit;
use super::stepped_relay::SteppedRelay;
use super::*;
use crate::state_core::fanout::FanoutRequest;
use crate::test_support::{apply_live_plan, remote_session_seed};

/// The edge does not know any more how far it had come. It asks for a snapshot on a new link and
/// stores it.
pub(super) async fn ask_for(edge: &mut Edge) -> TestResult<SnapshotIdentity> {
    edge.establish().await?;
    edge.last_ack = Some((u64::MAX, EventId::from_bytes([0; 16])));
    let answer = synchronize(edge, &mut []).await?;
    receive(edge, &answer).await
}

/// The edge stores the snapshot that this answer promises.
async fn receive(edge: &mut Edge, answer: &FederationFrame) -> TestResult<SnapshotIdentity> {
    assert!(
        matches!(answer, FederationFrame::ResumeSnapshot { .. }),
        "{:?}",
        answer.kind()
    );
    let FederationFrame::SnapshotBegin {
        identity,
        entry_count,
        ..
    } = edge.next_frame().await?
    else {
        return Err("the snapshot does not begin".into());
    };
    for _ in 0..entry_count {
        let _entry = edge.next_object().await?;
    }
    let end = edge.next_frame().await?;
    assert!(matches!(end, FederationFrame::SnapshotEnd { .. }));
    Ok(identity)
}

/// The edge says that it has stored a snapshot.
pub(super) async fn say_ready(edge: &Edge, identity: SnapshotIdentity) -> TestResult {
    edge.frame(FederationFrame::SnapshotReady {
        coordinator_server_id: COORDINATOR,
        identity,
    })
    .await
}

/// The edge goes on from a snapshot that it has stored. The clients that it had are gone.
pub(super) async fn go_on(edge: &mut Edge, identity: SnapshotIdentity) -> TestResult {
    say_ready(edge, identity).await?;
    let active = edge.next_frame().await?;
    assert!(
        matches!(active, FederationFrame::SnapshotActive { identity: of, .. } if of == identity),
        "{:?}",
        active.kind()
    );
    edge.projection_generation = identity.projection_generation;
    edge.last_ack = None;
    edge.origins(false).await?;
    edge.origins(true).await?;
    loop {
        if let FederationFrame::OriginReady { .. } = edge.next_wire_frame().await? {
            return Ok(());
        }
    }
}

/// The edge comes back with a snapshot that is of no use, and gets another one.
async fn another(edge: &mut Edge, useless: SnapshotIdentity) -> TestResult<SnapshotIdentity> {
    edge.buffered_events.clear();
    edge.establish().await?;
    say_ready(edge, useless).await?;
    let answer = edge.next_frame().await?;
    let snapshot = receive(edge, &answer).await?;
    assert!(snapshot.projection_generation > useless.projection_generation);
    Ok(snapshot)
}

/// The edge goes on with another snapshot, and its clients can do everything.
async fn comes_back(
    relay: &mut SteppedRelay,
    edge: &mut Edge,
    useless: SnapshotIdentity,
) -> TestResult {
    let played = async {
        let snapshot = another(edge, useless).await?;
        go_on(edge, snapshot).await?;
        Ok(snapshot.projection_generation)
    };
    let generation = relay.serve(played).await?;
    assert_eq!(generations(relay)?, [generation]);
    let _visitor = Box::pin(visit(relay, edge, 60)).await?;
    Ok(())
}

/// What ends before the coordinator has stored that the edge has the snapshot.
#[derive(Clone, Copy, Debug)]
enum Loss {
    Link,
    Coordinator,
    Batch,
}

#[tokio::test]
async fn an_edge_gets_another_snapshot_if_the_coordinator_has_forgotten_the_one_it_has()
-> TestResult {
    for loss in [Loss::Link, Loss::Coordinator, Loss::Batch] {
        let (mut relay, mut edge) = SteppedRelay::start()?;
        linked(&mut relay, &mut edge).await?;
        edge.close().await?;
        let snapshot = relay.serve(ask_for(&mut edge)).await?;
        match loss {
            Loss::Link => edge.close().await?,
            Loss::Coordinator => relay.restart()?,
            Loss::Batch => {
                say_ready(&edge, snapshot).await?;
                relay.take_in()?;
                let core = relay.core.state_mut()?;
                core.reject_fixture_batch_before_submission(StorageError::QueueFull)?;
                let context = relay.core.context_mut()?;
                relay.coordinator.batch_rejected(context);
                edge.expect_closed().await?;
                edge.close().await?;
            }
        }
        Box::pin(comes_back(&mut relay, &mut edge, snapshot))
            .await
            .map_err(|error| format!("{loss:?}: {error}"))?;
    }
    Ok(())
}

/// The coordinator had stored that the edge has the snapshot, but the edge has not heard of that.
/// Then the edge stayed away for too long.
#[tokio::test]
async fn an_edge_gets_another_snapshot_if_it_was_ended_meanwhile() -> TestResult {
    let (mut relay, mut edge) = SteppedRelay::start()?;
    linked(&mut relay, &mut edge).await?;
    edge.close().await?;
    let snapshot = relay.serve(ask_for(&mut edge)).await?;
    say_ready(&edge, snapshot).await?;
    relay.settle().await?;
    edge.close().await?;
    relay.settle().await?;
    relay.step(ORIGIN_DISCONNECT_GRACE_SECONDS).await?;
    Box::pin(comes_back(&mut relay, &mut edge, snapshot)).await
}

/// Plans a session on an edge.
pub(super) fn session(
    context: &mut StateCoreContext,
    edge: ServerId,
    number: u16,
) -> TestResult<MutationPlan> {
    let mut id = [0; 16];
    id[..2].copy_from_slice(&number.to_be_bytes());
    let letters = format!("{number:010b}").replace('0', "a").replace('1', "b");
    let seed = SessionSeed {
        session_id: SessionId::from_bytes(id),
        user_id: UserId::from_bytes(id),
        public_cloak: PublicCloak::parse(&letters, &format!("aaaaaa{letters}"))?,
        revision: context.domain().revision().checked_add(1)?,
        ..remote_session_seed(context, edge, &format!("client-{number}"))?
    };
    Ok(context.domain().plan_session_opened(seed)?)
}

/// A coordinator that has 300 sessions of its edge, and the snapshot of them that the edge has just
/// stored. The coordinator still has to store the most of it.
async fn with_many_entries() -> TestResult<(SteppedRelay, Edge, SnapshotIdentity)> {
    let (mut relay, mut edge) = SteppedRelay::start()?;
    let context = relay.core.context_mut()?;
    for number in 1..=300 {
        let plan = session(context, edge.server_id, number)?;
        apply_live_plan(context, plan)?;
    }
    edge.establish().await?;
    edge.frame(FederationFrame::Resume {
        coordinator_server_id: COORDINATOR,
        projection_generation: 7,
        cursor: agenc_relay_federation_wire::DeliveryCursor::Empty,
    })
    .await?;
    relay.take_in()?;
    relay.store().await?;
    let answer = edge.next_frame().await?;
    let snapshot = receive(&mut edge, &answer).await?;
    Ok((relay, edge, snapshot))
}

/// A start reads back which entries an edge has. If some were missing, the coordinator would send
/// the edge things that contradict them.
#[tokio::test]
async fn an_edge_goes_on_when_the_coordinator_has_stored_every_entry_as_well() -> TestResult {
    for has_a_new_link in [false, true] {
        let (mut relay, mut edge, snapshot) = with_many_entries().await?;
        say_ready(&edge, snapshot).await?;
        relay.take_in()?;
        if has_a_new_link {
            relay.store().await?;
            edge.close().await?;
            edge.establish().await?;
            say_ready(&edge, snapshot).await?;
            relay.take_in()?;
        }
        while edge.handle.queued_bytes() == 0 {
            assert!(relay.core.context_mut()?.is_storing(), "nothing goes on");
            relay.store().await?;
        }
        let active = edge.next_frame().await?;
        assert!(matches!(active, FederationFrame::SnapshotActive { .. }));
        // One row more says that the others are complete.
        assert_eq!(relay.core.rows_of_generations()?.get(&8), Some(&301));
    }
    Ok(())
}

/// The coordinator knows that the edge has the snapshot, but the edge has not heard of that. Then
/// more happens than the coordinator keeps for an edge.
#[tokio::test]
async fn an_edge_gets_another_snapshot_if_too_much_has_happened_since() -> TestResult {
    for is_all_stored in [false, true] {
        let (mut relay, mut edge, snapshot) = with_many_entries().await?;
        say_ready(&edge, snapshot).await?;
        relay.take_in()?;
        relay.store().await?;
        if is_all_stored {
            relay.settle().await?;
        } else {
            relay.core.context_mut()?.set_others_wait_for_test(true);
            relay.store().await?;
        }
        let state = relay.coordinator.peers.get(&edge.server_id);
        assert_eq!(state.ok_or("peer")?.snapshot.is_none(), is_all_stored);

        relay.coordinator.config.outbox_objects_per_edge = 0;
        let context = relay.core.context_mut()?;
        outbox::sync_budgets(&relay.coordinator, context);
        let plan = session(context, edge.server_id, 301)?;
        let staged = context.stage_durable(plan, FanoutRequest::empty(), None);
        assert!(staged.is_ok());
        relay.store().await?;
        edge.expect_closed().await?;

        relay.core.context_mut()?.set_others_wait_for_test(false);
        relay.coordinator.config.outbox_objects_per_edge = 1_024;
        relay.serve(another(&mut edge, snapshot)).await?;
    }
    Ok(())
}
