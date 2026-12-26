//! Declarations that have arrived together are stored together, and each is answered once it is
//! stored.
#![forbid(unsafe_code)]

use agenc_relay_domain::federation::OriginStatus;

use super::stepped_relay::SteppedRelay;
use super::*;

/// Sends a declaration without waiting for its answer.
pub(super) async fn send_declaration(edge: &mut Edge, origin: &mut Origin) -> TestResult {
    let encoded = origin.record(edge).to_object()?.encode_canonical()?;
    let bytes = encoded.as_slice().to_vec();
    let descriptor = OriginDescriptor {
        coordinator_server_id: COORDINATOR,
        server_incarnation: edge.incarnation,
        origin_id: origin.id,
        generation: origin.generation,
        object_id: federation_object_id(&bytes),
    };
    origin.object_id = *descriptor.object_id.as_bytes();
    let is_first = origin.generation == 0;
    edge.object(&bytes, |fragment| {
        if is_first {
            FederationFrame::OriginAdd {
                descriptor,
                fragment,
            }
        } else {
            FederationFrame::OriginUpdate {
                descriptor,
                fragment,
            }
        }
    })
    .await
}

/// Connections that nobody has declared yet.
pub(super) fn many(count: u16) -> Vec<Origin> {
    let origin = |number: u16| {
        let mut id = [1; 16];
        id[..2].copy_from_slice(&number.to_be_bytes());
        Origin {
            id: OriginId::from_bytes(id),
            ..Origin::new(0)
        }
    };
    (0..count).map(origin).collect()
}

/// The answers that wait in the link's queue: the acknowledged connections, and whether the edge
/// is ready.
async fn answers(edge: &mut Edge) -> TestResult<(Vec<OriginId>, bool)> {
    let mut acknowledged = Vec::new();
    let mut is_ready = false;
    while edge.handle.queued_bytes() != 0 {
        match edge.next_wire_frame().await? {
            FederationFrame::ResumeOk { .. } => {}
            FederationFrame::OriginAck { origin_id, .. } => acknowledged.push(origin_id),
            FederationFrame::OriginReady { .. } => is_ready = true,
            other => return Err(format!("unexpected {:?}", other.kind()).into()),
        }
    }
    Ok((acknowledged, is_ready))
}

/// An edge whose link is up.
pub(super) async fn linked(relay: &mut SteppedRelay, edge: &mut Edge) -> TestResult {
    relay
        .serve(async {
            edge.establish().await?;
            synchronize_ok(edge, &mut []).await
        })
        .await
}

fn identities(origins: &[Origin]) -> Vec<OriginId> {
    origins.iter().map(|origin| origin.id).collect()
}

#[tokio::test]
async fn one_batch_stores_all_declarations_that_have_arrived() -> TestResult {
    let (mut relay, mut edge) = SteppedRelay::start()?;
    linked(&mut relay, &mut edge).await?;
    let mut origins = many(200);
    for origin in &mut origins {
        send_declaration(&mut edge, origin).await?;
    }
    relay.take_in()?;
    assert!(relay.core.context_mut()?.is_storing());
    assert_eq!(answers(&mut edge).await?.0, []);
    assert!(relay.coordinator.held_origins.is_empty());
    relay.store().await?;
    assert!(!relay.core.context_mut()?.is_storing());
    assert_eq!(answers(&mut edge).await?.0, identities(&origins));
    assert_eq!(relay.coordinator.held_origins.len(), 200);
    assert_eq!(relay.rows(TableId::FederationOrigin, 48)?, (200, 200));
    Ok(())
}

#[tokio::test]
async fn a_batch_of_declarations_is_bounded_and_the_others_follow() -> TestResult {
    let (mut relay, mut edge) = SteppedRelay::start()?;
    linked(&mut relay, &mut edge).await?;
    let mut origins = many(600);
    for origin in &mut origins {
        send_declaration(&mut edge, origin).await?;
    }
    relay.take_in()?;
    relay.store().await?;
    let first = answers(&mut edge).await?.0;
    assert_eq!(first.len(), 256);
    assert_eq!(first, identities(&origins[..256]));
    let before = relay.batches;
    relay.settle().await?;
    assert_eq!(answers(&mut edge).await?.0, identities(&origins[256..]));
    assert_eq!(relay.batches - before, 2);
    Ok(())
}

/// Nothing else comes that could remind the coordinator of the edge.
#[tokio::test]
async fn an_edge_is_ready_when_the_declarations_ahead_of_their_end_are_stored() -> TestResult {
    let (mut relay, mut edge) = SteppedRelay::start()?;
    linked(&mut relay, &mut edge).await?;
    edge.establish().await?;
    edge.resume().await?;
    edge.origins(false).await?;
    let mut origins = many(3);
    for origin in &mut origins {
        send_declaration(&mut edge, origin).await?;
    }
    edge.origins(true).await?;
    relay.settle().await?;
    assert_eq!(answers(&mut edge).await?, (identities(&origins), true));
    Ok(())
}

#[tokio::test]
async fn two_changes_of_one_connection_are_stored_one_after_the_other() -> TestResult {
    let (mut relay, mut edge) = SteppedRelay::start()?;
    linked(&mut relay, &mut edge).await?;
    let mut origins = many(3);
    for origin in &mut origins {
        send_declaration(&mut edge, origin).await?;
    }
    edge.frame(FederationFrame::OriginDel {
        coordinator_server_id: COORDINATOR,
        server_incarnation: edge.incarnation,
        origin_id: origins[1].id,
        generation: 0,
        next_operation_sequence: 0,
    })
    .await?;
    let before = relay.batches;
    relay.settle().await?;
    assert_eq!(relay.batches - before, 2);
    let mut answered = identities(&origins);
    answered.push(origins[1].id);
    assert_eq!(answers(&mut edge).await?.0, answered);
    let table = &relay.coordinator.origins;
    let entries = table.origins_of(edge.server_id, edge.incarnation);
    let statuses: Vec<OriginStatus> = entries.map(|(_, entry)| entry.status).collect();
    assert_eq!(
        statuses,
        [
            OriginStatus::Live,
            OriginStatus::Deleted,
            OriginStatus::Live
        ]
    );
    Ok(())
}

#[tokio::test]
async fn declarations_that_storage_refuses_are_not_answered_and_come_again() -> TestResult {
    let (mut relay, mut edge) = SteppedRelay::start()?;
    linked(&mut relay, &mut edge).await?;
    let mut origins = many(5);
    for origin in &mut origins {
        send_declaration(&mut edge, origin).await?;
    }
    relay.take_in()?;
    let full = agenc_relay_storage::StorageError::QueueFull;
    relay
        .core
        .state_mut()?
        .reject_fixture_batch_before_submission(full)?;
    relay.coordinator.batch_rejected(relay.core.context_mut()?);
    assert!(relay.coordinator.held_origins.is_empty());
    edge.expect_closed().await?;

    linked(&mut relay, &mut edge).await?;
    for origin in &mut origins {
        send_declaration(&mut edge, origin).await?;
    }
    relay.settle().await?;
    assert_eq!(answers(&mut edge).await?.0, identities(&origins));
    Ok(())
}

#[tokio::test]
async fn connections_that_are_declared_again_unchanged_cost_no_batch() -> TestResult {
    let (mut relay, mut edge) = SteppedRelay::start()?;
    linked(&mut relay, &mut edge).await?;
    let mut origins = many(300);
    for origin in &mut origins {
        send_declaration(&mut edge, origin).await?;
    }
    relay.settle().await?;

    edge.establish().await?;
    edge.resume().await?;
    edge.origins(false).await?;
    for origin in &mut origins {
        send_declaration(&mut edge, origin).await?;
    }
    let before = relay.batches;
    relay.settle().await?;
    assert_eq!(relay.batches, before);
    let (acknowledged, is_ready) = answers(&mut edge).await?;
    assert_eq!((acknowledged.len(), is_ready), (300, false));

    edge.origins(true).await?;
    relay.settle().await?;
    let (acknowledged, is_ready) = answers(&mut edge).await?;
    assert_eq!((acknowledged.len(), is_ready), (0, true));
    assert_eq!(relay.batches - before, 1, "only the edge's own row");
    Ok(())
}
