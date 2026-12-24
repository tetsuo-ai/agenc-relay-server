#![forbid(unsafe_code)]

//! A link whose queue holds less than the edge has to send over it.

use std::collections::BTreeSet;

use super::*;
use crate::federation::edge::journal;
use crate::federation::link::OUTBOUND_QUEUE_ITEMS;

const CONNECTIONS: u64 = 40;
/// Holds the declarations of a part of the connections.
const QUEUE_BYTES: u64 = 8_192;

/// What the coordinator found on the link.
#[derive(Default)]
struct Received {
    declarations: BTreeSet<OriginId>,
    requests: BTreeSet<RequestId>,
}

/// Hands the edge one event of a link.
fn deliver(
    edge: &mut EdgeFederation,
    context: &mut StateCoreContext,
    link: u64,
    event: LinkEvent,
) -> Vec<EdgeCompletion> {
    let message = FederationInbound {
        link: LinkId::new(link),
        peer: COORDINATOR,
        event,
        charge: None,
    };
    edge.inbound(context, message)
}

/// Connects the edge to the coordinator over a new link.
fn connect(
    edge: &mut EdgeFederation,
    context: &mut StateCoreContext,
    link: u64,
    queue_bytes: u64,
) -> (LinkHandle, LinkQueue) {
    let (handle, queue) = link_queue(queue_bytes);
    let session = LinkSession {
        link: LinkId::new(link),
        peer: COORDINATOR,
        peer_incarnation: ServerIncarnation::from_bytes([92; 16]),
        peer_recovery_epoch: COORDINATOR_EPOCH,
        transition: agenc_relay_federation_wire::EpochTransition::Initial,
    };
    let event = LinkEvent::Established {
        session,
        handle: handle.clone(),
    };
    deliver(edge, context, link, event);
    (handle, queue)
}

fn resume_ok() -> LinkEvent {
    LinkEvent::Frame(FederationFrame::ResumeOk {
        edge_server_id: EDGE,
        projection_generation: 1,
        next_delivery_sequence: 0,
    })
}

fn ready() -> LinkEvent {
    LinkEvent::Frame(FederationFrame::OriginReady {
        edge_server_id: EDGE,
        server_incarnation: EDGE_INCARNATION,
    })
}

/// The result of a request that the coordinator refuses.
fn refusal(edge: &EdgeFederation, request: OperationDescriptor) -> TestResult<LinkEvent> {
    let pending = edge.pending.get(&request.request_id).ok_or("request")?;
    let arm = ResultArm::Failed {
        code: "SERVER_BUSY".to_owned(),
        context: String::new(),
    };
    let header = ResultHeader {
        network_id: NETWORK,
        replay_key: pending.header.replay_key,
        request_id: request.request_id,
        request_object_id: federation_object_id(&pending.bytes),
        completion_event_id: None,
        result_kind: arm.kind(),
    };
    let result = header.build(&arm.to_object()?, Vec::new())?;
    let result = result.encode_canonical()?;
    let descriptor = OperationDescriptor {
        object_id: federation_object_id(result.as_slice()),
        ..request
    };
    let object = resync_assembled(result.as_slice(), |fragment| FederationFrame::Result {
        descriptor,
        fragment,
    })?;
    let carrier = ObjectCarrier::Result(descriptor);
    Ok(LinkEvent::Object { carrier, object })
}

/// Takes every frame out of the queue.
async fn queued(queue: &mut LinkQueue) -> TestResult<Vec<FederationFrame>> {
    let mut frames = Vec::new();
    while let Ok(line) = tokio::time::timeout(std::time::Duration::ZERO, queue.recv()).await {
        let line = line.ok_or("the edge closed the link")?;
        let frame = parse_frame(line.as_str().trim_end_matches("\r\n"), EDGE_NAME);
        frames.push(frame.map_err(|error| format!("{error:?}"))?);
    }
    Ok(frames)
}

impl Received {
    /// Answers one frame as a coordinator that expects every connection.
    fn answer(
        &mut self,
        edge: &EdgeFederation,
        frame: &FederationFrame,
    ) -> TestResult<Vec<LinkEvent>> {
        Ok(match frame {
            FederationFrame::Resume { .. } => vec![resume_ok()],
            FederationFrame::OriginAdd { descriptor, .. } => {
                self.declarations.insert(descriptor.origin_id);
                let acknowledgement = LinkEvent::Frame(FederationFrame::OriginAck {
                    edge_server_id: EDGE,
                    server_incarnation: EDGE_INCARNATION,
                    origin_id: descriptor.origin_id,
                    generation: descriptor.generation,
                    object_id: Some(descriptor.object_id),
                });
                let complete = self.declarations.len() as u64 == CONNECTIONS;
                std::iter::once(acknowledgement)
                    .chain(complete.then(ready))
                    .collect()
            }
            FederationFrame::Request { descriptor, .. } => {
                self.requests.insert(descriptor.request_id);
                vec![refusal(edge, *descriptor)?]
            }
            _ => Vec::new(),
        })
    }
}

/// An edge whose connections all wait for a session when the link is lost.
async fn edge_of_many(fixture: &mut StateCoreFixture) -> TestResult<EdgeFederation> {
    let mut edge = resync_edge();
    let _queue = resync_snapshot_link(&mut edge);
    edge.phase = Phase::Active;
    let context = fixture.context_mut()?;
    for number in 1..=CONNECTIONS {
        let connection = ConnectionGeneration::new(number);
        edge.connection_opened(context, connection);
        let nickname = format!("guest{number}");
        assert!(edge.open_session(context, connection, 1, &nickname, "Guest", [0; 32], None));
    }
    commit_edge_batches(&mut edge, fixture).await?;
    let lost = LinkEvent::Closed(crate::federation::LinkCloseReason::Cancelled);
    deliver(&mut edge, fixture.context_mut()?, 1, lost);
    Ok(edge)
}

#[tokio::test]
async fn a_new_link_carries_more_than_its_queue_holds() -> TestResult {
    let mut fixture = StateCoreFixture::new(entropy_script())?;
    let mut edge = edge_of_many(&mut fixture).await?;
    let context = fixture.context_mut()?;
    let (_handle, mut queue) = connect(&mut edge, context, 2, QUEUE_BYTES);
    let mut received = Received::default();
    loop {
        let frames = queued(&mut queue).await?;
        if frames.is_empty() {
            break;
        }
        for frame in &frames {
            for event in received.answer(&edge, frame)? {
                deliver(&mut edge, context, 2, event);
            }
        }
    }
    assert_eq!(edge.phase, Phase::Active);
    assert_eq!(received.declarations.len() as u64, CONNECTIONS);
    assert_eq!(received.requests.len() as u64, CONNECTIONS);
    assert_eq!(edge.counters().violations, 0);
    Ok(())
}

/// The connection closed on the last link, which also carried the answer to
/// its deletion, so there is nothing to send for it.
#[tokio::test]
async fn an_edge_is_active_once_it_has_looked_at_every_connection() -> TestResult {
    let mut fixture = StateCoreFixture::new(entropy_script())?;
    let mut edge = resync_edge();
    let connection = ConnectionGeneration::new(1);
    edge.connection_opened(fixture.context_mut()?, connection);
    let origin = edge.origins.get_mut(&connection).ok_or("origin")?;
    (origin.deleted, origin.del_acked) = (true, true);
    let row = journal::Identity::Origin(connection);
    journal::retain(&mut edge, fixture.context_mut()?, row);
    commit_edge_batches(&mut edge, &mut fixture).await?;

    let context = fixture.context_mut()?;
    let (handle, mut queue) = connect(&mut edge, context, 2, 1 << 20);
    let ping = FederationFrame::Ping {
        peer_server_id: COORDINATOR,
        nonce: [1; 32],
    };
    for _ in 0..=OUTBOUND_QUEUE_ITEMS / 2 {
        handle.try_send(ping.render(EDGE_NAME)?)?;
    }
    deliver(&mut edge, context, 2, resume_ok());
    deliver(&mut edge, context, 2, ready());
    assert_eq!(edge.phase, Phase::Origins);
    queued(&mut queue).await?;
    deliver(&mut edge, context, 2, ready());
    assert_eq!(edge.phase, Phase::Active);
    assert!(edge.origins.is_empty());
    Ok(())
}
