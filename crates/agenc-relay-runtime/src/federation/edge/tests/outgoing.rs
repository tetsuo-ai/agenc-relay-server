#![forbid(unsafe_code)]

//! A link whose queue holds less than the edge has to send over it.

use std::collections::BTreeSet;

use agenc_relay_types::OriginId;

use super::*;

const CONNECTIONS: u64 = 40;
/// Holds the declarations of a part of the connections.
const QUEUE_BYTES: u64 = 8_192;

/// What the coordinator found on the link.
#[derive(Default)]
struct Received {
    declarations: BTreeSet<OriginId>,
    ends: usize,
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
    edge.take_in(context, message)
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
        peer_incarnation: COORDINATOR_DATABASE.incarnation,
        peer_recovery_epoch: COORDINATOR_DATABASE.recovery_epoch,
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

/// The coordinator refuses a request.
fn refusal(edge: &EdgeFederation, request: RequestId) -> TestResult<LinkEvent> {
    let ReceivedResult {
        descriptor, object, ..
    } = refused(edge, request)?;
    let carrier = ObjectCarrier::Result(descriptor);
    Ok(LinkEvent::Object { carrier, object })
}

impl Received {
    /// Answers one frame as the coordinator does.
    fn answer(
        &mut self,
        edge: &EdgeFederation,
        frame: &FederationFrame,
    ) -> TestResult<Vec<LinkEvent>> {
        Ok(match frame {
            FederationFrame::Resume { .. } => vec![resume_ok()],
            FederationFrame::OriginAdd { descriptor, .. } => {
                assert_eq!(self.ends, 0, "the end comes after every declaration");
                self.declarations.insert(descriptor.origin_id);
                let answer = acknowledgement(frame).ok_or("declaration")?;
                vec![LinkEvent::Frame(answer)]
            }
            FederationFrame::OriginEnd { .. } => {
                self.ends += 1;
                vec![ready()]
            }
            FederationFrame::Request { descriptor, .. } => {
                assert_eq!(self.ends, 1, "a request comes after the end");
                self.requests.insert(descriptor.request_id);
                vec![refusal(edge, descriptor.request_id)?]
            }
            _ => Vec::new(),
        })
    }
}

/// An edge whose connections all wait for a session when the link is lost.
fn edge_of_many(fixture: &mut StateCoreFixture) -> TestResult<EdgeFederation> {
    let (mut edge, _queue) = synchronized_edge();
    let context = fixture.context_mut()?;
    for number in 1..=CONNECTIONS {
        let connection = ConnectionGeneration::new(number);
        edge.connection_opened(context, connection);
        let nickname = format!("guest{number}");
        ask_for_session(&mut edge, context, connection, 1, &nickname)
            .map_err(|error| format!("{error:?}"))?;
    }
    let lost = LinkEvent::Closed;
    deliver(&mut edge, context, 1, lost);
    Ok(edge)
}

#[tokio::test]
async fn what_a_lost_link_had_no_room_for_is_not_sent_over_the_next_one() -> TestResult {
    let mut fixture = StateCoreFixture::new(varied_entropy())?;
    let mut edge = edge_of_many(&mut fixture)?;
    let context = fixture.context_mut()?;
    let (_handle, _queue) = connect(&mut edge, context, 2, QUEUE_BYTES);
    deliver(&mut edge, context, 2, resume_ok());
    assert!(edge.link_without_room().is_some());
    let lost = LinkEvent::Closed;
    deliver(&mut edge, context, 2, lost);

    let (_handle, mut queue) = connect(&mut edge, context, 3, QUEUE_BYTES);
    edge.continue_work(context);
    let frames = queued(&mut queue).await?;
    assert!(matches!(
        frames.as_slice(),
        [FederationFrame::Resume { .. }]
    ));
    Ok(())
}

#[tokio::test]
async fn a_new_link_carries_more_than_its_queue_holds() -> TestResult {
    let mut fixture = StateCoreFixture::new(varied_entropy())?;
    let mut edge = edge_of_many(&mut fixture)?;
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
    assert_eq!(received.ends, 1);
    assert_eq!(received.declarations.len() as u64, CONNECTIONS);
    assert_eq!(received.requests.len() as u64, CONNECTIONS);
    assert_eq!(edge.counters().violations, 0);
    Ok(())
}
