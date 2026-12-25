//! What the connections of one edge cost the coordinator when there are very many: opened,
//! declared again after a lost link, and ended when the edge stays away. Two clients of the
//! coordinator talk to each other all the time.

use std::collections::BTreeMap;

use super::*;
use crate::federation::codec::results::SessionRegistered;
use crate::federation::edge::start_node;
use crate::federation::edge::talk::{Meter, Others, connections, room};
use crate::test_support::{OutboxLimits, SteppedClock, WorkingTime};

const EDGE: ServerId = ServerId::from_bytes([40; 16]);

/// A played edge with its connections.
struct Crowd {
    edge: Edge,
    origins: Vec<Origin>,
}

/// Gives the coordinator what has come over the link.
async fn hand_over(
    inbox: &mpsc::Sender<FederationInbound>,
    link: LinkId,
    event: LinkEvent,
) -> bool {
    let message = FederationInbound {
        link,
        peer: EDGE,
        event,
        charge: None,
    };
    inbox.send(message).await.is_ok()
}

/// What the coordinator has answered.
#[derive(Default)]
struct Answered {
    declared: usize,
    ready: bool,
    sessions: BTreeMap<OriginId, SessionRegistered>,
    results: usize,
}

impl Crowd {
    fn new(inbox: mpsc::Sender<FederationInbound>, connections: usize) -> TestResult<Self> {
        let mut origins = Vec::new();
        for number in 0..connections {
            let mut id = [0_u8; 16];
            id[..8].copy_from_slice(&u64::try_from(number)?.to_be_bytes());
            id[15] = 1;
            origins.push(Origin {
                id: OriginId::from_bytes(id),
                ..Origin::new(0)
            });
        }
        Ok(Self {
            edge: Edge::new(inbox, 40),
            origins,
        })
    }

    /// The declarations of every connection as it is now.
    fn declarations(&mut self) -> TestResult<Vec<LinkEvent>> {
        let mut events = Vec::new();
        for origin in &mut self.origins {
            let encoded = origin.record(&self.edge).to_object()?.encode_canonical()?;
            let object_id = federation_object_id(encoded.as_slice());
            let descriptor = OriginDescriptor {
                coordinator_server_id: COORDINATOR,
                server_incarnation: self.edge.incarnation,
                origin_id: origin.id,
                generation: origin.generation,
                object_id,
            };
            origin.object_id = *object_id.as_bytes();
            let update = origin.generation > 0;
            let (carrier, object) =
                self.edge
                    .assemble(encoded.as_slice(), |fragment| match update {
                        true => FederationFrame::OriginUpdate {
                            descriptor,
                            fragment,
                        },
                        false => FederationFrame::OriginAdd {
                            descriptor,
                            fragment,
                        },
                    })?;
            events.push(LinkEvent::Object { carrier, object });
        }
        Ok(events)
    }

    /// The next request of every connection.
    fn requests(
        &mut self,
        operation: impl Fn(usize, &Origin) -> TestResult<FederatedOperation>,
    ) -> TestResult<Vec<LinkEvent>> {
        let mut events = Vec::new();
        for (number, origin) in self.origins.iter_mut().enumerate() {
            let operation = operation(number, origin)?;
            let mut request_id = *origin.id.as_bytes();
            request_id[14] = u8::try_from(origin.generation)?;
            let header = RequestHeader {
                network_id: NETWORK,
                replay_key: origin.replay_key(&self.edge),
                first_unanswered: 0,
                request_id: RequestId::from_bytes(request_id),
                opcode: operation.opcode(),
            };
            let encoded = header.build(&operation.to_object()?)?.encode_canonical()?;
            let descriptor = OperationDescriptor {
                addressed_server_id: COORDINATOR,
                server_incarnation: self.edge.incarnation,
                origin_id: origin.id,
                origin_generation: origin.generation,
                operation_sequence: origin.sequence,
                request_id: header.request_id,
                object_id: federation_object_id(encoded.as_slice()),
            };
            origin.sequence += 1;
            let (carrier, object) =
                self.edge
                    .assemble(encoded.as_slice(), |fragment| FederationFrame::Request {
                        descriptor,
                        fragment,
                    })?;
            events.push(LinkEvent::Object { carrier, object });
        }
        Ok(events)
    }

    /// Sends `events` and reads what comes back until `done`.
    async fn exchange(
        &mut self,
        events: Vec<LinkEvent>,
        done: impl Fn(&Answered) -> bool,
    ) -> TestResult<Answered> {
        let (acknowledge, mut acknowledgements) = mpsc::channel(1 << 16);
        let (inbox, link) = (self.edge.inbox.clone(), self.edge.link);
        let acknowledging = tokio::spawn(async move {
            while let Some(frame) = acknowledgements.recv().await {
                if !hand_over(&inbox, link, LinkEvent::Frame(frame)).await {
                    break;
                }
            }
        });
        let inbox = self.edge.inbox.clone();
        let sending = tokio::spawn(async move {
            for event in events {
                if !hand_over(&inbox, link, event).await {
                    break;
                }
            }
        });
        let mut answered = Answered::default();
        while !done(&answered) {
            self.take(&mut answered, &acknowledge).await?;
        }
        drop(acknowledge);
        sending.await?;
        acknowledging.await?;
        Ok(answered)
    }

    async fn take(
        &mut self,
        answered: &mut Answered,
        acknowledge: &mpsc::Sender<FederationFrame>,
    ) -> TestResult {
        let frame = self.edge.next_wire_frame().await?;
        let object = match frame.fragment() {
            Some(fragment) => {
                let (_, key) = carrier_of(&frame).map_err(LinkCloseReason::label)?;
                match self.edge.assembler.admit(key, fragment, 0)? {
                    AssemblyProgress::Complete(object) => Some(object),
                    AssemblyProgress::Incomplete { .. } => return Ok(()),
                }
            }
            None => None,
        };
        match (frame, object) {
            (FederationFrame::OriginAck { .. }, _) => answered.declared += 1,
            (FederationFrame::OriginReady { .. }, _) => answered.ready = true,
            (FederationFrame::Event { descriptor, .. }, Some(_)) => {
                self.edge.last_ack = Some((descriptor.delivery_sequence, descriptor.event_id));
                acknowledge.try_send(FederationFrame::Ack {
                    coordinator_server_id: COORDINATOR,
                    delivery_sequence: descriptor.delivery_sequence,
                    event_id: descriptor.event_id,
                })?;
            }
            (FederationFrame::Result { descriptor, .. }, Some(object)) => {
                match ResultObject::read(object.as_slice(), &mut result_budget())?.arm {
                    ResultArm::SessionRegistered(session) => {
                        answered.sessions.insert(descriptor.origin_id, session);
                    }
                    ResultArm::Answered => {}
                    _ => return Err("the coordinator refused a request".into()),
                }
                answered.results += 1;
            }
            (frame, _) => return Err(format!("unexpected {:?}", frame.kind()).into()),
        }
        Ok(())
    }

    /// Opens every connection and its session, and joins its channel.
    async fn open(&mut self) -> TestResult {
        let count = self.origins.len();
        self.edge.establish().await?;
        synchronize_ok(&mut self.edge, &mut []).await?;
        let first = self.declarations()?;
        self.exchange(first, |seen| seen.declared == count).await?;
        let registrations = self.requests(|number, _| {
            Ok(FederatedOperation::SessionOpen {
                logged_in: false,
                nickname: format!("user{number}"),
                realname: "Real Name".to_owned(),
            })
        })?;
        let served = |seen: &Answered| seen.results == count;
        let registered = self.exchange(registrations, served).await?.sessions;
        for origin in &mut self.origins {
            let session = registered.get(&origin.id).ok_or("a session")?;
            origin.session = Some((session.session_id, session.user_id));
            origin.advance_generation();
        }
        let second = self.declarations()?;
        self.exchange(second, |seen| seen.declared == count).await?;
        let joins = self.requests(|number, origin| {
            let session = registered.get(&origin.id).ok_or("a session")?;
            Ok(said(session.session_id, &format!("JOIN {}", room(number)?)))
        })?;
        self.exchange(joins, served).await?;
        Ok(())
    }

    /// Comes back on a new link and declares every connection again.
    async fn declare_again(&mut self) -> TestResult {
        let count = self.origins.len();
        let declarations = self.declarations()?;
        self.edge.establish().await?;
        let (delivery_sequence, event_id) = self.edge.last_ack.ok_or("no event yet")?;
        self.edge
            .frame(FederationFrame::Resume {
                coordinator_server_id: COORDINATOR,
                projection_generation: self.edge.projection_generation,
                cursor: agenc_relay_federation_wire::DeliveryCursor::At {
                    delivery_sequence,
                    event_id,
                },
            })
            .await?;
        let FederationFrame::ResumeOk { .. } = self.edge.next_wire_frame().await? else {
            return Err("expected FRESUME OK".into());
        };
        self.edge.origins(false).await?;
        self.exchange(declarations, |seen| seen.declared == count)
            .await?;
        self.edge.origins(true).await?;
        self.exchange(Vec::new(), |seen| seen.ready).await?;
        Ok(())
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "a measurement: run it alone, with a release build"]
async fn the_cost_of_very_many_connections_of_a_played_edge() -> TestResult {
    let connections = connections()?;
    let clock = SteppedClock::start();
    let mut fixture = StateCoreFixture::with_federation_outbox(
        varied_entropy(),
        vec![peer_identity(EDGE, "edge.example")],
        OutboxLimits::USUAL,
    )?;
    fixture.context_mut()?.use_clock_for_test(&clock)?;
    fixture.context_mut()?.use_system_entropy_for_test();
    let port = fixture.install_admin_port()?;
    let (node, run) = start_node(&mut fixture)?;
    let working = WorkingTime::default();
    let task = tokio::spawn(working.of(run));
    let meter = Meter { working, port };
    let mut others = Others::new(&node.relay.inbox).await?;
    let mut crowd = Crowd::new(node.federation.clone(), connections)?;
    println!("{connections} connections of a played edge");
    let work = others.talk_during(crowd.open());
    meter.measure("opened", work).await?;
    crowd.edge.close().await?;
    let work = others.talk_during(crowd.declare_again());
    meter.measure("declared again", work).await?;
    crowd.edge.close().await?;
    others.say().await?;
    clock.step(ORIGIN_DISCONNECT_GRACE_SECONDS + 1);
    let work = async { Ok(((), others.talk_until_alone(&meter).await?)) };
    meter.measure("ended after the grace", work).await?;
    let work = async { Ok(((), others.talk_until_quiet(&meter).await?)) };
    meter.measure("old rows deleted", work).await?;
    let _stopped = node.lifecycle.request(LifecyclePhase::Stop).await;
    let exit = task.await?;
    assert!(matches!(exit, StateCoreExit::Stopped), "{exit:?}");
    Ok(())
}
