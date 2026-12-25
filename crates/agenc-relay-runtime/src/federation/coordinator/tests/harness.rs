#![forbid(unsafe_code)]

//! In-process coordinator tests: scripted edges speak the federation frames
//! over the state owner's inbox and read the rendered lines from the link
//! queue, so every path runs through the real actor loop and storage.

use std::error::Error;
use std::future::Future;

use agenc_relay_domain::federation::ProjectedEvent;
use agenc_relay_federation_wire::{
    AssembledObject, AssemblyProgress, CanonicalEncode, DecodeBudget, EventHeader, FederationFrame,
    FragmentAssembler, OperationDescriptor, OriginDescriptor, OriginRecord, OriginSession,
    ReplayKey, RequestHeader, ResultHeader, SchemaObject, decode_event_arm, federation_object_id,
    split_fragments,
};
use agenc_relay_storage::federation_records::{
    FederationPeerRecord, PEER_RECORD_KIND, PeerPhase, peer_key,
};
use agenc_relay_storage::{InitialStorageRecord, PersistentRecordValue, TableId};
use agenc_relay_types::{
    FederationEventKind, FederationResultKind, FederationRole, LoginMechanism, NetworkId,
    ORIGIN_DISCONNECT_GRACE_SECONDS, OriginId, PublicErrorCode, RecoveryEpoch, RequestId, ServerId,
    ServerIncarnation, SessionId, UserId,
};
use tokio::sync::mpsc;

use super::*;
use agenc_relay_admin::StatsSelector;

use crate::cancel::CancellationToken;
use crate::federation::codec::events::projected_event_of;
use crate::federation::codec::operations::{ClientCommand, FederatedOperation};
use crate::federation::codec::results::{ResultArm, ResultObject, reply_line, result_budget};
use crate::federation::link::{LinkQueue, carrier_of, link_queue, parse_frame};
use crate::state_core::admin::AdminCorePort;
use crate::state_core::inbox::{LifecyclePhase, connection_close_channel, lifecycle_channel};
use crate::state_core::{AdminCoreFailure, StateCoreExit};
use crate::test_support::{
    AccountClient, StateCoreFixture, presence_event, remote_session_seed, text_of, varied_entropy,
};

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

#[path = "join_results.rs"]
mod join_results;

#[path = "query_receipt.rs"]
mod query_receipt;

#[path = "shutdown_recovery.rs"]
mod shutdown_recovery;

#[path = "snapshot_refusals.rs"]
mod snapshot_refusals;

mod origin_refusals;
mod refused_declarations;

mod deleted_origins;

mod first_clients;
mod many_connections;

mod snapshot_sending;

const NETWORK: NetworkId = NetworkId::from_bytes([31; 32]);
const COORDINATOR: ServerId = ServerId::from_bytes([32; 16]);
const COORDINATOR_NAME: &str = "server.example";
/// The relay that the client of a request talks to.
const RELAY: &str = "edge.example";

fn peer_identity(server_id: ServerId, name: &str) -> PeerIdentity {
    PeerIdentity::new(server_id, name, FederationRole::Edge, [9; 32], [8; 32])
}

/// One scripted edge.
struct Edge {
    buffered_events: std::collections::VecDeque<FederationFrame>,
    server_id: ServerId,
    incarnation: ServerIncarnation,
    link: LinkId,
    handle: LinkHandle,
    queue: LinkQueue,
    assembler: FragmentAssembler,
    inbox: mpsc::Sender<FederationInbound>,
    next_link: u64,
    /// The last event this edge acknowledged.
    last_ack: Option<(u64, agenc_relay_types::EventId)>,
    /// The projection generation this edge has active.
    projection_generation: u64,
}

impl Edge {
    fn new(inbox: mpsc::Sender<FederationInbound>, seed: u8) -> Self {
        let (handle, queue) = link_queue(1 << 20);
        Self {
            buffered_events: std::collections::VecDeque::new(),
            server_id: ServerId::from_bytes([seed; 16]),
            incarnation: ServerIncarnation::from_bytes([seed.wrapping_add(1); 16]),
            link: LinkId::new(u64::from(seed)),
            handle,
            queue,
            assembler: FragmentAssembler::new(),
            inbox,
            next_link: u64::from(seed).saturating_add(100),
            last_ack: None,
            projection_generation: 1,
        }
    }

    async fn send(&self, event: LinkEvent) -> TestResult {
        self.inbox
            .send(FederationInbound {
                link: self.link,
                peer: self.server_id,
                event,
                charge: None,
            })
            .await
            .map_err(|_| "coordinator inbox closed")?;
        Ok(())
    }

    async fn establish(&mut self) -> TestResult {
        let (handle, queue) = link_queue(1 << 20);
        self.handle = handle;
        self.queue = queue;
        self.link = LinkId::new(self.next_link);
        self.next_link = self.next_link.saturating_add(1);
        let session = LinkSession {
            link: self.link,
            peer: self.server_id,
            peer_incarnation: self.incarnation,
            peer_recovery_epoch: RecoveryEpoch::from_bytes([0; 16]),
        };
        self.send(LinkEvent::Established {
            session,
            handle: self.handle.clone(),
        })
        .await
    }

    async fn frame(&self, frame: FederationFrame) -> TestResult {
        self.send(LinkEvent::Frame(frame)).await
    }

    /// Splits and locally reassembles an object exactly as the link would,
    /// then hands the coordinator the assembled object.
    async fn object(
        &mut self,
        encoded: &[u8],
        frame: impl Fn(agenc_relay_federation_wire::FederationFragment) -> FederationFrame,
    ) -> TestResult {
        let (carrier, object) = self.assemble(encoded, frame)?;
        self.send(LinkEvent::Object { carrier, object }).await
    }

    /// Splits and locally reassembles an object exactly as the link would,
    /// returning what the coordinator would receive.
    fn assemble(
        &mut self,
        encoded: &[u8],
        frame: impl Fn(agenc_relay_federation_wire::FederationFragment) -> FederationFrame,
    ) -> TestResult<(ObjectCarrier, AssembledObject)> {
        let object_id = federation_object_id(encoded);
        let mut assembled = None;
        let mut carrier = None;
        for fragment in split_fragments(object_id, encoded)? {
            let built = frame(fragment);
            let (this_carrier, key) = carrier_of(&built).map_err(LinkCloseReason::label)?;
            let fragment = built.fragment().ok_or("frame without fragment")?;
            carrier = Some(this_carrier);
            if let AssemblyProgress::Complete(object) = self.assembler.admit(key, fragment, 0)? {
                assembled = Some(object);
            }
        }
        match (assembled, carrier) {
            (Some(object), Some(carrier)) => Ok((carrier, object)),
            _ => Err("scripted object did not assemble".into()),
        }
    }

    async fn close(&self) -> TestResult {
        self.send(LinkEvent::Closed).await
    }

    async fn next_frame(&mut self) -> TestResult<FederationFrame> {
        if let Some(frame) = self.buffered_events.pop_front() {
            return Ok(frame);
        }
        self.next_wire_frame().await
    }

    async fn next_wire_frame(&mut self) -> TestResult<FederationFrame> {
        let line = tokio::time::timeout(std::time::Duration::from_secs(20), self.queue.recv())
            .await
            .map_err(|_| "no line from the coordinator")?
            .ok_or("coordinator closed the link")?;
        let text = line.as_str().trim_end_matches("\r\n").to_owned();
        Ok(parse_frame(&text, COORDINATOR_NAME).map_err(|error| format!("{error:?}: {text}"))?)
    }

    async fn next_object(&mut self) -> TestResult<(ObjectCarrier, AssembledObject)> {
        loop {
            let frame = self.next_frame().await?;
            let (carrier, key) = carrier_of(&frame).map_err(LinkCloseReason::label)?;
            let fragment = frame.fragment().ok_or("frame without fragment")?;
            if let AssemblyProgress::Complete(object) = self.assembler.admit(key, fragment, 0)? {
                return Ok((carrier, object));
            }
        }
    }

    /// Announces that the edge declares its origins, then that it has declared them all.
    async fn origins(&self, are_declared: bool) -> TestResult {
        let server_incarnation = self.incarnation;
        self.frame(if are_declared {
            FederationFrame::OriginEnd {
                coordinator_server_id: COORDINATOR,
                server_incarnation,
            }
        } else {
            FederationFrame::OriginReset {
                coordinator_server_id: COORDINATOR,
                server_incarnation,
            }
        })
        .await
    }

    /// Waits until the coordinator ends the link.
    async fn expect_closed(&self) -> TestResult {
        let ended = tokio::time::timeout(std::time::Duration::from_secs(20), self.queue.ended());
        ended.await.map_err(|_| "link stayed open")?;
        Ok(())
    }
}

/// One scripted origin of an edge.
struct Origin {
    id: OriginId,
    generation: u64,
    sequence: u64,
    /// The first operation whose result the edge says that it needs.
    first_unanswered: u64,
    object_id: [u8; 32],
    session: Option<(SessionId, UserId)>,
}

impl Origin {
    fn new(seed: u8) -> Self {
        Self {
            id: OriginId::from_bytes([seed; 16]),
            generation: 0,
            sequence: 0,
            first_unanswered: 0,
            object_id: [0; 32],
            session: None,
        }
    }

    /// The next declaration names the session.
    fn advance_generation(&mut self) {
        self.generation += 1;
        self.sequence = 0;
        self.first_unanswered = 0;
    }

    fn record(&self, edge: &Edge) -> OriginRecord {
        OriginRecord {
            network_id: NETWORK,
            home_server_id: edge.server_id,
            server_incarnation: edge.incarnation,
            origin_id: self.id,
            generation: self.generation,
            session: self.session.map(|(session_id, user_id)| OriginSession {
                session_id,
                user_id,
            }),
            account: None,
        }
    }

    fn replay_key(&self, edge: &Edge) -> ReplayKey {
        ReplayKey {
            home_server_id: edge.server_id,
            server_incarnation: edge.incarnation,
            origin_id: self.id,
            origin_generation: self.generation,
            operation_sequence: self.sequence,
        }
    }
}

async fn declare(edge: &mut Edge, origin: &mut Origin, update: bool) -> TestResult<bool> {
    let encoded = origin.record(edge).to_object()?.encode_canonical()?;
    let bytes = encoded.as_slice().to_vec();
    let object_id = federation_object_id(&bytes);
    let descriptor = OriginDescriptor {
        coordinator_server_id: COORDINATOR,
        server_incarnation: edge.incarnation,
        origin_id: origin.id,
        generation: origin.generation,
        object_id,
    };
    edge.object(&bytes, |fragment| {
        if update {
            FederationFrame::OriginUpdate {
                descriptor,
                fragment,
            }
        } else {
            FederationFrame::OriginAdd {
                descriptor,
                fragment,
            }
        }
    })
    .await?;
    let mut ready = false;
    loop {
        match edge.next_wire_frame().await? {
            FederationFrame::OriginReady {
                edge_server_id,
                server_incarnation,
            } if edge_server_id == edge.server_id && server_incarnation == edge.incarnation => {
                ready = true
            }
            FederationFrame::OriginAck {
                origin_id,
                generation,
                object_id: acked,
                ..
            } if origin_id == origin.id && generation == origin.generation => {
                if acked != Some(object_id) {
                    return Err("origin ack named another object".into());
                }
                break;
            }
            frame @ FederationFrame::Event { .. } => {
                if edge.buffered_events.len() >= 4096 {
                    return Err("scripted replay ceiling".into());
                }
                edge.buffered_events.push_back(frame);
            }
            other => return Err(format!("expected origin ack, got {:?}", other.kind()).into()),
        }
    }
    origin.object_id = *object_id.as_bytes();
    Ok(ready)
}

/// Replays the origins and resumes from the edge's last acknowledged
/// cursor, returning the coordinator's FRESUME reply.
async fn synchronize(edge: &mut Edge, origins: &mut [&mut Origin]) -> TestResult<FederationFrame> {
    let cursor = match edge.last_ack {
        Some((delivery_sequence, event_id)) => agenc_relay_federation_wire::DeliveryCursor::At {
            delivery_sequence,
            event_id,
        },
        None => agenc_relay_federation_wire::DeliveryCursor::Empty,
    };
    edge.frame(FederationFrame::Resume {
        coordinator_server_id: COORDINATOR,
        projection_generation: edge.projection_generation,
        cursor,
    })
    .await?;
    let answer = edge.next_wire_frame().await?;
    if matches!(answer, FederationFrame::ResumeOk { .. }) {
        edge.origins(false).await?;
        let mut ready = false;
        for origin in origins.iter_mut() {
            ready |= declare(edge, origin, origin.generation > 0).await?;
        }
        edge.origins(true).await?;
        while !ready {
            let frame = edge.next_wire_frame().await?;
            if matches!(frame, FederationFrame::Event { .. }) {
                if edge.buffered_events.len() >= 4096 {
                    return Err("scripted replay ceiling".into());
                }
                edge.buffered_events.push_back(frame);
                continue;
            }
            if !matches!(frame, FederationFrame::OriginReady { edge_server_id, server_incarnation }
                if edge_server_id == edge.server_id && server_incarnation == edge.incarnation)
            {
                return Err(format!("expected coordinator READY, got {:?}", frame.kind()).into());
            }
            ready = true;
        }
    }
    Ok(answer)
}

/// Synchronizes and requires FRESUME OK.
async fn synchronize_ok(edge: &mut Edge, origins: &mut [&mut Origin]) -> TestResult {
    match synchronize(edge, origins).await? {
        FederationFrame::ResumeOk { .. } => Ok(()),
        other => Err(format!("expected FRESUME OK, got {:?}", other.kind()).into()),
    }
}

/// The decoded answer to one request.
struct Answer {
    header: ResultHeader,
    arm: ResultArm,
    /// What the client hears.
    lines: Vec<String>,
    bytes: Vec<u8>,
}

impl Answer {
    /// Whether one of the lines has this command or number.
    fn says(&self, word: &str) -> bool {
        let mut lines = self.lines.iter();
        lines.any(|line| line.split(' ').nth(1) == Some(word))
    }

    /// Whether the command was carried out and there is nothing to say about it.
    fn is_silent(&self) -> bool {
        matches!(self.arm, ResultArm::Answered) && self.lines.is_empty()
    }
}

async fn request(
    edge: &mut Edge,
    origin: &mut Origin,
    operation: &FederatedOperation,
) -> TestResult<Vec<u8>> {
    let request_id = RequestId::from_bytes({
        let mut id = [0_u8; 16];
        id[..8].copy_from_slice(&origin.sequence.to_be_bytes());
        id[8..].copy_from_slice(&origin.generation.to_be_bytes());
        // Test sequences stay far below 2^56, so the high byte is free to
        // keep request identities distinct across origins.
        id[0] = origin.id.as_bytes()[0];
        id
    });
    let header = RequestHeader {
        network_id: NETWORK,
        replay_key: origin.replay_key(edge),
        first_unanswered: origin.first_unanswered,
        request_id,
        opcode: operation.opcode(),
    };
    let object = header.build(&operation.to_object()?)?;
    let bytes = object.encode_canonical()?.as_slice().to_vec();
    send_request(edge, &header, &bytes).await?;
    Ok(bytes)
}

async fn send_request(edge: &mut Edge, header: &RequestHeader, bytes: &[u8]) -> TestResult {
    let descriptor = OperationDescriptor {
        addressed_server_id: COORDINATOR,
        server_incarnation: header.replay_key.server_incarnation,
        origin_id: header.replay_key.origin_id,
        origin_generation: header.replay_key.origin_generation,
        operation_sequence: header.replay_key.operation_sequence,
        request_id: header.request_id,
        object_id: federation_object_id(bytes),
    };
    edge.object(bytes, |fragment| FederationFrame::Request {
        descriptor,
        fragment,
    })
    .await
}

/// Reads frames until the result for the request arrives, acknowledging
/// every event in between and collecting them.
async fn answer(
    edge: &mut Edge,
    events: &mut Vec<(EventHeader, ProjectedEvent)>,
) -> TestResult<Answer> {
    loop {
        let (carrier, object) = edge.next_object().await?;
        match carrier {
            ObjectCarrier::Result(descriptor) => {
                assert_eq!(descriptor.addressed_server_id, edge.server_id);
                let result = ResultObject::read(object.as_slice(), &mut result_budget())?;
                let replies = result.replies()?.iter();
                let lines = replies.map(|reply| Ok(text_of(&reply_line(reply, RELAY)?)));
                return Ok(Answer {
                    lines: lines.collect::<TestResult<_>>()?,
                    header: result.header,
                    arm: result.arm,
                    bytes: object.as_slice().to_vec(),
                });
            }
            ObjectCarrier::Event(descriptor) => {
                events.push(decode_event(edge, descriptor.delivery_sequence, &object).await?);
            }
            _ => return Err("unexpected object from the coordinator".into()),
        }
    }
}

async fn decode_event(
    edge: &mut Edge,
    delivery_sequence: u64,
    object: &AssembledObject,
) -> TestResult<(EventHeader, ProjectedEvent)> {
    let mut budget = DecodeBudget::new(1 << 20, 4_096);
    let event = SchemaObject::decode_exact("FederationEvent", object.as_slice(), &mut budget)?;
    let header = EventHeader::from_object(&event)?;
    if header.delivery_sequence != delivery_sequence || header.target_server_id != edge.server_id {
        return Err("event descriptor disagrees with its object".into());
    }
    let arm = decode_event_arm(&event, &mut budget)?;
    let projected = projected_event_of(header.event_kind, &arm, &mut budget)?;
    edge.frame(FederationFrame::Ack {
        coordinator_server_id: COORDINATOR,
        delivery_sequence,
        event_id: header.event_id,
    })
    .await?;
    edge.last_ack = Some((delivery_sequence, header.event_id));
    Ok((header, projected))
}

async fn next_event(edge: &mut Edge) -> TestResult<(EventHeader, ProjectedEvent)> {
    let (carrier, object) = edge.next_object().await?;
    let ObjectCarrier::Event(descriptor) = carrier else {
        return Err("expected an event".into());
    };
    decode_event(edge, descriptor.delivery_sequence, &object).await
}

async fn run_coordinator<Driver, Output>(
    edges: &[PeerIdentity],
    driver: impl FnOnce(mpsc::Sender<FederationInbound>) -> Driver,
) -> TestResult<Output>
where
    Driver: Future<Output = TestResult<Output>>,
{
    let mut fixture =
        StateCoreFixture::with_federation_coordinator(varied_entropy(), edges.to_vec())?;
    let mut parts = fixture.take_run_parts()?;
    let (inbox, inbox_receiver) = mpsc::channel(8);
    let (federation, federation_receiver) = mpsc::channel(64);
    parts.state.install_federation_inbox(federation_receiver)?;
    let (_close_port, close_inbox) = connection_close_channel();
    let (lifecycle, lifecycle_receiver) = lifecycle_channel();
    let token = CancellationToken::root();
    let driven = async move {
        let output = driver(federation).await;
        let _stopped = lifecycle.request(LifecyclePhase::Stop).await;
        drop(inbox);
        output
    };
    let run = Box::pin(parts.state.run(
        inbox_receiver,
        close_inbox,
        lifecycle_receiver,
        parts.storage,
        parts.storage_reads,
        parts.checkpoints,
        parts.crypto,
        token,
    ));
    let (exit, output) = tokio::join!(run, driven);
    if !matches!(exit, StateCoreExit::Stopped) {
        return Err(format!("coordinator exited with {exit:?}").into());
    }
    output
}

/// Like `run_coordinator`, with the private admin port installed so the
/// driver can issue `PEER QUARANTINE` and read `STATS FEDERATION`.
async fn run_coordinator_with_admin<Driver, Output>(
    edges: &[PeerIdentity],
    driver: impl FnOnce(mpsc::Sender<FederationInbound>, AdminCorePort) -> Driver,
) -> TestResult<Output>
where
    Driver: Future<Output = TestResult<Output>>,
{
    let mut fixture =
        StateCoreFixture::with_federation_coordinator(varied_entropy(), edges.to_vec())?;
    let port = fixture.install_admin_port()?;
    let mut parts = fixture.take_run_parts()?;
    let (inbox, inbox_receiver) = mpsc::channel(8);
    let (federation, federation_receiver) = mpsc::channel(64);
    parts.state.install_federation_inbox(federation_receiver)?;
    let (_close_port, close_inbox) = connection_close_channel();
    let (lifecycle, lifecycle_receiver) = lifecycle_channel();
    let token = CancellationToken::root();
    let driven = async move {
        let output = driver(federation, port).await;
        let _stopped = lifecycle.request(LifecyclePhase::Stop).await;
        drop(inbox);
        output
    };
    let run = Box::pin(parts.state.run(
        inbox_receiver,
        close_inbox,
        lifecycle_receiver,
        parts.storage,
        parts.storage_reads,
        parts.checkpoints,
        parts.crypto,
        token,
    ));
    let (exit, output) = tokio::join!(run, driven);
    if !matches!(exit, StateCoreExit::Stopped) {
        return Err(format!("coordinator exited with {exit:?}").into());
    }
    output
}

#[tokio::test]
async fn an_operator_locks_an_edge_out_and_lets_it_in_again() -> TestResult {
    let peer = ServerId::from_bytes([49; 16]);
    let identity = peer_identity(peer, "edge.example");
    run_coordinator_with_admin(&[identity], |inbox, port| async move {
        let mut edge = Edge::new(inbox.clone(), 49);
        let mut origin = Origin::new(69);
        edge.establish().await?;
        synchronize_ok(&mut edge, &mut [&mut origin]).await?;
        let before = port
            .snapshot()
            .await
            .map_err(|failure| format!("{failure:?}"))?;
        assert_eq!(
            before.values(StatsSelector::Federation),
            &[1, 1, 0, 0, 0, 0]
        );
        let link = async || Ok::<_, AdminCoreFailure>(port.links().await?.get(&peer).copied());
        assert_eq!(link().await, Ok(Some(PeerLink::Up)));
        assert_eq!(port.lock_out(peer).await, Ok(()));
        edge.expect_closed().await?;
        assert_eq!(link().await, Ok(Some(PeerLink::Quarantined)));
        let after = port
            .snapshot()
            .await
            .map_err(|failure| format!("{failure:?}"))?;
        assert_eq!(after.values(StatsSelector::Federation), &[1, 0, 1, 0, 0, 0]);
        let mut again = Edge::new(inbox, 49);
        again.establish().await?;
        again.expect_closed().await?;
        assert_eq!(port.let_in(peer).await, Ok(()));
        assert_eq!(link().await, Ok(Some(PeerLink::Down)));
        Ok(())
    })
    .await
}

/// One message of a client that logs in without a device.
fn login(mechanism: LoginMechanism, first: bool, message: Vec<u8>) -> FederatedOperation {
    FederatedOperation::Login {
        mechanism,
        first,
        message: zeroize::Zeroizing::new(message),
        channel_binding: None,
    }
}

/// The first message of a login to an account that does not exist.
fn login_of_nobody() -> TestResult<FederatedOperation> {
    let (asked, _) = AccountClient::new(NETWORK)?.start_login("nobody", "correct horse battery")?;
    Ok(login(LoginMechanism::Password, true, asked.message))
}

/// A line of a client that is registered.
fn said(session_id: SessionId, line: &str) -> FederatedOperation {
    FederatedOperation::Command(ClientCommand {
        session_id,
        line: zeroize::Zeroizing::new(line.to_owned()),
        capabilities: "standard-replies".to_owned(),
        charged: true,
        channel_keys: 0,
        cursor: None,
    })
}

fn session_open(nickname: &str) -> FederatedOperation {
    FederatedOperation::SessionOpen {
        logged_in: false,
        nickname: nickname.to_owned(),
        realname: "Real Name".to_owned(),
    }
}

#[tokio::test]
async fn resync_del_hides_a_session_registered_before_origin_update() -> TestResult {
    let identity = peer_identity(ServerId::from_bytes([40; 16]), "edge.example");
    run_coordinator(&[identity], |inbox| async move {
        let mut edge = Edge::new(inbox, 40);
        let mut origin = Origin::new(60);
        edge.establish().await?;
        synchronize_ok(&mut edge, &mut [&mut origin]).await?;
        request(&mut edge, &mut origin, &session_open("unbound")).await?;
        let mut events = Vec::new();
        let accepted = answer(&mut edge, &mut events).await?;
        let ResultArm::SessionRegistered(registered) = accepted.arm else {
            return Err("registration refused".into());
        };
        edge.frame(FederationFrame::OriginDel {
            coordinator_server_id: COORDINATOR,
            server_incarnation: edge.incarnation,
            origin_id: origin.id,
            generation: 0,
            next_operation_sequence: 1,
        })
        .await?;
        assert!(matches!(
            edge.next_frame().await?,
            FederationFrame::OriginAck {
                object_id: None,
                ..
            }
        ));
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            loop {
                let (_, event) = next_event(&mut edge).await?;
                if let ProjectedEvent::SessionHidden { source, .. } = event
                    && source.user_id == registered.user_id
                {
                    return Ok::<(), Box<dyn Error>>(());
                }
            }
        })
        .await
        .map_err(|_| "DEL left the unbound registered session visible")??;
        Ok(())
    })
    .await
}

/// Opens a session for the origin and binds it through FORIGIN UPDATE.
async fn open_session(
    edge: &mut Edge,
    origin: &mut Origin,
    nickname: &str,
    events: &mut Vec<(EventHeader, ProjectedEvent)>,
) -> TestResult<(SessionId, UserId)> {
    request(edge, origin, &session_open(nickname)).await?;
    let answer = answer(edge, events).await?;
    let ResultArm::SessionRegistered(registered) = answer.arm else {
        return Err(format!(
            "expected session_registered, got {:?}",
            answer.header.result_kind
        )
        .into());
    };
    origin.sequence += 1;
    origin.session = Some((registered.session_id, registered.user_id));
    origin.advance_generation();
    declare(edge, origin, true).await?;
    Ok((registered.session_id, registered.user_id))
}

#[tokio::test]
async fn a_new_session_is_shown_before_its_request_is_answered() -> TestResult {
    let identity = peer_identity(ServerId::from_bytes([40; 16]), "edge.example");
    run_coordinator(&[identity], |inbox| async move {
        let mut edge = Edge::new(inbox, 40);
        let mut origin = Origin::new(60);
        edge.establish().await?;
        synchronize_ok(&mut edge, &mut [&mut origin]).await?;
        let mut events = Vec::new();
        let (session_id, user_id) =
            open_session(&mut edge, &mut origin, "alice", &mut events).await?;
        let [(visible, ProjectedEvent::SessionVisible(view))] = events.as_slice() else {
            return Err("the only event is not session_visible".into());
        };
        let projection = view
            .home_projection
            .as_ref()
            .ok_or("home edge lacks projection")?;
        assert_eq!(projection.session_id, session_id);
        assert_eq!(projection.user_id, user_id);
        assert_eq!(
            projection.session_revision.get(),
            visible.coordinator_state_generation
        );
        assert_eq!(visible.delivery_sequence, 0);
        Ok(())
    })
    .await
}

#[tokio::test]
async fn resync_coordinator_sends_ready_after_the_origin_reset_commits() -> TestResult {
    let peer = ServerId::from_bytes([40; 16]);
    run_coordinator(&[peer_identity(peer, "edge.example")], |inbox| async move {
        let mut edge = Edge::new(inbox, 40);
        edge.establish().await?;
        edge.frame(FederationFrame::Resume {
            coordinator_server_id: COORDINATOR,
            projection_generation: edge.projection_generation,
            cursor: agenc_relay_federation_wire::DeliveryCursor::Empty,
        })
        .await?;
        assert!(matches!(
            edge.next_frame().await?,
            FederationFrame::ResumeOk { .. }
        ));
        edge.origins(false).await?;
        edge.origins(true).await?;
        let answer =
            tokio::time::timeout(std::time::Duration::from_secs(2), edge.next_frame()).await;
        assert!(
            answer.is_ok(),
            "the coordinator must acknowledge origin readiness"
        );
        let frame = answer??;
        assert!(
            matches!(frame, FederationFrame::OriginReady { edge_server_id, server_incarnation }
            if edge_server_id == peer && server_incarnation == edge.incarnation)
        );
        Ok(())
    })
    .await
}

#[tokio::test]
async fn exact_duplicate_replays_identical_result_bytes_from_storage() -> TestResult {
    let identity = peer_identity(ServerId::from_bytes([41; 16]), "edge.example");
    run_coordinator(&[identity], |inbox| async move {
        let mut edge = Edge::new(inbox, 41);
        let mut origin = Origin::new(61);
        edge.establish().await?;
        synchronize_ok(&mut edge, &mut [&mut origin]).await?;
        let operation = session_open("bob");
        let bytes = request(&mut edge, &mut origin, &operation).await?;
        let mut events = Vec::new();
        let first = answer(&mut edge, &mut events).await?;
        let header = RequestHeader::from_object(&SchemaObject::decode_exact(
            "FederationRequest",
            &bytes,
            &mut DecodeBudget::new(1 << 20, 4_096),
        )?)?;
        send_request(&mut edge, &header, &bytes).await?;
        let mut replayed_events = Vec::new();
        let second = answer(&mut edge, &mut replayed_events).await?;
        assert!(
            replayed_events.is_empty(),
            "a replay produces no new events"
        );
        assert_eq!(first.bytes, second.bytes);
        assert_eq!(
            first.header.result_kind,
            FederationResultKind::SessionRegistered
        );
        Ok(())
    })
    .await
}

#[tokio::test]
async fn sequence_gap_closes_the_link() -> TestResult {
    let identity = peer_identity(ServerId::from_bytes([42; 16]), "edge.example");
    run_coordinator(&[identity], |inbox| async move {
        let mut edge = Edge::new(inbox, 42);
        let mut origin = Origin::new(62);
        edge.establish().await?;
        synchronize_ok(&mut edge, &mut [&mut origin]).await?;
        origin.sequence = 3;
        request(&mut edge, &mut origin, &session_open("carol")).await?;
        edge.expect_closed().await
    })
    .await
}

#[tokio::test]
async fn a_connection_speaks_only_for_its_own_session() -> TestResult {
    let identity = peer_identity(ServerId::from_bytes([43; 16]), "edge.example");
    run_coordinator(&[identity], |inbox| async move {
        let mut edge = Edge::new(inbox, 43);
        let mut origin = Origin::new(63);
        edge.establish().await?;
        synchronize_ok(&mut edge, &mut [&mut origin]).await?;
        let mut events = Vec::new();
        let (session, _) = open_session(&mut edge, &mut origin, "dave", &mut events).await?;
        let stranger = said(SessionId::from_bytes([1; 16]), "NICK eve");
        request(&mut edge, &mut origin, &stranger).await?;
        origin.sequence += 1;
        let refused = answer(&mut edge, &mut events).await?;
        assert!(matches!(
            refused.arm,
            ResultArm::Failed(PublicErrorCode::NOTALLOWED)
        ));
        request(&mut edge, &mut origin, &said(session, "NICK david")).await?;
        let renamed = answer(&mut edge, &mut events).await?;
        assert!(renamed.says("NICK"), "{:?}", renamed.lines);
        Ok(())
    })
    .await
}

#[tokio::test]
async fn joins_and_messages_project_across_two_edges() -> TestResult {
    let a = peer_identity(ServerId::from_bytes([44; 16]), "edge-a.example");
    let b = peer_identity(ServerId::from_bytes([45; 16]), "edge-b.example");
    run_coordinator(&[a, b], |inbox| async move {
        let mut edge_a = Edge::new(inbox.clone(), 44);
        let mut edge_b = Edge::new(inbox, 45);
        let mut origin_a = Origin::new(64);
        let mut origin_b = Origin::new(65);
        edge_a.establish().await?;
        edge_b.establish().await?;
        synchronize_ok(&mut edge_a, &mut [&mut origin_a]).await?;
        synchronize_ok(&mut edge_b, &mut [&mut origin_b]).await?;
        let mut events_a = Vec::new();
        let mut events_b = Vec::new();
        let (session_a, _) =
            open_session(&mut edge_a, &mut origin_a, "erin", &mut events_a).await?;
        let (session_b, _) =
            open_session(&mut edge_b, &mut origin_b, "frank", &mut events_b).await?;
        events_a.clear();
        events_b.clear();
        // Erin creates #chat.
        request(&mut edge_a, &mut origin_a, &said(session_a, "JOIN #chat")).await?;
        let joined = answer(&mut edge_a, &mut events_a).await?;
        assert!(joined.says("JOIN"), "{:?}", joined.lines);
        let kinds_a: Vec<_> = events_a
            .iter()
            .map(|(header, _)| header.event_kind)
            .collect();
        assert_eq!(
            kinds_a,
            vec![
                FederationEventKind::ChannelVisible,
                FederationEventKind::MemberJoined,
            ]
        );
        let channel_id = match events_a.first().map(|(_, event)| event) {
            Some(ProjectedEvent::ChannelVisible(detail)) => detail.channel_id,
            _ => return Err("expected channel_visible".into()),
        };
        events_a.clear();
        // Frank joins from the other edge; Erin's edge learns of the member.
        request(&mut edge_b, &mut origin_b, &said(session_b, "JOIN #chat")).await?;
        let joined_b = answer(&mut edge_b, &mut events_b).await?;
        origin_b.sequence += 1;
        assert!(joined_b.says("JOIN"), "{:?}", joined_b.lines);
        let (_, event) = next_event(&mut edge_a).await?;
        let ProjectedEvent::MemberJoined {
            view,
            home_session_revision,
            ..
        } = event
        else {
            return Err("edge a expected member_joined".into());
        };
        assert_eq!(view.membership.channel_id, channel_id);
        assert_eq!(view.source.nickname.presentation(), "frank");
        assert!(
            home_session_revision.is_none(),
            "frank is not homed on edge a"
        );
        // Frank speaks and Erin's edge receives the message.
        request(
            &mut edge_b,
            &mut origin_b,
            &said(session_b, "PRIVMSG #chat :hello erin"),
        )
        .await?;
        let mut spoke_events = Vec::new();
        let spoke = answer(&mut edge_b, &mut spoke_events).await?;
        assert!(spoke.is_silent(), "{:?}", spoke.lines);
        let (_, delivered) = next_event(&mut edge_a).await?;
        let ProjectedEvent::MessageDelivered(record) = delivered else {
            return Err("edge a expected message_delivered".into());
        };
        assert_eq!(record.body, "hello erin");
        assert_eq!(record.sender.nickname.presentation(), "frank");
        Ok(())
    })
    .await
}

/// The edge of a client can be behind the coordinator, which judges a command by what holds now.
#[tokio::test]
async fn commands_of_an_edge_that_lags_behind_are_carried_out() -> TestResult {
    let a = peer_identity(ServerId::from_bytes([46; 16]), "edge-a.example");
    let b = peer_identity(ServerId::from_bytes([47; 16]), "edge-b.example");
    run_coordinator(&[a, b], |inbox| async move {
        let mut edge_a = Edge::new(inbox.clone(), 46);
        let mut edge_b = Edge::new(inbox, 47);
        let mut origin_a = Origin::new(66);
        let mut origin_b = Origin::new(67);
        edge_a.establish().await?;
        edge_b.establish().await?;
        synchronize_ok(&mut edge_a, &mut [&mut origin_a]).await?;
        synchronize_ok(&mut edge_b, &mut [&mut origin_b]).await?;
        let mut events = Vec::new();
        let (gina, _) = open_session(&mut edge_a, &mut origin_a, "gina", &mut events).await?;
        let (hugo, _) = open_session(&mut edge_b, &mut origin_b, "hugo", &mut events).await?;
        join_channel(&mut edge_a, &mut origin_a, gina, "#lag").await?;
        join_channel(&mut edge_b, &mut origin_b, hugo, "#lag").await?;
        let commands = [
            ("TOPIC #lag :moved on", "TOPIC"),
            ("MODE #lag +i", "MODE"),
            ("INVITE hugo #elsewhere", "403"),
            ("KICK #lag hugo", "KICK"),
        ];
        // What Hugo says changes nothing that the coordinator would refuse a command for, and
        // Gina's edge does not read of it before her next command.
        for (turn, (command, reply)) in commands.into_iter().enumerate() {
            let spoken = said(hugo, &format!("PRIVMSG #lag :number {turn}"));
            request(&mut edge_b, &mut origin_b, &spoken).await?;
            origin_b.sequence += 1;
            let spoken = answer(&mut edge_b, &mut events).await?;
            assert!(spoken.is_silent(), "{:?}", spoken.lines);
            request(&mut edge_a, &mut origin_a, &said(gina, command)).await?;
            origin_a.sequence += 1;
            let changed = answer(&mut edge_a, &mut events).await?;
            assert!(changed.says(reply), "{command}: {:?}", changed.lines);
        }
        Ok(())
    })
    .await
}

#[tokio::test]
async fn wrong_acknowledgement_closes_the_link() -> TestResult {
    let identity = peer_identity(ServerId::from_bytes([46; 16]), "edge.example");
    run_coordinator(&[identity], |inbox| async move {
        let mut edge = Edge::new(inbox, 46);
        let mut origin = Origin::new(66);
        edge.establish().await?;
        synchronize_ok(&mut edge, &mut [&mut origin]).await?;
        request(&mut edge, &mut origin, &session_open("gina")).await?;
        // Read the first event without acknowledging it, then ack the wrong sequence.
        let (carrier, _) = edge.next_object().await?;
        assert!(matches!(carrier, ObjectCarrier::Event(_)));
        edge.frame(FederationFrame::Ack {
            coordinator_server_id: COORDINATOR,
            delivery_sequence: 7,
            event_id: agenc_relay_types::EventId::from_bytes([0; 16]),
        })
        .await?;
        edge.expect_closed().await
    })
    .await
}

#[tokio::test]
async fn session_close_hides_the_session_on_every_sharing_edge() -> TestResult {
    let a = peer_identity(ServerId::from_bytes([47; 16]), "edge-a.example");
    let b = peer_identity(ServerId::from_bytes([48; 16]), "edge-b.example");
    run_coordinator(&[a, b], |inbox| async move {
        let mut edge_a = Edge::new(inbox.clone(), 47);
        let mut edge_b = Edge::new(inbox, 48);
        let mut origin_a = Origin::new(67);
        let mut origin_b = Origin::new(68);
        edge_a.establish().await?;
        edge_b.establish().await?;
        synchronize_ok(&mut edge_a, &mut [&mut origin_a]).await?;
        synchronize_ok(&mut edge_b, &mut [&mut origin_b]).await?;
        let mut events_a = Vec::new();
        let mut events_b = Vec::new();
        let (session_a, _) =
            open_session(&mut edge_a, &mut origin_a, "hana", &mut events_a).await?;
        let (session_b, _) =
            open_session(&mut edge_b, &mut origin_b, "ivan", &mut events_b).await?;
        for (edge, origin, session) in [
            (&mut edge_a, &mut origin_a, session_a),
            (&mut edge_b, &mut origin_b, session_b),
        ] {
            request(edge, origin, &said(session, "JOIN #room")).await?;
            let _joined = answer(edge, &mut Vec::new()).await?;
            origin.sequence += 1;
        }
        // Edge a also sees Ivan join.
        let (_, joined) = next_event(&mut edge_a).await?;
        assert!(matches!(joined, ProjectedEvent::MemberJoined { .. }));
        // Ivan's connection ends.
        request(
            &mut edge_b,
            &mut origin_b,
            &FederatedOperation::SessionClose {
                session_id: session_b,
                reason: "bye, bye".to_owned(),
            },
        )
        .await?;
        let mut close_events = Vec::new();
        let closed = answer(&mut edge_b, &mut close_events).await?;
        assert_eq!(closed.header.result_kind, FederationResultKind::Answered);
        let (_, hidden) = next_event(&mut edge_a).await?;
        let ProjectedEvent::SessionHidden {
            source,
            channels,
            kind,
            reason,
            ..
        } = hidden
        else {
            return Err("edge a expected session_hidden".into());
        };
        assert_eq!(source.nickname.presentation(), "ivan");
        assert_eq!(channels.len(), 1);
        assert_eq!(
            kind,
            agenc_relay_domain::federation::SessionHideKind::ClientQuit
        );
        assert_eq!(reason, "bye, bye");
        Ok(())
    })
    .await
}

/// A deleted origin's session is hidden with the deletion. The edge's
/// session close normally precedes the DEL; when the link lost it or
/// storage refused it, the session would otherwise keep its nickname until
/// the next reset.
#[tokio::test]
async fn deleting_an_origin_hides_the_session_its_close_never_reached() -> TestResult {
    let a = peer_identity(ServerId::from_bytes([49; 16]), "edge-a.example");
    let b = peer_identity(ServerId::from_bytes([50; 16]), "edge-b.example");
    run_coordinator(&[a, b], |inbox| async move {
        let mut edge_a = Edge::new(inbox.clone(), 49);
        let mut edge_b = Edge::new(inbox, 50);
        let mut origin_a = Origin::new(69);
        let mut origin_b = Origin::new(70);
        edge_a.establish().await?;
        edge_b.establish().await?;
        synchronize_ok(&mut edge_a, &mut [&mut origin_a]).await?;
        synchronize_ok(&mut edge_b, &mut [&mut origin_b]).await?;
        let mut events_a = Vec::new();
        let mut events_b = Vec::new();
        open_session(&mut edge_a, &mut origin_a, "kira", &mut events_a).await?;
        open_session(&mut edge_b, &mut origin_b, "lior", &mut events_b).await?;
        drop(events_b);
        // Kira's connection ended and its close never arrived: only the DEL.
        edge_a
            .frame(FederationFrame::OriginDel {
                coordinator_server_id: COORDINATOR,
                server_incarnation: edge_a.incarnation,
                origin_id: origin_a.id,
                generation: origin_a.generation,
                next_operation_sequence: origin_a.sequence,
            })
            .await?;
        let ack = edge_a.next_frame().await?;
        assert!(
            matches!(
                ack,
                FederationFrame::OriginAck {
                    object_id: None,
                    ..
                }
            ),
            "{:?}",
            ack.kind()
        );
        // Kira's edge sees the session hidden as an expired origin.
        let (_, hidden) = next_event(&mut edge_a).await?;
        let ProjectedEvent::SessionHidden { source, kind, .. } = hidden else {
            return Err("edge a expected session_hidden".into());
        };
        assert_eq!(source.nickname.presentation(), "kira");
        assert_eq!(
            kind,
            agenc_relay_domain::federation::SessionHideKind::OriginExpired
        );
        Ok(())
    })
    .await
}

#[tokio::test]
async fn reconnect_replays_origins_and_continues_the_sequence() -> TestResult {
    let identity = peer_identity(ServerId::from_bytes([49; 16]), "edge.example");
    run_coordinator(&[identity], |inbox| async move {
        let mut edge = Edge::new(inbox, 49);
        let mut origin = Origin::new(69);
        edge.establish().await?;
        synchronize_ok(&mut edge, &mut [&mut origin]).await?;
        let mut events = Vec::new();
        let (session_id, _) = open_session(&mut edge, &mut origin, "june", &mut events).await?;
        edge.close().await?;
        edge.establish().await?;
        synchronize_ok(&mut edge, &mut [&mut origin]).await?;
        request(
            &mut edge,
            &mut origin,
            &said(session_id, "SETNAME :June Doe"),
        )
        .await?;
        let mut after = Vec::new();
        let renamed = answer(&mut edge, &mut after).await?;
        assert!(renamed.is_silent(), "{:?}", renamed.lines);
        let kinds = after.iter().map(|(header, _)| header.event_kind);
        assert!(kinds.eq([FederationEventKind::DisplayNameChanged]));
        assert_eq!(renamed.header.replay_key.origin_generation, 1);
        assert_eq!(renamed.header.replay_key.operation_sequence, 0);
        Ok(())
    })
    .await
}

/// Builds a coordinator outside the actor loop for exact timer assertions.
fn standalone_coordinator(peer: ServerId) -> FederationCoordinator {
    FederationCoordinator::new(
        CoordinatorConfig {
            network_id: NETWORK,
            server_id: COORDINATOR,
            server_name: COORDINATOR_NAME.to_owned(),
            recovery_epoch: RecoveryEpoch::from_bytes([34; 16]),
            query_cursor_key: [21; 32],
            process_nonce: [22; 16],
            outbox_bytes_per_edge: 1 << 20,
            outbox_objects_per_edge: 64,
        },
        &[peer_identity(peer, "edge.example")],
        std::sync::Arc::new(crate::test_support::TestChannelKeyVerifier),
        ChannelKeyVerifierRecord::new([7; 16], [1; 32]),
    )
}

#[tokio::test]
async fn resync_overflow_stops_further_outbox_reservations() -> TestResult {
    let peer = ServerId::from_bytes([50; 16]);
    let mut fixture = StateCoreFixture::with_federation_coordinator(
        varied_entropy(),
        vec![peer_identity(peer, "edge.example")],
    )?;
    let context = fixture.context_mut()?;
    let mut coordinator = standalone_coordinator(peer);
    coordinator.config.outbox_objects_per_edge = 0;
    let (handle, _queue) = link_queue(1 << 20);
    coordinator.inbound(
        context,
        established(1, peer, ServerIncarnation::from_bytes([51; 16]), handle),
    );
    outbox::deliver(
        &mut coordinator,
        context,
        vec![crate::state_core::projector::OutboundEvent {
            target: peer,
            projection_generation: 1,
            delivery_sequence: 0,
            event_id: agenc_relay_types::EventId::from_bytes([61; 16]),
            object_id: FederationHash32::from_bytes([62; 32]),
            encoded: vec![1; 128],
        }],
    );
    let opened = remote_session_seed(context, peer, "guest")?;
    let plan = context.domain().plan_session_opened(opened)?;
    let projected = context.federation().ok_or("projector")?.project(
        context.domain(),
        &plan,
        &agenc_relay_domain::federation::MutationContext::default(),
        &mut agenc_relay_testkit::ScriptedEntropy::new(varied_entropy())?,
        1,
        &crate::state_core::durable::DurableIndex::new(),
    )?;
    let (_, pending) = projected.ok_or("projection")?;
    assert_eq!(
        pending.event_count(),
        0,
        "a snapshot-required edge must not keep growing its durable outbox"
    );
    coordinator.continue_background(context);
    assert!(
        coordinator.pending.is_some(),
        "snapshot-required status needs a durable continuation"
    );
    Ok(())
}

#[tokio::test]
async fn resync_outbox_limit_fences_in_the_mutation_batch_before_append() -> TestResult {
    let peer = ServerId::from_bytes([50; 16]);
    let mut fixture = StateCoreFixture::with_federation_coordinator(
        varied_entropy(),
        vec![peer_identity(peer, "edge.example")],
    )?;
    let context = fixture.context_mut()?;
    let mut coordinator = standalone_coordinator(peer);
    coordinator.config.outbox_objects_per_edge = 0;
    let (handle, _queue) = link_queue(1 << 20);
    coordinator.inbound(
        context,
        established(1, peer, ServerIncarnation::from_bytes([51; 16]), handle),
    );
    let opened = remote_session_seed(context, peer, "guest")?;
    let plan = context.domain().plan_session_opened(opened)?;
    let (writes, pending) = context
        .federation()
        .ok_or("projector")?
        .project(
            context.domain(),
            &plan,
            &agenc_relay_domain::federation::MutationContext::default(),
            &mut agenc_relay_testkit::ScriptedEntropy::new(varied_entropy())?,
            1,
            &crate::state_core::durable::DurableIndex::new(),
        )?
        .ok_or("projection")?;
    assert_eq!(
        pending.event_count(),
        0,
        "the overflowing event must never be appended"
    );
    assert!(writes.iter().any(|write| matches!(write,
        crate::state_core::durable::RecordWrite::Put { table: TableId::FederationPeer, plaintext, .. }
        if agenc_relay_storage::PersistentRecordValue::decode(TableId::FederationPeer, plaintext)
            .ok().and_then(|value| FederationPeerRecord::decode(value.body()).ok())
            .is_some_and(|record| record.snapshot_required))), "the mutation must durably fence its target generation");
    let events = context
        .federation_mut()
        .ok_or("projector")?
        .committed(pending);
    outbox::deliver(&mut coordinator, context, events);
    assert!(
        coordinator
            .peers
            .get(&peer)
            .is_some_and(|state| state.live.is_none())
    );
    Ok(())
}

#[tokio::test]
async fn resync_startup_restores_the_outbox_ceiling() -> TestResult {
    let peer = ServerId::from_bytes([50; 16]);
    let records = vec![
        restored_peer_record(
            peer,
            ServerIncarnation::from_bytes([51; 16]),
            PeerPhase::Ready,
        )?,
        resync_outbox_record(peer)?,
    ];
    let mut fixture =
        StateCoreFixture::with_registration_router_and_records(varied_entropy(), records)?;
    let mut coordinator = standalone_coordinator(peer);
    coordinator.config.outbox_objects_per_edge = 0;
    fixture.restore_coordinator(&mut coordinator)?;
    assert!(
        coordinator
            .peers
            .get(&peer)
            .is_some_and(|state| state.outbox.snapshot_required),
        "restart must not erase retained outbox pressure"
    );
    Ok(())
}

#[tokio::test]
async fn resync_expired_request_fences_without_rewinding_the_origin() -> TestResult {
    let peer = ServerId::from_bytes([50; 16]);
    let mut fixture = StateCoreFixture::with_registration_router(varied_entropy())?;
    let context = fixture.context_mut()?;
    let mut coordinator = standalone_coordinator(peer);
    let (inbox, _receiver) = mpsc::channel(1);
    let mut edge = Edge::new(inbox, 50);
    let origin = Origin::new(72);
    let key = declared(&mut coordinator, context, &edge, &origin)?;
    for sequence in 0..3 {
        coordinator.origins.commit_request(
            OperationKey {
                origin: key,
                generation: 0,
                sequence,
            },
            RequestId::from_bytes([80 + u8::try_from(sequence)?; 16]),
        )?;
    }
    let (descriptor, bytes) = encoded_request(&edge, &origin, 73)?;
    inbound_object(&mut coordinator, context, &mut edge, &bytes, |fragment| {
        FederationFrame::Request {
            descriptor,
            fragment,
        }
    })?;
    let entry = coordinator.origins.origin(&key).ok_or("origin")?;
    assert_eq!(
        entry.status,
        agenc_relay_domain::federation::OriginStatus::Live
    );
    assert_eq!(entry.next_sequence, 3);
    assert!(context.is_storing(), "the fence waits for its own commit");
    fixture.commit_staged_batch().await?;
    coordinator.batch_applied(fixture.context_mut()?);
    let entry = coordinator.origins.origin(&key).ok_or("origin")?;
    assert_eq!(
        entry.status,
        agenc_relay_domain::federation::OriginStatus::Fenced
    );
    assert_eq!(entry.next_sequence, 3);
    Ok(())
}

#[tokio::test]
async fn a_refused_batch_lets_the_waiting_requests_go_on() -> TestResult {
    let peer = ServerId::from_bytes([50; 16]);
    let refused_peer = ServerId::from_bytes([52; 16]);
    let refused_incarnation = ServerIncarnation::from_bytes([53; 16]);
    let mut fixture = StateCoreFixture::with_registration_router(varied_entropy())?;
    let context = fixture.context_mut()?;
    let mut coordinator = standalone_coordinator_pair(peer, refused_peer);
    let (refused_handle, _refused_queue) = link_queue(1 << 20);
    coordinator.inbound(
        context,
        established(1, refused_peer, refused_incarnation, refused_handle),
    );
    let (inbox, _receiver) = mpsc::channel(1);
    let mut edge = Edge::new(inbox, 50);
    let origin = Origin::new(72);
    declared(&mut coordinator, context, &edge, &origin)?;
    enqueue(&mut coordinator, &mut edge, &origin, 73)?;
    // The owner has settled the first request's rejected batch. Its protocol
    // callback must now resume the different origin still waiting in RAM.
    coordinator.pending = Some(staged_request(refused_peer, refused_incarnation));
    coordinator.batch_rejected(context);
    assert!(context.is_storing(), "the waiting request must be staged");
    assert!(
        coordinator
            .peers
            .get(&peer)
            .is_some_and(|state| state.queued.is_empty())
    );
    assert!(
        matches!(coordinator.pending, Some(PendingCommit::Request { descriptor, .. })
        if descriptor.request_id == RequestId::from_bytes([73; 16]))
    );
    Ok(())
}

#[tokio::test]
async fn sessions_stay_until_the_batch_that_ends_them_is_stored() -> TestResult {
    let peer = ServerId::from_bytes([50; 16]);
    let mut fixture = StateCoreFixture::with_registration_router(varied_entropy())?;
    let mut coordinator = standalone_coordinator(peer);
    let user = host_session(&mut fixture, peer, "retained").await?;
    let context = fixture.context_mut()?;
    let state = coordinator.peers.get_mut(&peer).ok_or("peer")?;
    state.ending_sessions.push_back(user);
    coordinator.continue_background(context);
    assert!(matches!(coordinator.pending, Some(PendingCommit::Ended(_))));
    fixture
        .state_mut()?
        .reject_fixture_batch_before_submission(agenc_relay_storage::StorageError::QueueFull)?;
    let context = fixture.context_mut()?;
    coordinator.batch_rejected(context);
    let state = coordinator.peers.get(&peer).ok_or("peer")?;
    assert_eq!(state.ending_sessions, [user]);
    assert!(context.domain().session(user).is_some());
    coordinator.continue_background(context);
    fixture.commit_staged_batch().await?;
    coordinator.batch_applied(fixture.context_mut()?);
    let state = coordinator.peers.get(&peer).ok_or("peer")?;
    assert!(state.ending_sessions.is_empty());
    assert!(fixture.context_mut()?.domain().session(user).is_none());
    Ok(())
}

#[tokio::test]
async fn an_undecodable_outbox_row_refuses_the_start() -> TestResult {
    use agenc_relay_storage::federation_records::{
        OUTBOX_EVENT_KIND, OutboxEventRecord, outbox_key,
    };
    let peer = ServerId::from_bytes([50; 16]);
    let body = OutboxEventRecord {
        event_id: [61; 16],
        event_object_id: [62; 32],
        event_object: vec![1, 2, 3],
    }
    .encode()?;
    let value = PersistentRecordValue::new(
        TableId::EdgeOutbox,
        OUTBOX_EVENT_KIND,
        1,
        0,
        None,
        Vec::new(),
        body,
    )?
    .encode()?;
    let record = InitialStorageRecord::new(TableId::EdgeOutbox, outbox_key(peer, 0, 0)?, 1, value)?;
    let mut fixture =
        StateCoreFixture::with_registration_router_and_records(varied_entropy(), vec![record])?;
    let mut coordinator = standalone_coordinator(peer);
    let refusal = fixture
        .restore_coordinator_rows(&mut coordinator)?
        .err()
        .ok_or("an undecodable event was accepted")?;
    assert_eq!(refusal.table, TableId::EdgeOutbox);
    Ok(())
}

fn resync_outbox_record(peer: ServerId) -> TestResult<InitialStorageRecord> {
    use agenc_relay_storage::federation_records::{
        OUTBOX_EVENT_KIND, OutboxEventRecord, outbox_key,
    };
    let event = presence_event(UserId::from_bytes([62; 16]))?;
    let header = EventHeader {
        network_id: NETWORK,
        target_server_id: peer,
        projection_generation: 0,
        coordinator_state_generation: 1,
        delivery_sequence: 0,
        event_id: agenc_relay_types::EventId::from_bytes([61; 16]),
        event_kind: event.kind(),
    };
    let arm = crate::federation::codec::events::event_arm_object(&event)
        .map_err(|error| format!("{error:?}"))?;
    let bytes = header.build(&arm)?.encode_canonical()?.as_slice().to_vec();
    let body = OutboxEventRecord {
        event_id: *header.event_id.as_bytes(),
        event_object_id: *federation_object_id(&bytes).as_bytes(),
        event_object: bytes,
    }
    .encode()?;
    let value = PersistentRecordValue::new(
        TableId::EdgeOutbox,
        OUTBOX_EVENT_KIND,
        1,
        0,
        None,
        Vec::new(),
        body,
    )?
    .encode()?;
    Ok(InitialStorageRecord::new(
        TableId::EdgeOutbox,
        outbox_key(peer, 0, 0)?,
        1,
        value,
    )?)
}

/// The account service keeps its per-request results in the same table and
/// under the same record kind as coordinator results, keyed by the client's
/// 16-byte request id. They are not the federation's to judge.
#[tokio::test]
async fn resync_reload_leaves_account_service_results_to_their_owner() -> TestResult {
    let peer = ServerId::from_bytes([50; 16]);
    let incarnation = ServerIncarnation::from_bytes([51; 16]);
    let records = vec![
        restored_peer_record(peer, incarnation, PeerPhase::Ready)?,
        account_service_result_record()?,
    ];
    let mut fixture =
        StateCoreFixture::with_registration_router_and_records(varied_entropy(), records)?;
    let mut coordinator = standalone_coordinator(peer);
    fixture.restore_coordinator(&mut coordinator)?;
    assert!(coordinator.retained.is_empty());
    let (handle, _queue) = link_queue(1 << 20);
    coordinator.inbound(
        fixture.context_mut()?,
        established(1, peer, incarnation, handle),
    );
    assert!(
        coordinator
            .peers
            .get(&peer)
            .is_some_and(|state| state.live.is_some()),
        "the restored peer must link again"
    );
    Ok(())
}

/// Bytes shaped like the account service's request result: the coordinator's
/// record kind over a body that is not a coordinator result, under the
/// 16-byte client request id.
fn account_service_result_record() -> TestResult<InitialStorageRecord> {
    let body = agenc_relay_storage::ProtocolRecordBody::new(
        TableId::RequestResult,
        agenc_relay_storage::federation_records::COORDINATOR_RESULT_KIND,
        1,
        vec![7; 48],
    )?;
    let value = PersistentRecordValue::new(
        TableId::RequestResult,
        agenc_relay_storage::federation_records::COORDINATOR_RESULT_KIND,
        1,
        0,
        None,
        Vec::new(),
        body.encode()?,
    )?
    .encode()?;
    Ok(InitialStorageRecord::new(
        TableId::RequestResult,
        agenc_relay_storage::StoredKey::new(vec![41; 16])?,
        1,
        value,
    )?)
}

#[tokio::test]
async fn resync_restart_recovers_the_delivery_head_from_committed_outbox_rows() -> TestResult {
    let peer = ServerId::from_bytes([50; 16]);
    let incarnation = ServerIncarnation::from_bytes([51; 16]);
    let records = vec![
        restored_peer_record(peer, incarnation, PeerPhase::Ready)?,
        resync_outbox_record(peer)?,
    ];
    let mut fixture =
        StateCoreFixture::with_registration_router_and_records(varied_entropy(), records)?;
    let mut coordinator = standalone_coordinator(peer);
    fixture.restore_coordinator(&mut coordinator)?;
    let delivery = fixture
        .context_mut()?
        .federation()
        .and_then(|projector| projector.edge(peer))
        .ok_or("restored delivery")?;
    assert_eq!(
        delivery.next_delivery_sequence, 1,
        "never reuse a committed outbox key"
    );
    Ok(())
}

#[tokio::test]
async fn resync_refused_request_retires_the_link_without_consuming_its_sequence() -> TestResult {
    let peer = ServerId::from_bytes([50; 16]);
    let incarnation = ServerIncarnation::from_bytes([51; 16]);
    let mut fixture = StateCoreFixture::with_registration_router(varied_entropy())?;
    let context = fixture.context_mut()?;
    let mut coordinator = standalone_coordinator(peer);
    let (handle, _queue) = link_queue(1 << 20);
    coordinator.inbound(context, established(1, peer, incarnation, handle));
    coordinator.pending = Some(staged_request(peer, incarnation));
    coordinator.batch_rejected(context);
    assert!(
        coordinator
            .peers
            .get(&peer)
            .is_some_and(|state| state.live.is_none()),
        "the edge must retain and resend the exact refused request"
    );
    assert!(coordinator.retained.is_empty());
    assert!(!context.is_storing());
    Ok(())
}

fn established(
    link: u64,
    peer: ServerId,
    incarnation: ServerIncarnation,
    handle: LinkHandle,
) -> FederationInbound {
    FederationInbound {
        link: LinkId::new(link),
        peer,
        event: LinkEvent::Established {
            session: LinkSession {
                link: LinkId::new(link),
                peer,
                peer_incarnation: incarnation,
                peer_recovery_epoch: RecoveryEpoch::from_bytes([0; 16]),
            },
            handle,
        },
        charge: None,
    }
}

/// The edge has resumed and has every event.
fn deliver_live(coordinator: &mut FederationCoordinator, peer: ServerId) -> TestResult {
    let state = coordinator.peers.get_mut(&peer).ok_or("peer")?;
    state.delivery = outbox::Delivery::Live;
    Ok(())
}

/// Links `edge`, which has every event, and declares `origin` without the frames that do so.
fn declared(
    coordinator: &mut FederationCoordinator,
    context: &mut StateCoreContext,
    edge: &Edge,
    origin: &Origin,
) -> TestResult<OriginKey> {
    let peer = edge.server_id;
    coordinator.inbound(
        context,
        established(edge.link.get(), peer, edge.incarnation, edge.handle.clone()),
    );
    deliver_live(coordinator, peer)?;
    coordinator.origins.reset(peer, edge.incarnation)?;
    let record = origin.record(edge);
    let bytes = record.to_object()?.encode_canonical()?.as_slice().to_vec();
    let key = OriginKey {
        home_server_id: peer,
        server_incarnation: edge.incarnation,
        origin_id: origin.id,
    };
    let declaration = agenc_relay_domain::federation::OriginDeclaration {
        origin: key,
        generation: 0,
        principal: agenc_relay_domain::federation::OriginPrincipal::UNREGISTERED,
        object_id: *federation_object_id(&bytes).as_bytes(),
    };
    if let Some(entry) = coordinator.origins.proposed_addition(&declaration)? {
        coordinator.origins.restore_origin(key, entry);
    }
    let held = coordinator.held_origins.entry(key).or_default();
    held.declaration = bytes;
    coordinator
        .origins
        .declarations_ended(peer, edge.incarnation)?;
    coordinator.origins.ready(peer, edge.incarnation)?;
    Ok(key)
}

fn reset_frame(link: u64, peer: ServerId, incarnation: ServerIncarnation) -> FederationInbound {
    FederationInbound {
        link: LinkId::new(link),
        peer,
        event: LinkEvent::Frame(FederationFrame::OriginReset {
            coordinator_server_id: COORDINATOR,
            server_incarnation: incarnation,
        }),
        charge: None,
    }
}

fn end_frame(link: u64, peer: ServerId, incarnation: ServerIncarnation) -> FederationInbound {
    FederationInbound {
        link: LinkId::new(link),
        peer,
        event: LinkEvent::Frame(FederationFrame::OriginEnd {
            coordinator_server_id: COORDINATOR,
            server_incarnation: incarnation,
        }),
        charge: None,
    }
}

fn closed(link: u64, peer: ServerId) -> FederationInbound {
    FederationInbound {
        link: LinkId::new(link),
        peer,
        event: LinkEvent::Closed,
        charge: None,
    }
}

/// Opens one session hosted by `peer`.
async fn host_session(
    fixture: &mut StateCoreFixture,
    peer: ServerId,
    nickname: &str,
) -> TestResult<UserId> {
    let context = fixture.context_mut()?;
    let seed = remote_session_seed(context, peer, nickname)?;
    let user_id = seed.user_id;
    let plan = context.domain().plan_session_opened(seed)?;
    fixture.store_plan(plan).await?;
    Ok(user_id)
}

/// The exclusive end of a grace interval that starts now.
fn grace_deadline(
    context: &crate::state_core::StateCoreContext,
) -> TestResult<agenc_relay_types::MonotonicTick> {
    Ok(context
        .now()
        .checked_add(ORIGIN_DISCONNECT_GRACE_SECONDS.saturating_mul(1_000))?)
}

/// Pops the next timer of the coordinator. The router of the fixture has a timer of its own.
fn pop_timer(
    context: &mut crate::state_core::StateCoreContext,
    until: agenc_relay_types::MonotonicTick,
) -> Option<crate::state_core::timers::TimerEntry> {
    use crate::state_core::timers::TimerKind;
    let timers = context.timers_mut();
    std::iter::from_fn(|| timers.pop_due(until))
        .find(|entry| entry.kind != TimerKind::ConversationSweep)
}

/// Pops the grace timer of `peer`, which must be a fresh full interval:
/// `deadline` is that interval measured from now, and the scheduled one was
/// measured a moment earlier, so it lands in the last millisecond before it.
fn pop_grace_timer(
    context: &mut crate::state_core::StateCoreContext,
    peer: ServerId,
    deadline: agenc_relay_types::MonotonicTick,
) -> TestResult<crate::state_core::timers::TimerEntry> {
    use crate::state_core::timers::{TimedId, TimerKind};
    let entry = pop_timer(context, deadline).ok_or("no grace timer was scheduled")?;
    assert_eq!(entry.kind, TimerKind::FederationGrace);
    assert_eq!(entry.id, TimedId::Peer(peer));
    let earliest = deadline
        .get()
        .checked_sub(GRACE_SCHEDULING_TOLERANCE_MILLIS)
        .ok_or("grace deadline underflow")?;
    assert!(
        entry.deadline <= deadline && entry.deadline.get() >= earliest,
        "the grace interval must be fresh: {:?} outside {earliest}..={:?}",
        entry.deadline,
        deadline
    );
    Ok(entry)
}

/// The clock may advance between scheduling a grace timer and recomputing
/// its deadline in a test; a fresh interval stays within this much of it.
const GRACE_SCHEDULING_TOLERANCE_MILLIS: u64 = 250;

#[tokio::test]
async fn synchronous_grace_expiry_hides_every_hosted_session() -> TestResult {
    let peer = ServerId::from_bytes([50; 16]);
    let mut fixture = StateCoreFixture::with_registration_router(varied_entropy())?;
    let context = fixture.context_mut()?;
    let mut coordinator = standalone_coordinator(peer);
    let (handle, _queue) = link_queue(1 << 20);
    let incarnation = ServerIncarnation::from_bytes([51; 16]);
    coordinator.inbound(context, established(1, peer, incarnation, handle));
    synchronized_peer_fixture(&mut coordinator, peer, incarnation)?;
    // A session hosted by the edge exists in the live domain.
    let user_id = host_session(&mut fixture, peer, "kate").await?;
    let context = fixture.context_mut()?;
    coordinator.inbound(context, closed(1, peer));
    let deadline = grace_deadline(context)?;
    let entry = pop_grace_timer(context, peer, deadline)?;
    let handled = coordinator.timer_fired(context, entry);
    assert!(handled);
    assert_eq!(coordinator.counters().sessions_expired, 0);
    assert!(
        context.is_storing(),
        "the authority fence is staged before cleanup"
    );
    assert!(
        context.domain().session(user_id).is_some(),
        "the session hides only after commit"
    );
    Ok(())
}

#[tokio::test]
async fn a_link_that_returns_before_its_grace_passes_is_not_fenced() -> TestResult {
    let peer = ServerId::from_bytes([50; 16]);
    let mut fixture = StateCoreFixture::with_registration_router(varied_entropy())?;
    let context = fixture.context_mut()?;
    let mut coordinator = standalone_coordinator(peer);
    let incarnation = ServerIncarnation::from_bytes([51; 16]);
    let (handle, _queue) = link_queue(1 << 20);
    coordinator.inbound(context, established(1, peer, incarnation, handle));
    synchronized_peer_fixture(&mut coordinator, peer, incarnation)?;
    let user_id = host_session(&mut fixture, peer, "kate").await?;
    let context = fixture.context_mut()?;
    // The link drops: a disconnect grace interval starts.
    coordinator.inbound(context, closed(1, peer));
    let deadline = grace_deadline(context)?;
    let entry = pop_grace_timer(context, peer, deadline)?;
    // The same incarnation reconnects before the grace passes. A link that is
    // back but resyncs slowly must not be fenced as if it were gone.
    let (handle_again, _queue_again) = link_queue(1 << 20);
    coordinator.inbound(context, established(2, peer, incarnation, handle_again));
    // The stale grace, fired now, finds no pending interval and fences nothing.
    let handled = coordinator.timer_fired(context, entry);
    assert!(handled);
    assert!(
        !context.is_storing(),
        "a reconnected edge must not stage an authority fence from its previous link's grace"
    );
    assert_eq!(coordinator.counters().sessions_expired, 0);
    assert!(
        context.domain().session(user_id).is_some(),
        "the hosted session survives the returned link"
    );
    Ok(())
}

#[tokio::test]
async fn a_closed_queue_retires_the_link_without_a_violation() -> TestResult {
    let peer = ServerId::from_bytes([50; 16]);
    let mut fixture = StateCoreFixture::with_registration_router(varied_entropy())?;
    let context = fixture.context_mut()?;
    let mut coordinator = standalone_coordinator(peer);
    let incarnation = ServerIncarnation::from_bytes([51; 16]);
    // The link task is already gone when the coordinator first writes.
    let (handle, queue) = link_queue(1 << 20);
    drop(queue);
    coordinator.inbound(context, established(1, peer, incarnation, handle));
    synchronized_peer_fixture(&mut coordinator, peer, incarnation)?;
    coordinator.inbound(
        context,
        FederationInbound {
            link: LinkId::new(1),
            peer,
            event: LinkEvent::Frame(FederationFrame::Resume {
                coordinator_server_id: COORDINATOR,
                projection_generation: 1,
                cursor: agenc_relay_federation_wire::DeliveryCursor::Empty,
            }),
            charge: None,
        },
    );
    assert_eq!(coordinator.counters().violations, 0);
    // The refused FRESUME OK retired the link at once: grace is running.
    let deadline = grace_deadline(context)?;
    let _entry = pop_grace_timer(context, peer, deadline)?;
    // The owner's own Closed event then finds nothing live.
    coordinator.inbound(context, closed(1, peer));
    assert_eq!(coordinator.counters().violations, 0);
    assert!(pop_timer(context, deadline).is_none());
    Ok(())
}

#[tokio::test]
async fn a_closed_queue_under_a_snapshot_announcement_is_not_a_violation() -> TestResult {
    let peer = ServerId::from_bytes([50; 16]);
    let mut fixture = StateCoreFixture::with_registration_router(varied_entropy())?;
    let context = fixture.context_mut()?;
    let mut coordinator = standalone_coordinator(peer);
    let incarnation = ServerIncarnation::from_bytes([51; 16]);
    let (handle, queue) = link_queue(1 << 20);
    drop(queue);
    coordinator.inbound(context, established(1, peer, incarnation, handle));
    synchronized_peer_fixture(&mut coordinator, peer, incarnation)?;
    // A generation the coordinator does not retain forces the snapshot route.
    coordinator.inbound(
        context,
        FederationInbound {
            link: LinkId::new(1),
            peer,
            event: LinkEvent::Frame(FederationFrame::Resume {
                coordinator_server_id: COORDINATOR,
                projection_generation: 0,
                cursor: agenc_relay_federation_wire::DeliveryCursor::Empty,
            }),
            charge: None,
        },
    );
    fixture.commit_staged_batch().await?;
    let context = fixture.context_mut()?;
    coordinator.batch_applied(context);
    assert_eq!(coordinator.counters().violations, 0);
    assert!(!context.is_storing(), "no row is written for a dead link");
    let deadline = grace_deadline(context)?;
    let _entry = pop_grace_timer(context, peer, deadline)?;
    Ok(())
}

#[tokio::test]
async fn a_refused_record_of_ready_retires_the_link_instead_of_waiting_for_expiry() -> TestResult {
    let peer = ServerId::from_bytes([50; 16]);
    let mut fixture = StateCoreFixture::with_registration_router(varied_entropy())?;
    let context = fixture.context_mut()?;
    let mut coordinator = standalone_coordinator(peer);
    let incarnation = ServerIncarnation::from_bytes([51; 16]);
    let (handle, mut queue) = link_queue(1 << 20);
    coordinator.inbound(context, established(1, peer, incarnation, handle));
    synchronized_peer_fixture(&mut coordinator, peer, incarnation)?;
    // A generation the coordinator does not retain forces the snapshot route.
    coordinator.inbound(
        context,
        FederationInbound {
            link: LinkId::new(1),
            peer,
            event: LinkEvent::Frame(FederationFrame::Resume {
                coordinator_server_id: COORDINATOR,
                projection_generation: 0,
                cursor: agenc_relay_federation_wire::DeliveryCursor::Empty,
            }),
            charge: None,
        },
    );
    fixture.commit_staged_batch().await?;
    let context = fixture.context_mut()?;
    coordinator.batch_applied(context);
    assert_eq!(coordinator.counters().violations, 0);
    let mut identity = None;
    for expected in ["FRESUME SNAPSHOT", "FSNAPSHOT BEGIN", "FSNAPSHOT END"] {
        let line = queue
            .recv()
            .await
            .ok_or("the announcement was not queued")?;
        let text = line.as_str().trim_end_matches("\r\n").to_owned();
        let frame =
            parse_frame(&text, COORDINATOR_NAME).map_err(|error| format!("{error:?}: {text}"))?;
        let announced = match frame {
            FederationFrame::ResumeSnapshot { .. } => "FRESUME SNAPSHOT",
            FederationFrame::SnapshotBegin {
                identity: begun, ..
            } => {
                identity = Some(begun);
                "FSNAPSHOT BEGIN"
            }
            FederationFrame::SnapshotEnd { .. } => "FSNAPSHOT END",
            _ => "another frame",
        };
        assert_eq!(announced, expected, "{text}");
    }
    let identity = identity.ok_or("FSNAPSHOT BEGIN carried no identity")?;
    coordinator.inbound(
        context,
        FederationInbound {
            link: LinkId::new(1),
            peer,
            event: LinkEvent::Frame(FederationFrame::SnapshotReady {
                coordinator_server_id: COORDINATOR,
                identity,
            }),
            charge: None,
        },
    );
    // Storage refuses the record of READY, as it does under disk pressure. No
    // later event stages it again, so the coordinator must retire the link
    // instead of leaving the edge in the snapshot phase for the whole token
    // lifetime.
    assert!(matches!(
        coordinator.pending,
        Some(PendingCommit::SnapshotReady { .. })
    ));
    coordinator.batch_rejected(context);
    assert_eq!(coordinator.counters().violations, 1);
    let state = coordinator.peers.get(&peer).ok_or("peer state missing")?;
    assert!(
        state.snapshot.is_none(),
        "the unfinished generation is dropped"
    );
    assert!(state.live.is_none(), "the link is retired");
    let closed = tokio::time::timeout(std::time::Duration::from_secs(5), queue.recv())
        .await
        .map_err(|_| "the link writer received no close request")?;
    assert!(closed.is_none(), "the close request ends the queue");
    // Grace runs for the peer and the snapshot expiry no longer waits.
    let deadline = grace_deadline(context)?;
    let _entry = pop_grace_timer(context, peer, deadline)?;
    let mut due = std::iter::from_fn(|| {
        let end = agenc_relay_types::MonotonicTick::from_ticks(u64::MAX / 2);
        pop_timer(context, end)
    });
    assert!(
        !due.any(|entry| entry.id == crate::state_core::timers::TimedId::Peer(peer)),
        "the snapshot expiry timer is cancelled with its generation"
    );
    Ok(())
}

/// A request batch the coordinator staged for `peer` on link 1 at origin
/// sequence 3, as it waits for the storage receipt.
fn staged_request(peer: ServerId, incarnation: ServerIncarnation) -> PendingCommit {
    let origin_id = OriginId::from_bytes([77; 16]);
    let request_id = RequestId::from_bytes([78; 16]);
    PendingCommit::Request {
        opened: None,
        change: None,
        query: None,
        peer,
        link: LinkId::new(1),
        key: OperationKey {
            origin: OriginKey {
                home_server_id: peer,
                server_incarnation: incarnation,
                origin_id,
            },
            generation: 1,
            sequence: 3,
        },
        request_object_id: FederationHash32::from_bytes([79; 32]),
        result: Vec::new(),
        descriptor: OperationDescriptor {
            addressed_server_id: COORDINATOR,
            server_incarnation: incarnation,
            origin_id,
            origin_generation: 1,
            operation_sequence: 3,
            request_id,
            object_id: FederationHash32::from_bytes([79; 32]),
        },
        received: Vec::new(),
        charge: None,
    }
}

/// Hands the coordinator one object as if the link had assembled it.
fn inbound_object(
    coordinator: &mut FederationCoordinator,
    context: &mut StateCoreContext,
    edge: &mut Edge,
    encoded: &[u8],
    frame: impl Fn(agenc_relay_federation_wire::FederationFragment) -> FederationFrame,
) -> TestResult {
    let (carrier, object) = edge.assemble(encoded, frame)?;
    coordinator.inbound(
        context,
        FederationInbound {
            link: edge.link,
            peer: edge.server_id,
            event: LinkEvent::Object { carrier, object },
            charge: None,
        },
    );
    Ok(())
}

#[tokio::test]
async fn a_request_waits_while_another_router_has_a_batch_open() -> TestResult {
    let peer = ServerId::from_bytes([50; 16]);
    let mut fixture = StateCoreFixture::with_registration_router(varied_entropy())?;
    let context = fixture.context_mut()?;
    let mut coordinator = standalone_coordinator(peer);
    let (unused_inbox, _unused_receiver) = mpsc::channel(1);
    let mut edge = Edge::new(unused_inbox, 50);
    let origin = Origin::new(70);
    coordinator.inbound(
        context,
        established(50, peer, edge.incarnation, edge.handle.clone()),
    );
    coordinator.origins.reset(peer, edge.incarnation)?;
    // The origin declaration stages its acknowledgement row; the
    // coordinator's own slot frees when that batch applies, but the plan
    // stays open in the state core, as another router's plan would.
    let encoded = origin.record(&edge).to_object()?.encode_canonical()?;
    let bytes = encoded.as_slice().to_vec();
    let descriptor = OriginDescriptor {
        coordinator_server_id: COORDINATOR,
        server_incarnation: edge.incarnation,
        origin_id: origin.id,
        generation: origin.generation,
        object_id: federation_object_id(&bytes),
    };
    inbound_object(&mut coordinator, context, &mut edge, &bytes, |fragment| {
        FederationFrame::OriginAdd {
            descriptor,
            fragment,
        }
    })?;
    coordinator.batch_applied(context);
    assert!(coordinator.pending.is_none());
    assert!(context.is_storing(), "the acknowledgement row stays staged");
    let acked = edge.next_frame().await?;
    assert!(matches!(acked, FederationFrame::OriginAck { .. }));
    coordinator
        .origins
        .declarations_ended(peer, edge.incarnation)?;
    coordinator.origins.ready(peer, edge.incarnation)?;
    let operation = session_open("olga");
    let request_id = RequestId::from_bytes([71; 16]);
    let header = RequestHeader {
        network_id: NETWORK,
        replay_key: origin.replay_key(&edge),
        first_unanswered: 0,
        request_id,
        opcode: operation.opcode(),
    };
    let object = header.build(&operation.to_object()?)?;
    let bytes = object.encode_canonical()?.as_slice().to_vec();
    let descriptor = OperationDescriptor {
        addressed_server_id: COORDINATOR,
        server_incarnation: edge.incarnation,
        origin_id: origin.id,
        origin_generation: origin.generation,
        operation_sequence: origin.sequence,
        request_id,
        object_id: federation_object_id(&bytes),
    };
    inbound_object(&mut coordinator, context, &mut edge, &bytes, |fragment| {
        FederationFrame::Request {
            descriptor,
            fragment,
        }
    })?;
    // The request waits for the open batch instead of planning against a
    // state that is about to change and being refused as busy: link traffic
    // waits in the backlog while any router's batch is open.
    assert_eq!(coordinator.backlog.len(), 1, "the request waits");
    let state = coordinator.peers.get(&peer).ok_or("peer state missing")?;
    assert!(state.queued.is_empty(), "the request is not yet planned");
    assert!(state.live.is_some(), "the link stays live");
    assert_eq!(coordinator.counters().violations, 0);
    let answered =
        tokio::time::timeout(std::time::Duration::from_millis(500), edge.next_frame()).await;
    assert!(
        answered.is_err(),
        "nothing is answered while the batch is open"
    );
    Ok(())
}

/// A coordinator with two configured edges and no running loop.
fn standalone_coordinator_pair(first: ServerId, second: ServerId) -> FederationCoordinator {
    FederationCoordinator::new(
        CoordinatorConfig {
            network_id: NETWORK,
            server_id: COORDINATOR,
            server_name: COORDINATOR_NAME.to_owned(),
            recovery_epoch: RecoveryEpoch::from_bytes([34; 16]),
            query_cursor_key: [21; 32],
            process_nonce: [22; 16],
            outbox_bytes_per_edge: 1 << 20,
            outbox_objects_per_edge: 64,
        },
        &[
            peer_identity(first, "edge-a.example"),
            peer_identity(second, "edge-b.example"),
        ],
        std::sync::Arc::new(crate::test_support::TestChannelKeyVerifier),
        ChannelKeyVerifierRecord::new([7; 16], [1; 32]),
    )
}

/// An encoded session-open request from `origin` at its current sequence,
/// with the descriptor its link would carry.
fn encoded_request(
    edge: &Edge,
    origin: &Origin,
    seed: u8,
) -> TestResult<(OperationDescriptor, Vec<u8>)> {
    encoded_operation(edge, origin, seed, &session_open("queued"))
}

/// The request for `operation` from `origin` at its current sequence, with
/// the descriptor its link would carry.
fn encoded_operation(
    edge: &Edge,
    origin: &Origin,
    seed: u8,
    operation: &FederatedOperation,
) -> TestResult<(OperationDescriptor, Vec<u8>)> {
    let request_id = RequestId::from_bytes([seed; 16]);
    let header = RequestHeader {
        network_id: NETWORK,
        replay_key: origin.replay_key(edge),
        first_unanswered: 0,
        request_id,
        opcode: operation.opcode(),
    };
    let object = header.build(&operation.to_object()?)?;
    let bytes = object.encode_canonical()?.as_slice().to_vec();
    let descriptor = OperationDescriptor {
        addressed_server_id: COORDINATOR,
        server_incarnation: edge.incarnation,
        origin_id: origin.id,
        origin_generation: origin.generation,
        operation_sequence: origin.sequence,
        request_id,
        object_id: federation_object_id(&bytes),
    };
    Ok((descriptor, bytes))
}

/// Places one already-assembled request in the queue of `edge`.
fn enqueue(
    coordinator: &mut FederationCoordinator,
    edge: &mut Edge,
    origin: &Origin,
    seed: u8,
) -> TestResult {
    let (descriptor, bytes) = encoded_request(edge, origin, seed)?;
    let (_, object) = edge.assemble(&bytes, |fragment| FederationFrame::Request {
        descriptor,
        fragment,
    })?;
    coordinator
        .peers
        .get_mut(&edge.server_id)
        .ok_or("peer state missing")?
        .queued
        .push_back(QueuedRequest {
            link: edge.link,
            descriptor,
            object,
            charge: None,
        });
    Ok(())
}

/// A coordinator with a live link to each of two edges.
fn coordinator_of_two(context: &mut StateCoreContext, edges: [&Edge; 2]) -> FederationCoordinator {
    let mut coordinator = standalone_coordinator_pair(edges[0].server_id, edges[1].server_id);
    for edge in edges {
        let link = u64::from(edge.server_id.as_bytes()[0]);
        coordinator.inbound(
            context,
            established(link, edge.server_id, edge.incarnation, edge.handle.clone()),
        );
        coordinator.inbound(context, reset_frame(link, edge.server_id, edge.incarnation));
    }
    coordinator
}

#[tokio::test]
async fn edges_take_turns_with_their_queued_requests() -> TestResult {
    let mut fixture = StateCoreFixture::with_registration_router(varied_entropy())?;
    let (unused_inbox, _unused_receiver) = mpsc::channel(1);
    let mut busy = Edge::new(unused_inbox.clone(), 50);
    let mut other = Edge::new(unused_inbox, 60);
    let mut coordinator = coordinator_of_two(fixture.context_mut()?, [&busy, &other]);
    for seed in [77, 78, 79] {
        enqueue(&mut coordinator, &mut busy, &Origin::new(75), seed)?;
    }
    enqueue(&mut coordinator, &mut other, &Origin::new(76), 80)?;
    let mut turns = Vec::new();
    while let Some((peer, intake::Turn::Request(queued))) = intake::next_turn(&mut coordinator) {
        coordinator.drain_cursor = Some(peer);
        turns.push((peer, queued.descriptor.request_id));
    }
    let turn = |edge: &Edge, seed| (edge.server_id, RequestId::from_bytes([seed; 16]));
    assert_eq!(
        turns,
        [
            turn(&busy, 77),
            turn(&other, 80),
            turn(&busy, 78),
            turn(&busy, 79),
        ]
    );
    Ok(())
}

#[tokio::test]
async fn a_link_that_ends_or_is_replaced_takes_its_queued_requests_along() -> TestResult {
    let mut fixture = StateCoreFixture::with_registration_router(varied_entropy())?;
    let (unused_inbox, _unused_receiver) = mpsc::channel(1);
    let mut ended = Edge::new(unused_inbox.clone(), 50);
    let mut replaced = Edge::new(unused_inbox, 60);
    let mut coordinator = coordinator_of_two(fixture.context_mut()?, [&ended, &replaced]);
    enqueue(&mut coordinator, &mut ended, &Origin::new(75), 77)?;
    enqueue(&mut coordinator, &mut replaced, &Origin::new(76), 78)?;
    let context = fixture.context_mut()?;
    coordinator.inbound(context, closed(50, ended.server_id));
    coordinator.inbound(
        context,
        established(
            61,
            replaced.server_id,
            replaced.incarnation,
            replaced.handle.clone(),
        ),
    );
    assert!(intake::next_turn(&mut coordinator).is_none());
    Ok(())
}

#[tokio::test]
async fn a_new_incarnation_hides_the_sessions_of_the_previous_one() -> TestResult {
    let peer = ServerId::from_bytes([50; 16]);
    let mut fixture = StateCoreFixture::with_registration_router(varied_entropy())?;
    let context = fixture.context_mut()?;
    let mut coordinator = standalone_coordinator(peer);
    let first = ServerIncarnation::from_bytes([51; 16]);
    let second = ServerIncarnation::from_bytes([52; 16]);
    let (handle, _queue) = link_queue(1 << 20);
    coordinator.inbound(context, established(1, peer, first, handle));
    synchronized_peer_fixture(&mut coordinator, peer, first)?;
    let user_id = host_session(&mut fixture, peer, "kate").await?;
    let context = fixture.context_mut()?;
    coordinator.inbound(context, closed(1, peer));
    let deadline = grace_deadline(context)?;
    // The edge returns restarted, well inside the grace interval.
    let (again, _queue_again) = link_queue(1 << 20);
    coordinator.inbound(context, established(2, peer, second, again));
    assert_eq!(coordinator.counters().sessions_expired, 0);
    coordinator.inbound(context, reset_frame(2, peer, second));
    assert_eq!(coordinator.counters().sessions_expired, 0);
    assert!(
        context.is_storing(),
        "the authority fence is staged before cleanup"
    );
    assert!(context.domain().session(user_id).is_some());
    assert!(
        pop_timer(context, deadline).is_none(),
        "the returning link cancelled the grace timer"
    );
    Ok(())
}

/// The peer row a previous process left behind for `peer`.
fn restored_peer_record(
    peer: ServerId,
    incarnation: ServerIncarnation,
    phase: PeerPhase,
) -> TestResult<InitialStorageRecord> {
    let body = FederationPeerRecord {
        server_incarnation: *incarnation.as_bytes(),
        recovery_epoch: [0; 16],
        phase,
        projection_generation: 0,
        next_delivery_sequence: 0,
        cursor: None,
        active_entry_count: 0,
        pending_generation: None,
        snapshot_required: false,
        quarantined: false,
    }
    .encode()?;
    let value = PersistentRecordValue::new(
        TableId::FederationPeer,
        PEER_RECORD_KIND,
        1,
        0,
        None,
        Vec::new(),
        body,
    )?
    .encode()?;
    Ok(InitialStorageRecord::new(
        TableId::FederationPeer,
        peer_key(peer)?,
        1,
        value,
    )?)
}

/// Boots a coordinator over storage holding one peer row from a previous
/// process while a session that peer hosted is still live.
async fn boot_restored(
    peer: ServerId,
    phase: PeerPhase,
) -> TestResult<(StateCoreFixture, FederationCoordinator)> {
    let incarnation = ServerIncarnation::from_bytes([51; 16]);
    let record = restored_peer_record(peer, incarnation, phase)?;
    let mut fixture =
        StateCoreFixture::with_registration_router_and_records(varied_entropy(), vec![record])?;
    let mut coordinator = standalone_coordinator(peer);
    host_session(&mut fixture, peer, "kate").await?;
    fixture.restore_coordinator(&mut coordinator)?;
    Ok((fixture, coordinator))
}

#[tokio::test]
async fn a_restart_starts_a_fresh_grace_interval_for_a_restored_peer() -> TestResult {
    let peer = ServerId::from_bytes([50; 16]);
    let (mut fixture, mut coordinator) = boot_restored(peer, PeerPhase::Ready).await?;
    let context = fixture.context_mut()?;
    assert_eq!(coordinator.counters().sessions_expired, 0);
    let deadline = grace_deadline(context)?;
    let entry = pop_grace_timer(context, peer, deadline)?;
    assert!(coordinator.timer_fired(context, entry));
    assert_eq!(coordinator.counters().sessions_expired, 0);
    assert!(
        context.is_storing(),
        "the authority fence is staged before cleanup"
    );
    Ok(())
}

#[tokio::test]
async fn a_restart_resumes_an_interrupted_expiry_cleanup() -> TestResult {
    let peer = ServerId::from_bytes([50; 16]);
    let (mut fixture, mut coordinator) = boot_restored(peer, PeerPhase::Expired).await?;
    let context = fixture.context_mut()?;
    let deadline = grace_deadline(context)?;
    assert!(
        pop_timer(context, deadline).is_none(),
        "an expired incarnation gets no second grace interval"
    );
    fixture.commit_staged_batch().await?;
    coordinator.batch_applied(fixture.context_mut()?);
    assert_eq!(coordinator.counters().sessions_expired, 1);
    Ok(())
}

/// Joins one channel from the origin and returns the channel's identity.
async fn join_channel(
    edge: &mut Edge,
    origin: &mut Origin,
    session_id: SessionId,
    channel_name: &str,
) -> TestResult<agenc_relay_types::ChannelInstanceId> {
    let mut events = Vec::new();
    let join = said(session_id, &format!("JOIN {channel_name}"));
    request(edge, origin, &join).await?;
    let _joined = answer(edge, &mut events).await?;
    origin.sequence += 1;
    events
        .iter()
        .find_map(|(_, event)| match event {
            ProjectedEvent::ChannelVisible(detail) => Some(detail.channel_id),
            _ => None,
        })
        .ok_or_else(|| "join produced no channel_visible".into())
}

#[tokio::test]
async fn resume_with_the_retained_cursor_replays_events_reserved_while_away() -> TestResult {
    let a = peer_identity(ServerId::from_bytes([52; 16]), "edge-a.example");
    let b = peer_identity(ServerId::from_bytes([53; 16]), "edge-b.example");
    run_coordinator(&[a, b], |inbox| async move {
        let mut edge_a = Edge::new(inbox.clone(), 52);
        let mut edge_b = Edge::new(inbox, 53);
        let mut origin_a = Origin::new(72);
        let mut origin_b = Origin::new(73);
        for (edge, origin) in [(&mut edge_a, &mut origin_a), (&mut edge_b, &mut origin_b)] {
            edge.establish().await?;
            let FederationFrame::ResumeOk {
                next_delivery_sequence,
                ..
            } = synchronize(edge, &mut [origin]).await?
            else {
                return Err("expected FRESUME OK on an empty projection".into());
            };
            assert_eq!(next_delivery_sequence, 0);
        }
        let mut events_a = Vec::new();
        let mut events_b = Vec::new();
        let (session_a, _) =
            open_session(&mut edge_a, &mut origin_a, "lena", &mut events_a).await?;
        let (session_b, _) =
            open_session(&mut edge_b, &mut origin_b, "milo", &mut events_b).await?;
        join_channel(&mut edge_a, &mut origin_a, session_a, "#away").await?;
        // Edge a drops its link with everything acknowledged so far.
        let cursor_a = edge_a.last_ack;
        edge_a.close().await?;
        // Milo joins while edge a is away; the member_joined is reserved.
        let channel = join_channel(&mut edge_b, &mut origin_b, session_b, "#away").await?;
        // Edge a reconnects and resumes from its exact cursor.
        edge_a.establish().await?;
        let (sequence, _) = cursor_a.ok_or("edge a acknowledged nothing")?;
        let FederationFrame::ResumeOk {
            next_delivery_sequence,
            projection_generation,
            ..
        } = synchronize(&mut edge_a, &mut [&mut origin_a]).await?
        else {
            return Err("expected FRESUME OK".into());
        };
        assert_eq!(projection_generation, 1);
        assert_eq!(next_delivery_sequence, sequence + 1);
        let (header, event) = next_event(&mut edge_a).await?;
        assert_eq!(header.delivery_sequence, sequence + 1);
        let ProjectedEvent::MemberJoined { view, .. } = event else {
            return Err("expected the reserved member_joined after resume".into());
        };
        assert_eq!(view.membership.channel_id, channel);
        assert_eq!(view.source.nickname.presentation(), "milo");
        Ok(())
    })
    .await
}

#[test]
fn a_refused_cut_page_stays_queued_at_its_position() -> TestResult {
    let a = ServerId::from_bytes([57; 16]);
    let b = ServerId::from_bytes([58; 16]);
    let mut fixture = StateCoreFixture::with_federation_coordinator(
        varied_entropy(),
        vec![
            peer_identity(a, "edge-a.example"),
            peer_identity(b, "edge-b.example"),
        ],
    )?;
    let mut parts = fixture.take_run_parts()?;
    let context = parts.state.context_mut();
    let mut coordinator = standalone_coordinator_pair(a, b);
    // One session homed at edge a stands in its cut.
    let seed = remote_session_seed(context, a, "rae")?;
    let plan = context.domain().plan_session_opened(seed)?;
    crate::test_support::apply_live_plan(context, plan)?;
    let records =
        agenc_relay_domain::federation::CoordinatorProjection::standing_of(context.domain(), a);
    assert!(!records.is_empty(), "the session stands for edge a");
    let projector = context.federation_mut().ok_or("no projector")?;
    projector.set_edge(
        a,
        crate::state_core::projector::EdgeDelivery {
            projection_generation: 2,
            next_delivery_sequence: 0,
        },
    );
    projector.install_edge(a, &records);
    let state = coordinator
        .peers
        .get_mut(&a)
        .ok_or("peer a is configured")?;
    state.projection_generation = 2;
    let page_rows = records.len();
    state.snapshot = Some(snapshot::Snapshot {
        identity: agenc_relay_federation_wire::SnapshotIdentity {
            snapshot_token: FederationHash32::from_bytes([61; 32]),
            recovery_epoch: RecoveryEpoch::from_bytes([34; 16]),
            projection_generation: 2,
            state_generation: context.domain().revision().get(),
            snapshot_digest: FederationHash32::from_bytes([62; 32]),
        },
        entries: Vec::new(),
        records,
        next_send: 0,
        next_write: 0,
        announced: true,
        end_sent: false,
        ready: false,
        link: crate::federation::LinkId::new(1),
    });
    // Another batch waits for storage, so staging the page is refused.
    let account = agenc_relay_domain::AccountState::new(
        agenc_relay_testkit::account_id(9),
        [9; 32],
        agenc_relay_testkit::generation(1)?,
        context.domain().revision(),
    );
    let plan = context.domain().plan_account_created(account)?;
    let request = crate::state_core::fanout::FanoutRequest::empty();
    context
        .stage_durable(plan, request, None)
        .map_err(|_| "staging was refused")?;
    let step = snapshot::write_batch(&mut coordinator, context, a);
    assert!(
        matches!(step, snapshot::WriteStep::Refused),
        "a refused page ends this write pass"
    );
    assert!(coordinator.pending.is_none());
    let next_write = coordinator
        .peers
        .get(&a)
        .and_then(|state| state.snapshot.as_ref())
        .map(|snapshot| snapshot.next_write);
    assert_eq!(
        next_write,
        Some(0),
        "the refused page of {page_rows} rows is written again later"
    );
    Ok(())
}

#[tokio::test]
async fn a_generation_the_edge_holds_above_the_coordinator_is_never_reissued() -> TestResult {
    let a = peer_identity(ServerId::from_bytes([54; 16]), "edge-a.example");
    run_coordinator(&[a], |inbox| async move {
        let mut edge_a = Edge::new(inbox, 54);
        let mut origin_a = Origin::new(74);
        edge_a.establish().await?;
        synchronize_ok(&mut edge_a, &mut [&mut origin_a]).await?;
        // A coordinator restored to an older backup numbers its projection
        // generations below the ones this edge already installed under the
        // earlier epoch; the snapshot it opens counts on from the edge's.
        edge_a.close().await?;
        edge_a.establish().await?;
        edge_a.projection_generation = 6;
        edge_a.last_ack = None;
        let FederationFrame::ResumeSnapshot { .. } =
            synchronize(&mut edge_a, &mut [&mut origin_a]).await?
        else {
            return Err("expected FRESUME SNAPSHOT".into());
        };
        let FederationFrame::SnapshotBegin {
            identity,
            entry_count,
            ..
        } = edge_a.next_frame().await?
        else {
            return Err("expected FSNAPSHOT BEGIN".into());
        };
        assert_eq!(identity.projection_generation, 7);
        for _ in 0..entry_count {
            let _entry = edge_a.next_object().await?;
        }
        let FederationFrame::SnapshotEnd { .. } = edge_a.next_frame().await? else {
            return Err("expected FSNAPSHOT END".into());
        };
        edge_a
            .frame(FederationFrame::SnapshotReady {
                coordinator_server_id: COORDINATOR,
                identity,
            })
            .await?;
        let FederationFrame::SnapshotActive {
            identity: active, ..
        } = edge_a.next_frame().await?
        else {
            return Err("expected FSNAPSHOT ACTIVE".into());
        };
        assert_eq!(active.projection_generation, 7);
        Ok(())
    })
    .await
}

#[tokio::test]
async fn unknown_cursor_triggers_a_verified_snapshot_and_active_swap() -> TestResult {
    let a = peer_identity(ServerId::from_bytes([54; 16]), "edge-a.example");
    let b = peer_identity(ServerId::from_bytes([55; 16]), "edge-b.example");
    run_coordinator(&[a, b], |inbox| async move {
        let mut edge_a = Edge::new(inbox.clone(), 54);
        let mut edge_b = Edge::new(inbox, 55);
        let mut origin_a = Origin::new(74);
        let mut origin_b = Origin::new(75);
        for (edge, origin) in [(&mut edge_a, &mut origin_a), (&mut edge_b, &mut origin_b)] {
            edge.establish().await?;
            synchronize_ok(edge, &mut [origin]).await?;
        }
        let mut events_a = Vec::new();
        let mut events_b = Vec::new();
        let (session_a, _) =
            open_session(&mut edge_a, &mut origin_a, "nora", &mut events_a).await?;
        let (session_b, _) =
            open_session(&mut edge_b, &mut origin_b, "omar", &mut events_b).await?;
        join_channel(&mut edge_a, &mut origin_a, session_a, "#snap").await?;
        join_channel(&mut edge_b, &mut origin_b, session_b, "#snap").await?;
        let (_, joined) = next_event(&mut edge_a).await?;
        assert!(matches!(joined, ProjectedEvent::MemberJoined { .. }));
        // Edge a loses its durable cursor and resumes from a stale one.
        edge_a.close().await?;
        edge_a.establish().await?;
        edge_a.last_ack = Some((0, agenc_relay_types::EventId::from_bytes([1; 16])));
        let FederationFrame::ResumeSnapshot { .. } =
            synchronize(&mut edge_a, &mut [&mut origin_a]).await?
        else {
            return Err("expected FRESUME SNAPSHOT".into());
        };
        let FederationFrame::SnapshotBegin {
            identity,
            entry_count,
            ..
        } = edge_a.next_frame().await?
        else {
            return Err("expected FSNAPSHOT BEGIN".into());
        };
        assert_eq!(identity.projection_generation, 2);
        assert_eq!(identity.recovery_epoch, RecoveryEpoch::from_bytes([34; 16]));
        let mut ids = Vec::new();
        let mut keys = Vec::new();
        for index in 0..entry_count {
            let (carrier, object) = edge_a.next_object().await?;
            let ObjectCarrier::SnapshotEntry {
                entry_index,
                snapshot_token,
                object_id,
                ..
            } = carrier
            else {
                return Err("expected a snapshot entry".into());
            };
            assert_eq!(u64::from(entry_index), index);
            assert_eq!(snapshot_token, identity.snapshot_token);
            assert_eq!(object_id, object.object_id());
            let mut budget = DecodeBudget::new(1 << 20, 4_096);
            let entry = SchemaObject::decode_exact(
                "FederationProjectionEntry",
                object.as_slice(),
                &mut budget,
            )?;
            let (_, key) = agenc_relay_federation_wire::decode_projection_arm(&entry, &mut budget)?;
            keys.push(key);
            ids.push(object.object_id());
        }
        let mut sorted = keys.clone();
        sorted.sort();
        sorted.dedup();
        assert_eq!(
            keys, sorted,
            "entries are strictly ordered by (kind, primary)"
        );
        assert_eq!(
            agenc_relay_federation_wire::snapshot_digest(
                &identity.recovery_epoch,
                2,
                identity.state_generation,
                &ids
            )?,
            identity.snapshot_digest
        );
        // Nora's session, the channel, her membership: three entries.
        assert_eq!(entry_count, 3);
        let FederationFrame::SnapshotEnd { .. } = edge_a.next_frame().await? else {
            return Err("expected FSNAPSHOT END".into());
        };
        edge_a
            .frame(FederationFrame::SnapshotReady {
                coordinator_server_id: COORDINATOR,
                identity,
            })
            .await?;
        let FederationFrame::SnapshotActive {
            identity: active, ..
        } = edge_a.next_frame().await?
        else {
            return Err("expected FSNAPSHOT ACTIVE".into());
        };
        assert_eq!(active, identity);
        // A re-sent READY is answered with the byte-identical ACTIVE.
        edge_a
            .frame(FederationFrame::SnapshotReady {
                coordinator_server_id: COORDINATOR,
                identity,
            })
            .await?;
        let FederationFrame::SnapshotActive {
            identity: again, ..
        } = edge_a.next_frame().await?
        else {
            return Err("expected the repeated FSNAPSHOT ACTIVE".into());
        };
        assert_eq!(again, identity);
        // Live events now arrive under generation 2 from sequence zero.
        let mut spoke = Vec::new();
        request(
            &mut edge_b,
            &mut origin_b,
            &said(session_b, "PRIVMSG #snap :after the snapshot"),
        )
        .await?;
        let result = answer(&mut edge_b, &mut spoke).await?;
        assert!(result.is_silent(), "{:?}", result.lines);
        let (header, event) = next_event(&mut edge_a).await?;
        assert_eq!(header.projection_generation, 2);
        assert_eq!(header.delivery_sequence, 0);
        let ProjectedEvent::MessageDelivered(record) = event else {
            return Err("expected message_delivered under the new generation".into());
        };
        assert_eq!(record.body, "after the snapshot");
        Ok(())
    })
    .await
}

#[tokio::test]
async fn an_answer_that_fits_is_whole_and_an_unknown_cursor_has_expired() -> TestResult {
    let identity = peer_identity(ServerId::from_bytes([56; 16]), "edge.example");
    run_coordinator(&[identity], |inbox| async move {
        let mut edge = Edge::new(inbox, 56);
        let mut origin = Origin::new(76);
        edge.establish().await?;
        synchronize_ok(&mut edge, &mut [&mut origin]).await?;
        let mut events = Vec::new();
        let (session, _) = open_session(&mut edge, &mut origin, "pia", &mut events).await?;
        join_channel(&mut edge, &mut origin, session, "#names").await?;
        request(&mut edge, &mut origin, &said(session, "NAMES #names")).await?;
        origin.sequence += 1;
        let names = answer(&mut edge, &mut events).await?;
        assert!(matches!(names.arm, ResultArm::Answered));
        assert_eq!(
            names.lines,
            [
                ":edge.example 353 pia = #names :~pia",
                ":edge.example 366 pia #names :End of NAMES list"
            ]
        );
        let mut next = said(session, "NAMES #names");
        if let FederatedOperation::Command(command) = &mut next {
            command.cursor = Some([9; 32]);
        }
        request(&mut edge, &mut origin, &next).await?;
        let expired = answer(&mut edge, &mut events).await?;
        assert!(matches!(
            expired.arm,
            ResultArm::Failed(PublicErrorCode::QUERYEXPIRED)
        ));
        Ok(())
    })
    .await
}

#[path = "history.rs"]
mod history_tests;

fn synchronized_peer_fixture(
    coordinator: &mut FederationCoordinator,
    peer: ServerId,
    incarnation: ServerIncarnation,
) -> TestResult {
    coordinator.origins.reset(peer, incarnation)?;
    coordinator.origins.declarations_ended(peer, incarnation)?;
    coordinator.origins.ready(peer, incarnation)?;
    let state = coordinator.peers.get_mut(&peer).ok_or("peer")?;
    state.incarnation = Some(incarnation);
    state.phase = PeerPhase::Ready;
    Ok(())
}

#[tokio::test]
async fn resync_expiry_stages_the_authority_fence_before_any_hide() -> TestResult {
    let peer = ServerId::from_bytes([50; 16]);
    let mut fixture = StateCoreFixture::with_registration_router(varied_entropy())?;
    let context = fixture.context_mut()?;
    let mut coordinator = standalone_coordinator(peer);
    let (handle, _queue) = link_queue(1 << 20);
    let incarnation = ServerIncarnation::from_bytes([51; 16]);
    coordinator.inbound(context, established(1, peer, incarnation, handle));
    synchronized_peer_fixture(&mut coordinator, peer, incarnation)?;
    let user = host_session(&mut fixture, peer, "kate").await?;
    let context = fixture.context_mut()?;
    coordinator.inbound(context, closed(1, peer));
    let deadline = grace_deadline(context)?;
    let timer = pop_grace_timer(context, peer, deadline)?;
    assert!(coordinator.timer_fired(context, timer));
    assert_eq!(
        coordinator.counters().sessions_expired,
        0,
        "the first transaction fences authority before staging individual hides"
    );
    assert!(
        context.domain().session(user).is_some(),
        "visibility changes when the fence commits"
    );
    assert!(context.is_storing());
    fixture.commit_staged_batch().await?;
    let context = fixture.context_mut()?;
    coordinator.batch_applied(context);
    assert!(
        context.domain().session(user).is_none(),
        "the committed fence excludes the uncollected session"
    );
    assert!(
        context.domain().durable_session(user).is_some(),
        "cleanup still owns the physical session row"
    );
    let state = coordinator.peers.get(&peer).ok_or("peer")?;
    assert_eq!(state.ending_sessions, [user]);
    assert!(
        context
            .index()
            .holds(TableId::FederationPeer, &peer_key(peer)?)
    );
    assert_eq!(
        coordinator
            .peers
            .get(&peer)
            .ok_or("peer")?
            .projection_generation,
        2
    );
    Ok(())
}

#[tokio::test]
async fn resync_a_new_incarnation_fences_before_cleaning_the_previous_one() -> TestResult {
    let peer = ServerId::from_bytes([50; 16]);
    let mut fixture = StateCoreFixture::with_registration_router(varied_entropy())?;
    let context = fixture.context_mut()?;
    let mut coordinator = standalone_coordinator(peer);
    let first = ServerIncarnation::from_bytes([51; 16]);
    let second = ServerIncarnation::from_bytes([52; 16]);
    let (handle, _queue) = link_queue(1 << 20);
    coordinator.inbound(context, established(1, peer, first, handle));
    synchronized_peer_fixture(&mut coordinator, peer, first)?;
    host_session(&mut fixture, peer, "kate").await?;
    let context = fixture.context_mut()?;
    coordinator.inbound(context, closed(1, peer));
    let (handle, _queue) = link_queue(1 << 20);
    coordinator.inbound(context, established(2, peer, second, handle));
    coordinator.inbound(context, reset_frame(2, peer, second));
    assert_eq!(
        coordinator.counters().sessions_expired,
        0,
        "replacement first stages a peer fence"
    );
    assert_eq!(
        coordinator.peers.get(&peer).ok_or("peer")?.incarnation,
        Some(first),
        "new authority waits for the prior incarnation's cleanup"
    );
    assert!(context.is_storing());
    Ok(())
}

#[tokio::test]
async fn a_replacement_incarnation_is_admitted_after_cleanup_and_snapshot() -> TestResult {
    let peer = ServerId::from_bytes([50; 16]);
    let first = ServerIncarnation::from_bytes([51; 16]);
    let second = ServerIncarnation::from_bytes([52; 16]);
    let mut fixture = StateCoreFixture::with_registration_router(varied_entropy())?;
    let user = resync_persist_session(&mut fixture, peer, 1, 9, "kate").await?;
    let mut coordinator = standalone_coordinator(peer);
    let context = fixture.context_mut()?;
    let (handle, _queue) = link_queue(1 << 20);
    coordinator.inbound(context, established(1, peer, first, handle));
    synchronized_peer_fixture(&mut coordinator, peer, first)?;
    coordinator.inbound(context, closed(1, peer));
    let (handle, _queue_again) = link_queue(1 << 20);
    coordinator.inbound(context, established(2, peer, second, handle));
    coordinator.inbound(context, reset_frame(2, peer, second));
    assert!(context.domain().session(user).is_some());
    assert_eq!(
        coordinator.peers.get(&peer).ok_or("peer")?.incarnation,
        Some(first)
    );

    fixture.commit_staged_batch().await?;
    coordinator.batch_applied(fixture.context_mut()?);
    let context = fixture.context_mut()?;
    assert!(context.domain().session(user).is_none());
    assert!(context.domain().durable_session(user).is_some());
    assert_eq!(
        coordinator.peers.get(&peer).ok_or("peer")?.phase,
        PeerPhase::Expired
    );
    let (handle, _queue_during_cleanup) = link_queue(1 << 20);
    let LinkEvent::Established { session, handle } = established(3, peer, second, handle).event
    else {
        return Err("establishment fixture".into());
    };
    coordinator.link_established(context, session, handle);
    assert!(coordinator.peers.get(&peer).ok_or("peer")?.live.is_none());

    // One batch ends the session, the next one the edge.
    for _ in 0..2 {
        fixture.commit_staged_batch().await?;
        coordinator.batch_applied(fixture.context_mut()?);
    }
    assert!(
        fixture
            .context_mut()?
            .domain()
            .durable_session(user)
            .is_none()
    );
    assert_eq!(
        resync_read_peer(&mut fixture, peer).await?.phase,
        PeerPhase::Clean
    );

    let (handle, _queue_after_cleanup) = link_queue(1 << 20);
    coordinator.inbound(fixture.context_mut()?, established(4, peer, second, handle));
    complete_replacement_snapshot(&mut fixture, &mut coordinator, peer).await?;
    assert_eq!(
        coordinator.peers.get(&peer).ok_or("peer")?.phase,
        PeerPhase::Clean,
        "snapshot activation preserves the completed authority cleanup"
    );
    assert_eq!(
        resync_read_peer(&mut fixture, peer).await?.phase,
        PeerPhase::Clean
    );
    let violations = coordinator.counters().violations;
    coordinator.inbound(fixture.context_mut()?, reset_frame(4, peer, second));
    coordinator.inbound(fixture.context_mut()?, end_frame(4, peer, second));
    assert_eq!(coordinator.counters().violations, violations);
    assert_eq!(
        coordinator.peers.get(&peer).ok_or("peer")?.incarnation,
        Some(second)
    );
    assert!(matches!(
        coordinator.pending,
        Some(PendingCommit::OriginReady { .. })
    ));
    fixture.commit_staged_batch().await?;
    coordinator.batch_applied(fixture.context_mut()?);
    let record = resync_read_peer(&mut fixture, peer).await?;
    assert_eq!(record.phase, PeerPhase::Ready);
    assert_eq!(record.server_incarnation, *second.as_bytes());
    assert!(coordinator.link_is_live(LinkId::new(4), peer));
    Ok(())
}

/// Commits the base snapshot that precedes a replacement's origin reset.
async fn complete_replacement_snapshot(
    fixture: &mut StateCoreFixture,
    coordinator: &mut FederationCoordinator,
    peer: ServerId,
) -> TestResult {
    outbox::resume(
        coordinator,
        fixture.context_mut()?,
        LinkId::new(4),
        peer,
        0,
        agenc_relay_federation_wire::DeliveryCursor::Empty,
    )
    .map_err(|error| format!("snapshot resume: {error:?}"))?;
    fixture.commit_staged_batch().await?;
    coordinator.batch_applied(fixture.context_mut()?);
    let snapshot = coordinator
        .peers
        .get(&peer)
        .and_then(|state| state.snapshot.as_ref())
        .ok_or("snapshot")?;
    assert!(snapshot.end_sent);
    let identity = snapshot.identity;
    snapshot::ready(
        coordinator,
        fixture.context_mut()?,
        LinkId::new(4),
        peer,
        identity,
    )
    .map_err(|error| format!("snapshot ready: {error:?}"))?;
    fixture.commit_staged_batch().await?;
    coordinator.batch_applied(fixture.context_mut()?);
    assert_eq!(
        coordinator.peers.get(&peer).ok_or("peer")?.ready_identity,
        Some(identity)
    );
    Ok(())
}

#[tokio::test]
async fn snapshot_activation_keeps_same_incarnation_origins_suspended() -> TestResult {
    let peer = ServerId::from_bytes([50; 16]);
    let incarnation = ServerIncarnation::from_bytes([51; 16]);
    let mut fixture = StateCoreFixture::with_registration_router(varied_entropy())?;
    let mut coordinator = standalone_coordinator(peer);
    let context = fixture.context_mut()?;
    let (handle, _queue) = link_queue(1 << 20);
    coordinator.inbound(context, established(1, peer, incarnation, handle));
    synchronized_peer_fixture(&mut coordinator, peer, incarnation)?;
    coordinator.inbound(context, closed(1, peer));
    let (handle, _queue_again) = link_queue(1 << 20);
    coordinator.inbound(context, established(4, peer, incarnation, handle));
    complete_replacement_snapshot(&mut fixture, &mut coordinator, peer).await?;
    assert_eq!(
        coordinator.peers.get(&peer).ok_or("peer")?.phase,
        PeerPhase::Suspended,
        "projection activation cannot complete origin replay"
    );
    assert_eq!(
        resync_read_peer(&mut fixture, peer).await?.phase,
        PeerPhase::Suspended
    );
    assert!(coordinator.link_is_live(LinkId::new(4), peer));
    Ok(())
}

#[tokio::test]
async fn after_a_restart_an_edge_still_has_to_end_before_another_incarnation_starts() -> TestResult
{
    let peer = ServerId::from_bytes([50; 16]);
    let first = ServerIncarnation::from_bytes([51; 16]);
    let second = ServerIncarnation::from_bytes([52; 16]);
    let mut fixture = StateCoreFixture::with_registration_router(varied_entropy())?;
    let mut coordinator = standalone_coordinator(peer);
    synchronized_peer_fixture(&mut coordinator, peer, first)?;
    coordinator.origins.fence_edge(peer);
    coordinator.origins.edge_ended(peer);
    synchronized_peer_fixture(&mut coordinator, peer, second)?;
    coordinator.stage_rows(
        fixture.context_mut()?,
        Vec::new(),
        PendingCommit::OutboxRequired { peer },
        Some(peer),
    )?;
    fixture.commit_staged_batch().await?;
    let mut restored = standalone_coordinator(peer);
    fixture.restore_coordinator(&mut restored)?;
    assert_eq!(
        restored.origins.reset(peer, first),
        Err(agenc_relay_domain::federation::OriginError::WrongPhase)
    );
    restored.origins.reset(peer, second)?;
    Ok(())
}

#[tokio::test]
async fn resync_an_empty_expiry_cleanup_commits_the_clean_phase() -> TestResult {
    let peer = ServerId::from_bytes([50; 16]);
    let mut fixture = StateCoreFixture::with_registration_router(varied_entropy())?;
    let mut coordinator = standalone_coordinator(peer);
    let (handle, _queue) = link_queue(1 << 20);
    let incarnation = ServerIncarnation::from_bytes([51; 16]);
    let context = fixture.context_mut()?;
    coordinator.inbound(context, established(1, peer, incarnation, handle));
    synchronized_peer_fixture(&mut coordinator, peer, incarnation)?;
    coordinator.inbound(context, closed(1, peer));
    let deadline = grace_deadline(context)?;
    let timer = pop_grace_timer(context, peer, deadline)?;
    coordinator.timer_fired(context, timer);
    for _ in 0..4 {
        if !fixture.context_mut()?.is_storing() {
            break;
        }
        fixture.commit_staged_batch().await?;
        coordinator.batch_applied(fixture.context_mut()?);
    }
    assert_eq!(
        coordinator.peers.get(&peer).ok_or("peer")?.phase,
        PeerPhase::Clean,
        "an empty cleanup still needs a durable terminal checkpoint"
    );
    Ok(())
}

/// Whether the domain lets a session write to somebody.
fn may_write_to(context: &StateCoreContext, user: UserId, target: &str) -> TestResult<bool> {
    use agenc_relay_domain::{
        CanonicalCommand, MessageCommand, MessageKind, MessageTarget, MessageText, NicknameValue,
        PlanDecision,
    };
    let session = context.domain().retained_session(user).ok_or("session")?;
    let identity = agenc_relay_testkit::DomainTestIdentity {
        session_id: session.session_id(),
        user_id: user,
        account_id: None,
    };
    let planned = crate::test_support::plan_live(context, identity, &|| {
        Ok(CanonicalCommand::message(MessageCommand::new(
            MessageKind::Privmsg,
            vec![MessageTarget::User(NicknameValue::parse(target)?)],
            Some(MessageText::parse("hello")?),
        )?))
    });
    Ok(planned.is_ok_and(|decision| !matches!(decision, PlanDecision::Rejected(_))))
}

#[tokio::test]
async fn resync_suspended_sessions_cannot_send_or_be_new_direct_message_targets() -> TestResult {
    let peer = ServerId::from_bytes([50; 16]);
    let mut fixture = StateCoreFixture::with_registration_router(varied_entropy())?;
    let context = fixture.context_mut()?;
    let mut coordinator = standalone_coordinator(peer);
    let incarnation = ServerIncarnation::from_bytes([51; 16]);
    let (handle, _queue) = link_queue(1 << 20);
    coordinator.inbound(context, established(1, peer, incarnation, handle));
    synchronized_peer_fixture(&mut coordinator, peer, incarnation)?;
    let kate = host_session(&mut fixture, peer, "kate").await?;
    let bob = host_session(&mut fixture, ServerId::from_bytes([60; 16]), "bob").await?;
    let context = fixture.context_mut()?;
    assert!(may_write_to(context, bob, "kate")?);
    coordinator.inbound(context, closed(1, peer));
    assert!(
        !may_write_to(context, bob, "kate")?,
        "suspended sessions cannot become new direct-message targets"
    );
    assert!(
        !may_write_to(context, kate, "bob")?,
        "suspended sessions cannot execute mutations"
    );
    assert!(
        context.domain().session(kate).is_some(),
        "grace retains visible membership and session state"
    );
    Ok(())
}

async fn resync_persist_session(
    fixture: &mut StateCoreFixture,
    peer: ServerId,
    session_byte: u8,
    user_byte: u8,
    name: &str,
) -> TestResult<UserId> {
    let context = fixture
        .context_mut()
        .map_err(|error| format!("context: {error}"))?;
    let mut seed = remote_session_seed(context, peer, name)?;
    seed.session_id = SessionId::from_bytes([session_byte; 16]);
    seed.user_id = UserId::from_bytes([user_byte; 16]);
    seed.public_cloak = agenc_relay_testkit::deterministic_cloak(user_byte)?;
    let user = seed.user_id;
    let plan = context
        .domain()
        .plan_session_opened(seed)
        .map_err(|error| format!("open {name}: {error:?}"))?;
    let fanout = crate::state_core::fanout::FanoutRequest::empty();
    context
        .stage_durable(plan, fanout, None)
        .map_err(|error| format!("stage session: {error:?}"))?;
    fixture
        .commit_staged_batch()
        .await
        .map_err(|error| format!("persist {name}: {error}"))?;
    Ok(user)
}

async fn resync_read_peer(
    fixture: &mut StateCoreFixture,
    peer: ServerId,
) -> TestResult<FederationPeerRecord> {
    let key = peer_key(peer)?;
    let id = fixture
        .context_mut()
        .map_err(|error| format!("context: {error}"))?
        .submit_storage_read(agenc_relay_storage::ReadPlan::exact(
            TableId::FederationPeer,
            key.clone(),
        ))?;
    let message = fixture.next_storage_read().await?;
    assert_eq!(message.read_id, id);
    let result = message
        .result
        .map_err(|error| format!("peer read: {error:?}"))?;
    let row = result.records.first().ok_or("peer row missing")?;
    let opened = fixture
        .context_mut()
        .map_err(|error| format!("context: {error}"))?
        .open_storage_plaintext(TableId::FederationPeer, &key, &row.sealed_record)
        .map_err(|error| format!("open peer: {error:?}"))?;
    let value = agenc_relay_storage::PersistentRecordValue::decode(
        TableId::FederationPeer,
        opened.expose_for_storage_codec(),
    )
    .map_err(|error| format!("peer envelope: {error:?}"))?;
    Ok(FederationPeerRecord::decode(value.body())
        .map_err(|error| format!("peer body: {error:?}"))?)
}

/// A request of a client as it runs, before anything is staged for it.
fn fresh_request(
    coordinator: &mut FederationCoordinator,
    context: &mut StateCoreContext,
    opcode: agenc_relay_types::FederationOpcode,
) -> TestResult<(request::FreshRequest, Edge)> {
    let (inbox, _receiver) = mpsc::channel(1);
    let edge = Edge::new(inbox, 50);
    let origin = Origin::new(72);
    let key = declared(coordinator, context, &edge, &origin)?;
    let request_id = RequestId::from_bytes([73; 16]);
    let request_object_id = FederationHash32::from_bytes([74; 32]);
    let fresh = request::FreshRequest {
        key: OperationKey {
            origin: key,
            generation: 0,
            sequence: 0,
        },
        header: RequestHeader {
            network_id: NETWORK,
            replay_key: origin.replay_key(&edge),
            first_unanswered: 0,
            request_id,
            opcode,
        },
        descriptor: OperationDescriptor {
            addressed_server_id: COORDINATOR,
            server_incarnation: edge.incarnation,
            origin_id: origin.id,
            origin_generation: 0,
            operation_sequence: 0,
            request_id,
            object_id: request_object_id,
        },
        request_object_id,
        mutation: agenc_relay_domain::federation::MutationContext::default(),
        charge: None,
    };
    Ok((fresh, edge))
}

mod startup_rows;

mod misaddressed_requests;
mod old_generations;
mod quarantine;
mod request_turns;
mod result_order;

mod abandoned_answers;
mod background_work;
#[path = "calls.rs"]
mod calls_of_edges;
mod declared_together;
mod document;
mod edge_events;
mod ended_edges;
mod ended_sessions;
mod foreign_sessions;
mod full_database;
mod full_edges;
mod internal_errors;
mod link_refusals;
mod logins;
mod long_work_and_links;
mod lost_snapshots;
mod receipt_settlement;
mod received_results;
mod removed_edges;
mod retention;
mod stepped_relay;

#[tokio::test]
async fn a_receipt_that_retires_its_link_still_replays_the_backlog() -> TestResult {
    let (first, second) = (
        ServerId::from_bytes([50; 16]),
        ServerId::from_bytes([60; 16]),
    );
    let (first_incarnation, second_incarnation) = (
        ServerIncarnation::from_bytes([51; 16]),
        ServerIncarnation::from_bytes([61; 16]),
    );
    let mut fixture = StateCoreFixture::with_registration_router(varied_entropy())?;
    // One earlier commit, so the receipt below belongs to the staged request.
    {
        let context = fixture.context_mut()?;
        let plan = context
            .domain()
            .plan_account_created(agenc_relay_domain::AccountState::new(
                agenc_relay_testkit::account_id(9),
                [9; 32],
                agenc_relay_testkit::generation(1)?,
                context.domain().revision(),
            ))?;
        context
            .stage_durable(
                plan,
                crate::state_core::fanout::FanoutRequest::empty(),
                None,
            )
            .map_err(|error| format!("earlier batch: {error:?}"))?;
    }
    fixture.commit_staged_batch().await?;
    let context = fixture.context_mut()?;
    let mut coordinator = standalone_coordinator_pair(first, second);
    let (first_handle, _first_queue) = link_queue(1 << 20);
    let (second_handle, _second_queue) = link_queue(1 << 20);
    coordinator.inbound(
        context,
        established(1, first, first_incarnation, first_handle),
    );
    coordinator.inbound(
        context,
        established(2, second, second_incarnation, second_handle),
    );
    // The first peer's request batch is in flight; its origin was never
    // declared, so its receipt cannot settle and retires that link. The
    // second peer's RESET waits behind the batch.
    coordinator.pending = Some(staged_request(first, first_incarnation));
    coordinator.inbound(context, reset_frame(2, second, second_incarnation));
    assert_eq!(coordinator.backlog.len(), 1);
    coordinator.batch_applied(context);
    assert!(
        coordinator
            .peers
            .get(&first)
            .is_some_and(|state| state.live.is_none())
    );
    // The receipt still replays the backlog: the second peer's RESET runs.
    assert!(coordinator.backlog.is_empty());
    assert_eq!(
        coordinator
            .peers
            .get(&second)
            .and_then(|state| state.incarnation),
        Some(second_incarnation)
    );
    Ok(())
}
