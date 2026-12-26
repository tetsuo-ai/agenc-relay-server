#![forbid(unsafe_code)]

//! Edge tests: a scripted coordinator on the link and a scripted client
//! connection drive the real registration router in edge mode through the
//! actor loop and storage.

use std::error::Error;
use std::future::Future;

use agenc_relay_client_wire::{FramedLine, WireMessage, parse_message};
use agenc_relay_domain::federation::{
    ChannelDetailRecord, MembershipRecord, MembershipView, ProjectedEvent, SessionEventView,
    SessionRecord, SourceView,
};
use agenc_relay_domain::{HistoryPolicy, PersistencePolicy, Role, Visibility};
use agenc_relay_federation_wire::{
    AssembledObject, AssemblyProgress, CanonicalEncode, DecodeBudget, DeliveryCursor, EventHeader,
    FederationFrame, FragmentAssembler, OperationDescriptor, RequestHeader, ResultHeader,
    SchemaObject, decode_request_operation, federation_object_id, split_fragments,
};
use agenc_relay_types::{
    AccountId, ChannelInstanceId, ChannelName, DisplayName, EventId, Generation, NetworkId,
    Nickname, OriginId, PublicCloak, RecoveryEpoch, Revision, ServerId, ServerIncarnation,
    SessionId, UserId, UtcSecond,
};
use tokio::sync::{mpsc, oneshot};

use super::arrivals::ReceivedResult;
use super::*;
use crate::connection::sink::ClientSink;
use crate::federation::codec::events::event_arm_object;
use crate::federation::codec::operations::{ClientCommand, FederatedOperation};
use crate::federation::codec::results::{ResultArm, SessionRegistered, reply_object};
use crate::federation::link::{LinkQueue, carrier_of, link_queue, parse_frame};
use crate::purpose::ListenerPurpose;
use crate::state_core::StateCoreExit;
use crate::state_core::inbox::{
    CloseReason, ConnectionClosePort, ConnectionOpenOutcome, LifecyclePhase, SourceAddressKey,
    StateCoreMessage, connection_close_channel, lifecycle_channel,
};
use crate::test_support::{FrameSink, StateCoreFixture, received, report_closed, varied_entropy};

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

/// How others see the client of the tests.
const QUINN: &str = "quinn!u-aaaaaaaaaa@h-bbbbbbbbbbbbbbbb.invalid";

mod calls;
mod commands;
mod connections;
mod crossing_commands;
mod durability;
mod ended_links;
mod ended_sessions;
mod held_echoes;
mod kill_reconstruction;
mod many_connections;
mod message_echo;
mod old_generations;
mod ordinary_batch;
mod outgoing;
mod paged_replies;
mod reconstruction_cause;
mod scripted;
pub(crate) mod talk;

mod restored_revisions;
mod shutdown_pending_install;
mod shutdown_recovery;

/// How long a test waits for what has to come.
const PATIENCE: std::time::Duration = std::time::Duration::from_secs(60);
const NETWORK: NetworkId = NetworkId::from_bytes([31; 32]);
const EDGE: ServerId = ServerId::from_bytes([36; 16]);
const EDGE_NAME: &str = "edge.example";
const EDGE_INCARNATION: ServerIncarnation = ServerIncarnation::from_bytes([35; 16]);
/// The coordinator fixture's own identity.
const HUB: ServerId = ServerId::from_bytes([32; 16]);
const HUB_NAME: &str = "server.example";
const HUB_INCARNATION: ServerIncarnation = ServerIncarnation::from_bytes([33; 16]);
const HUB_EPOCH: RecoveryEpoch = RecoveryEpoch::from_bytes([34; 16]);
const COORDINATOR: ServerId = ServerId::from_bytes([90; 16]);
const COORDINATOR_NAME: &str = "hub.example";
const COORDINATOR_EPOCH: RecoveryEpoch = RecoveryEpoch::from_bytes([91; 16]);
/// What the scripted coordinator serves from.
const COORDINATOR_DATABASE: CoordinatorDatabase = CoordinatorDatabase {
    incarnation: HUB_INCARNATION,
    recovery_epoch: COORDINATOR_EPOCH,
};

/// An edge whose copy is empty and has generation 1. Nothing says what it is a copy of.
fn resync_edge() -> EdgeFederation {
    let mut edge = EdgeFederation::new(EdgeConfig {
        network_id: NETWORK,
        server_id: EDGE,
        server_name: EDGE_NAME.to_owned(),
        incarnation: EDGE_INCARNATION,
        coordinator: coordinator_identity(),
    });
    assert_eq!(edge.replica.install(1, Vec::new()), Ok(()));
    edge.last_generation = 1;
    edge
}

#[tokio::test]
async fn resync_coordinator_ready_opens_the_origin_admission_gate() -> TestResult {
    let mut fixture = StateCoreFixture::new(varied_entropy())?;
    let mut edge = resync_edge();
    edge.phase = Phase::Origins;
    let outcome = edge.handle_frame(
        fixture.context_mut()?,
        FederationFrame::OriginReady {
            edge_server_id: EDGE,
            server_incarnation: EDGE_INCARNATION,
        },
    );
    assert!(outcome.is_ok(), "the coordinator READY must be accepted");
    assert_eq!(edge.phase, Phase::Active);
    Ok(())
}

/// An edge that has a copy of what the coordinator has, and its link.
fn synchronized_edge() -> (EdgeFederation, LinkQueue) {
    let mut edge = resync_edge();
    let queue = resync_snapshot_link(&mut edge);
    edge.installed = Some(COORDINATOR_DATABASE);
    edge.phase = Phase::Active;
    (edge, queue)
}

fn resync_snapshot_link(edge: &mut EdgeFederation) -> LinkQueue {
    let (handle, queue) = link_queue(1 << 20);
    edge.live = Some(LiveLink {
        link: LinkId::new(1),
        handle,
        coordinator: COORDINATOR_DATABASE,
    });
    edge.phase = Phase::Snapshot;
    queue
}

/// Opens a connection as the router does.
fn connect(
    edge: &mut EdgeFederation,
    context: &mut StateCoreContext,
    number: u64,
) -> TestResult<ConnectionGeneration> {
    let generation = ConnectionGeneration::new(number);
    context.sessions_mut().open(
        generation,
        ListenerPurpose::ClientOnion,
        SourceAddressKey::onion_listener(),
        FrameSink::new(generation, true) as std::sync::Arc<dyn ClientSink>,
    )?;
    edge.connection_opened(context, generation);
    Ok(generation)
}

/// Asks for the session of a guest as the router does.
fn ask_for_session(
    edge: &mut EdgeFederation,
    context: &mut StateCoreContext,
    connection: ConnectionGeneration,
    event_generation: u64,
    nickname: &str,
) -> Result<(), Violation> {
    let nickname = Nickname::parse(nickname).unwrap();
    let realname = DisplayName::prepare("Real Name").unwrap();
    request::send_session_open(
        edge,
        context,
        connection,
        event_generation,
        nickname,
        realname,
        false,
    )
}

/// Whether a completion says no more than that the next line of the client can run.
fn is_ready(completion: &EdgeCompletion) -> bool {
    matches!(completion, EdgeCompletion::Ready { .. })
}

/// A line of a client that is registered.
fn said(session_id: SessionId, line: &str) -> FederatedOperation {
    FederatedOperation::Command(ClientCommand {
        session_id,
        line: zeroize::Zeroizing::new(line.to_owned()),
        capabilities: String::new(),
        charged: true,
        channel_keys: 0,
        cursor: None,
    })
}

/// The command that a line of a client is, whose answer has the label of the line.
fn command_in(line: &str) -> TestResult<request::PendingKind> {
    let mut message = Box::new(parse_message(FramedLine::new(line)?)?.ok_or("empty line")?);
    message.address_answer(1, true);
    Ok(request::PendingKind::Command { message })
}

/// The command of a client while the coordinator works on it.
fn waiting_command(
    line: &str,
    header: RequestHeader,
    bytes: Vec<u8>,
) -> TestResult<request::PendingRequest> {
    Ok(request::PendingRequest {
        generation: ConnectionGeneration::new(1),
        kind: command_in(line)?,
        header,
        bytes,
        sent: true,
        held: Vec::new(),
    })
}

/// Takes every frame out of the queue of a link.
async fn queued(queue: &mut LinkQueue) -> TestResult<Vec<FederationFrame>> {
    let mut frames = Vec::new();
    while let Ok(line) = tokio::time::timeout(std::time::Duration::ZERO, queue.recv()).await {
        let line = line.ok_or("the edge closed the link")?;
        let frame = parse_frame(line.as_str().trim_end_matches("\r\n"), EDGE_NAME);
        frames.push(frame.map_err(|error| format!("{error:?}"))?);
    }
    Ok(frames)
}

/// The coordinator's answer to a declaration that it has stored.
fn acknowledgement(frame: &FederationFrame) -> Option<FederationFrame> {
    let (FederationFrame::OriginAdd { descriptor, .. }
    | FederationFrame::OriginUpdate { descriptor, .. }) = frame
    else {
        return None;
    };
    Some(FederationFrame::OriginAck {
        edge_server_id: EDGE,
        server_incarnation: descriptor.server_incarnation,
        origin_id: descriptor.origin_id,
        generation: descriptor.generation,
        object_id: Some(descriptor.object_id),
    })
}

/// Acknowledges declarations until no more follow. Returns the other frames.
async fn settle_declarations(
    edge: &mut EdgeFederation,
    context: &mut StateCoreContext,
    queue: &mut LinkQueue,
) -> TestResult<Vec<FederationFrame>> {
    let mut others = Vec::new();
    loop {
        let frames = queued(queue).await?;
        if frames.is_empty() {
            return Ok(others);
        }
        for frame in frames {
            let Some(answer) = acknowledgement(&frame) else {
                others.push(frame);
                continue;
            };
            edge.handle_frame(context, answer)
                .map_err(|violation| format!("the answer was refused: {violation:?}"))?;
        }
    }
}

/// The coordinator refuses a request.
fn refused(edge: &EdgeFederation, request_id: RequestId) -> TestResult<ReceivedResult> {
    let arm = ResultArm::Failed(agenc_relay_types::PublicErrorCode::SERVERBUSY);
    result_of(edge, request_id, &arm)
}

/// The coordinator's result of a request.
pub(super) fn result_of(
    edge: &EdgeFederation,
    request_id: RequestId,
    arm: &ResultArm,
) -> TestResult<ReceivedResult> {
    result_with(edge, request_id, arm, &[])
}

/// The coordinator's result of a request, with lines for the client.
fn result_with(
    edge: &EdgeFederation,
    request_id: RequestId,
    arm: &ResultArm,
    replies: &[WireMessage],
) -> TestResult<ReceivedResult> {
    let pending = edge.pending.get(&request_id).ok_or("request")?;
    let replay_key = pending.header.replay_key;
    let header = ResultHeader {
        network_id: pending.header.network_id,
        replay_key,
        request_id,
        request_object_id: federation_object_id(&pending.bytes),
        result_kind: arm.kind(),
    };
    let replies: Result<Vec<_>, _> = replies
        .iter()
        .map(|reply| reply_object(reply, EDGE_NAME))
        .collect();
    let result = header
        .build(&arm.to_object()?, replies?)?
        .encode_canonical()?;
    let descriptor = OperationDescriptor {
        addressed_server_id: replay_key.home_server_id,
        server_incarnation: replay_key.server_incarnation,
        origin_id: replay_key.origin_id,
        origin_generation: replay_key.origin_generation,
        operation_sequence: replay_key.operation_sequence,
        request_id,
        object_id: federation_object_id(result.as_slice()),
    };
    let object = resync_assembled(result.as_slice(), |fragment| FederationFrame::Result {
        descriptor,
        fragment,
    })?;
    Ok(ReceivedResult::new(descriptor, object, None))
}

/// Fills the queue of a link until it has no room for another object.
fn occupy(handle: &LinkHandle) -> TestResult {
    let ping = FederationFrame::Ping {
        peer_server_id: COORDINATOR,
        nonce: [1; 32],
    };
    while handle.has_room() {
        handle.try_send(ping.render(EDGE_NAME)?)?;
    }
    Ok(())
}

fn empty_snapshot(generation: u64) -> TestResult<agenc_relay_federation_wire::SnapshotIdentity> {
    Ok(agenc_relay_federation_wire::SnapshotIdentity {
        snapshot_token: agenc_relay_federation_wire::FederationHash32::from_bytes([86; 32]),
        recovery_epoch: COORDINATOR_EPOCH,
        projection_generation: generation,
        state_generation: 10,
        snapshot_digest: agenc_relay_federation_wire::snapshot_digest(
            &COORDINATOR_EPOCH,
            generation,
            10,
            &[],
        )?,
    })
}

fn resync_empty_snapshot(
    edge: &mut EdgeFederation,
    fixture: &mut StateCoreFixture,
) -> TestResult<agenc_relay_federation_wire::SnapshotIdentity> {
    let identity = empty_snapshot(2)?;
    sync::snapshot_begin(edge, identity, 0).map_err(|e| format!("begin: {e:?}"))?;
    sync::snapshot_end(edge, identity.snapshot_token).map_err(|e| format!("end: {e:?}"))?;
    sync::continue_install(edge, fixture.context_mut()?);
    Ok(identity)
}

#[tokio::test]
async fn resync_snapshot_receipt_survives_link_loss_while_the_last_page_commits() -> TestResult {
    let mut fixture = StateCoreFixture::new(varied_entropy())?;
    let mut edge = resync_edge();
    let _queue = resync_snapshot_link(&mut edge);
    let identity = resync_empty_snapshot(&mut edge, &mut fixture)?;
    edge.link_closed(LinkId::new(1));
    commit_edge_batches(&mut edge, &mut fixture).await?;
    assert!(
        sync::has_durable_ready(&edge),
        "the matching final receipt must retain READY work"
    );
    let mut queue = resync_snapshot_link(&mut edge);
    sync::begin(&mut edge);
    let line = tokio::time::timeout(std::time::Duration::from_secs(2), queue.recv())
        .await?
        .ok_or("READY replay")?;
    let frame = parse_frame(line.as_str().trim_end_matches("\r\n"), EDGE_NAME)
        .map_err(|e| format!("{e:?}"))?;
    assert!(
        matches!(frame, FederationFrame::SnapshotReady { identity: replayed, .. } if replayed == identity)
    );
    Ok(())
}

#[test]
fn resync_restored_pending_snapshot_rejects_a_wrong_digest() {
    use agenc_relay_storage::federation_records::{
        ProjectionGenerationState, ProjectionMarkerRecord,
    };
    let mut edge = resync_edge();
    let mut cause = crate::federation::edge::EdgeRestoreCause::Unclassified;
    let result = sync::restore_pending(
        &mut edge,
        COORDINATOR_DATABASE,
        2,
        ProjectionMarkerRecord {
            state: ProjectionGenerationState::Pending,
            state_generation: 10,
            entry_count: 0,
            entry_bytes: 0,
            digest: [0; 32],
            snapshot_token: Some([86; 32]),
            recovery_epoch: *COORDINATOR_EPOCH.as_bytes(),
        },
        Vec::new(),
        &mut cause,
    );
    assert!(
        result.is_err(),
        "authenticated marker bytes still need their snapshot digest checked"
    );
}

#[tokio::test]
async fn resync_snapshot_keeps_the_active_generation_until_active_commits() -> TestResult {
    let mut fixture = StateCoreFixture::new(varied_entropy())?;
    let mut edge = resync_edge();
    let _queue = resync_snapshot_link(&mut edge);
    let identity = resync_empty_snapshot(&mut edge, &mut fixture)?;
    commit_edge_batches(&mut edge, &mut fixture).await?;
    assert_eq!(
        edge.replica.projection_generation(),
        1,
        "READY installs only a pending generation"
    );
    sync::snapshot_active(&mut edge, fixture.context_mut()?, identity)
        .map_err(|e| format!("active: {e:?}"))?;
    assert_eq!(edge.replica.projection_generation(), 1);
    assert_ne!(edge.phase, Phase::Active);
    commit_edge_batches(&mut edge, &mut fixture).await?;
    assert_eq!(edge.replica.projection_generation(), 2);
    assert_ne!(
        edge.phase,
        Phase::Active,
        "origin replay still gates registrations"
    );
    Ok(())
}

#[tokio::test]
async fn resync_restart_resends_the_exact_durable_snapshot_ready() -> TestResult {
    let mut fixture = StateCoreFixture::new(varied_entropy())?;
    let mut edge = resync_edge();
    let _queue = resync_snapshot_link(&mut edge);
    let identity = resync_empty_snapshot(&mut edge, &mut fixture)?;
    commit_edge_batches(&mut edge, &mut fixture).await?;
    let mut restarted = resync_edge();
    fixture.restore_edge_state(&mut restarted)?;
    assert!(
        restarted.snapshot.is_some(),
        "READY identity disappeared at restart"
    );
    let mut queue = resync_snapshot_link(&mut restarted);
    sync::begin(&mut restarted);
    let message = tokio::time::timeout(std::time::Duration::from_secs(2), queue.recv())
        .await?
        .ok_or("no READY")?;
    let line = message.as_str();
    assert!(line.contains("FSNAPSHOT READY"), "{line}");
    assert!(line.contains(&identity.snapshot_token.to_text()), "{line}");
    Ok(())
}

#[tokio::test]
async fn resync_unencodable_projection_cannot_commit_its_delivery_cursor() -> TestResult {
    let mut fixture = StateCoreFixture::new(varied_entropy())?;
    let mut edge = resync_edge();
    edge.phase = Phase::Active;
    let mut record = session_record(
        SessionId::from_bytes([41; 16]),
        UserId::from_bytes([42; 16]),
        "quinn",
        1,
        1,
    )?;
    // Inject a projection encoding failure after event decoding. No client
    // sink exists, so rendering cannot reject the text before row staging.
    record.away = Some("a".repeat(1 << 20));
    let projected = ProjectedEvent::SessionVisible(SessionEventView {
        source: record.source_view(),
        home_projection: Some(record),
        channels: Vec::new(),
    });
    let event = events::ReceivedEvent {
        encoded_bytes: 1 << 20,
        header: EventHeader {
            network_id: NETWORK,
            target_server_id: EDGE,
            projection_generation: 1,
            coordinator_state_generation: 1,
            delivery_sequence: 0,
            event_id: EventId::from_bytes([43; 16]),
            event_kind: projected.kind(),
        },
        projected,
        _charge: None,
    };
    let event = arrivals::Arrival::Event(Box::new(event));
    edge.arrivals.push(event);
    assert!(edge.continue_work(fixture.context_mut()?).is_empty());
    assert_eq!(edge.counters().violations, 1);
    assert!(
        !fixture.context_mut()?.is_storing(),
        "a missing projection row must refuse the whole delivery batch"
    );
    assert_eq!(edge.replica.entry_count(), 0);
    assert_eq!(edge.cursor, None);
    Ok(())
}

/// Stores what the edge has taken in, batch after batch. The completions are those that have
/// something to say.
async fn commit_edge_batches(
    edge: &mut EdgeFederation,
    fixture: &mut StateCoreFixture,
) -> TestResult<Vec<EdgeCompletion>> {
    let mut outputs = Vec::new();
    for _ in 0..16 {
        outputs.extend(edge.continue_work(fixture.context_mut()?));
        if edge.commit.is_none() {
            return Ok(outputs);
        }
        fixture.commit_staged_batch().await?;
        let completions = edge.batch_applied(fixture.context_mut()?).into_iter();
        outputs.extend(completions.filter(|completion| !is_ready(completion)));
    }
    Err("the edge never settled".into())
}

fn resync_assembled(
    bytes: &[u8],
    frame: impl Fn(agenc_relay_federation_wire::FederationFragment) -> FederationFrame,
) -> TestResult<AssembledObject> {
    let mut assembler = FragmentAssembler::new();
    for fragment in split_fragments(federation_object_id(bytes), bytes)? {
        let frame = frame(fragment);
        let (_, key) = carrier_of(&frame).map_err(LinkCloseReason::label)?;
        if let AssemblyProgress::Complete(object) =
            assembler.admit(key, frame.fragment().ok_or("fragment")?, 0)?
        {
            return Ok(object);
        }
    }
    Err("object did not assemble".into())
}

fn coordinator_identity() -> PeerIdentity {
    PeerIdentity::new(COORDINATOR, COORDINATOR_NAME, [12; 32], [13; 32])
}

#[test]
fn resync_rejected_snapshot_install_retires_the_edge_link() {
    let mut edge = EdgeFederation::new(EdgeConfig {
        network_id: NETWORK,
        server_id: EDGE,
        server_name: EDGE_NAME.to_owned(),
        incarnation: EDGE_INCARNATION,
        coordinator: coordinator_identity(),
    });
    let (handle, _queue) = link_queue(1 << 20);
    edge.live = Some(LiveLink {
        link: LinkId::new(7),
        handle,
        coordinator: COORDINATOR_DATABASE,
    });
    edge.phase = Phase::Snapshot;
    edge.commit = Some(PendingCommit::SnapshotInstalled);
    edge.batch_rejected();
    assert_eq!(
        edge.phase,
        Phase::Down,
        "do not wait for remote snapshot expiry"
    );
    assert!(edge.commit.is_none());
}

/// The scripted coordinator side of the link.
struct Hub {
    link: LinkId,
    handle: LinkHandle,
    queue: LinkQueue,
    assembler: FragmentAssembler,
    inbox: mpsc::Sender<FederationInbound>,
    /// The generation of the replica that the edge has.
    generation: u64,
    next_sequence: u64,
    state_generation: u64,
}

impl Hub {
    fn new(inbox: mpsc::Sender<FederationInbound>) -> Self {
        let (handle, queue) = link_queue(1 << 20);
        Self {
            link: LinkId::new(7),
            handle,
            queue,
            assembler: FragmentAssembler::new(),
            inbox,
            generation: 1,
            next_sequence: 0,
            state_generation: 10,
        }
    }

    async fn send(&self, event: LinkEvent) -> TestResult {
        self.inbox
            .send(FederationInbound {
                link: self.link,
                peer: COORDINATOR,
                event,
                charge: None,
            })
            .await
            .map_err(|_| "edge inbox closed")?;
        Ok(())
    }

    async fn establish(&mut self) -> TestResult {
        self.link = LinkId::new(
            self.link
                .get()
                .checked_add(1)
                .ok_or("link attempt overflow")?,
        );
        let session = LinkSession {
            link: self.link,
            peer: COORDINATOR,
            peer_incarnation: COORDINATOR_DATABASE.incarnation,
            peer_recovery_epoch: COORDINATOR_DATABASE.recovery_epoch,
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

    async fn object(
        &mut self,
        encoded: &[u8],
        frame: impl Fn(agenc_relay_federation_wire::FederationFragment) -> FederationFrame,
    ) -> TestResult {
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
        let (Some(object), Some(carrier)) = (assembled, carrier) else {
            return Err("scripted object did not assemble".into());
        };
        self.send(LinkEvent::Object { carrier, object }).await
    }

    async fn next_frame(&mut self) -> TestResult<FederationFrame> {
        let line = tokio::time::timeout(std::time::Duration::from_secs(20), self.queue.recv())
            .await
            .map_err(|_| "no line from the edge")?
            .ok_or("edge closed the link")?;
        let text = line.as_str().trim_end_matches("\r\n").to_owned();
        Ok(parse_frame(&text, EDGE_NAME).map_err(|error| format!("{error:?}: {text}"))?)
    }

    /// Reads frames until one satisfies `accept`, assembling objects.
    async fn expect_frame(
        &mut self,
        accept: impl Fn(&FederationFrame, Option<&AssembledObject>) -> bool,
    ) -> TestResult<(FederationFrame, Option<AssembledObject>)> {
        for _ in 0..512 {
            let frame = self.next_frame().await?;
            let object = match frame.fragment() {
                Some(fragment) => {
                    let (_, key) = carrier_of(&frame).map_err(LinkCloseReason::label)?;
                    match self.assembler.admit(key, fragment, 0)? {
                        AssemblyProgress::Complete(object) => Some(object),
                        AssemblyProgress::Incomplete { .. } => continue,
                    }
                }
                None => None,
            };
            if accept(&frame, object.as_ref()) {
                return Ok((frame, object));
            }
        }
        Err("the edge never sent the expected frame".into())
    }

    /// Reads the next request and returns its header and decoded operation.
    async fn next_request(&mut self) -> TestResult<(RequestHeader, FederatedOperation, Vec<u8>)> {
        let (_, object) = self
            .expect_frame(|frame, object| {
                matches!(frame, FederationFrame::Request { .. }) && object.is_some()
            })
            .await?;
        let object = object.ok_or("request without object")?;
        let mut budget = DecodeBudget::new(1 << 20, 4_096);
        let request =
            SchemaObject::decode_exact("FederationRequest", object.as_slice(), &mut budget)?;
        let header = RequestHeader::from_object(&request)?;
        let arm = decode_request_operation(&request, &mut budget)?;
        let operation = FederatedOperation::from_object(header.opcode, &arm)?;
        Ok((header, operation, object.as_slice().to_vec()))
    }

    /// The identity of the event that takes the place `sequence`.
    fn event_id(sequence: u64) -> EventId {
        let mut id = [0_u8; 16];
        id[..8].copy_from_slice(&sequence.to_be_bytes());
        id[15] = 1;
        EventId::from_bytes(id)
    }

    /// Sends one event to the edge and returns its place.
    async fn send_event(&mut self, event: &ProjectedEvent) -> TestResult<u64> {
        let header = EventHeader {
            network_id: NETWORK,
            target_server_id: EDGE,
            projection_generation: self.generation,
            coordinator_state_generation: self.state_generation,
            delivery_sequence: self.next_sequence,
            event_id: Self::event_id(self.next_sequence),
            event_kind: event.kind(),
        };
        let arm = event_arm_object(event).map_err(|error| format!("event arm: {error:?}"))?;
        let object = header
            .build(&arm)
            .map_err(|error| format!("event header: {error:?}"))?;
        let encoded = object
            .encode_canonical()
            .map_err(|error| format!("event encode: {error:?}"))?;
        self.send_event_object(encoded.as_slice()).await
    }

    /// Sends these bytes as the next event and returns its place.
    async fn send_event_object(&mut self, encoded: &[u8]) -> TestResult<u64> {
        let sequence = self.next_sequence;
        self.next_sequence += 1;
        let descriptor = agenc_relay_federation_wire::EventDescriptor {
            target_server_id: EDGE,
            delivery_sequence: sequence,
            event_id: Self::event_id(sequence),
            object_id: federation_object_id(encoded),
        };
        self.object(encoded, |fragment| FederationFrame::Event {
            descriptor,
            fragment,
        })
        .await?;
        Ok(sequence)
    }

    /// Sends one event to the edge and waits for its ACK.
    async fn event(&mut self, event: &ProjectedEvent) -> TestResult<EventId> {
        let sequence = self.send_event(event).await?;
        let event_id = Self::event_id(sequence);
        let (frame, _) = self
            .expect_frame(|frame, _| matches!(frame, FederationFrame::Ack { .. }))
            .await?;
        let FederationFrame::Ack {
            delivery_sequence,
            event_id: acked,
            ..
        } = frame
        else {
            return Err("expected FACK".into());
        };
        assert_eq!(delivery_sequence, sequence);
        assert_eq!(acked, event_id);
        Ok(event_id)
    }

    /// Waits until the edge ends the link.
    async fn expect_closed(&self) -> TestResult {
        let ended = tokio::time::timeout(std::time::Duration::from_secs(20), self.queue.ended());
        ended.await.map_err(|_| "link stayed open")?;
        Ok(())
    }

    /// Answers a command with these lines.
    async fn answer(
        &mut self,
        request: (&RequestHeader, &[u8]),
        replies: Vec<WireMessage>,
    ) -> TestResult {
        self.result(request, &ResultArm::Answered, replies).await
    }

    /// Sends the result of a request.
    async fn result(
        &mut self,
        (header, request_bytes): (&RequestHeader, &[u8]),
        arm: &ResultArm,
        replies: Vec<WireMessage>,
    ) -> TestResult {
        let result_header = ResultHeader {
            network_id: NETWORK,
            replay_key: header.replay_key,
            request_id: header.request_id,
            request_object_id: federation_object_id(request_bytes),
            result_kind: arm.kind(),
        };
        let mut reply_objects = Vec::new();
        for reply in &replies {
            reply_objects.push(reply_object(reply, COORDINATOR_NAME)?);
        }
        let arm_object = arm
            .to_object()
            .map_err(|error| format!("result arm: {error:?}"))?;
        let encoded = result_header
            .build(&arm_object, reply_objects)
            .map_err(|error| format!("result header: {error:?}"))?
            .encode_canonical()
            .map_err(|error| format!("result encode: {error:?}"))?
            .as_slice()
            .to_vec();
        let descriptor = OperationDescriptor {
            addressed_server_id: EDGE,
            server_incarnation: header.replay_key.server_incarnation,
            origin_id: header.replay_key.origin_id,
            origin_generation: header.replay_key.origin_generation,
            operation_sequence: header.replay_key.operation_sequence,
            request_id: header.request_id,
            object_id: federation_object_id(&encoded),
        };
        self.object(&encoded, |fragment| FederationFrame::Result {
            descriptor,
            fragment,
        })
        .await
    }

    /// Opens the session that a client has asked for.
    async fn open_session(
        &mut self,
        request: (&RequestHeader, &[u8]),
        nickname: &str,
        account: Option<AccountId>,
    ) -> TestResult<(SessionId, UserId)> {
        let session_id = SessionId::from_bytes([61; 16]);
        let user_id = UserId::from_bytes([62; 16]);
        self.state_generation += 1;
        let generation = self.state_generation;
        let mut record = session_record(session_id, user_id, nickname, generation, 1)?;
        let first = Generation::new(1);
        record.account = account.map(|account| (account, first));
        let visible = ProjectedEvent::SessionVisible(SessionEventView {
            source: record.source_view(),
            home_projection: Some(record),
            channels: Vec::new(),
        });
        self.event(&visible).await?;
        let registered = ResultArm::SessionRegistered(SessionRegistered {
            session_id,
            user_id,
            account: account.map(|account| (account, 1)),
        });
        self.result(request, &registered, Vec::new()).await?;
        Ok((session_id, user_id))
    }

    /// Waits until the edge has ended the link, and makes the next one.
    async fn next_link(&mut self) -> TestResult {
        self.expect_closed().await?;
        (self.handle, self.queue) = link_queue(1 << 20);
        self.establish().await?;
        self.synchronize().await
    }

    /// Answers the origin exchange and FRESUME on a fresh link.
    async fn synchronize(&mut self) -> TestResult {
        self.resume_base().await?;
        self.expect_frame(|frame, _| matches!(frame, FederationFrame::OriginReset { .. }))
            .await?;
        self.origins_ready().await
    }

    /// Makes the next link for an edge with one connection, and confirms this one.
    async fn relink(&mut self) -> TestResult {
        self.establish().await?;
        self.resume_base().await?;
        self.ack_origin().await?;
        self.origins_ready().await
    }

    /// Has heard of all connections, and takes requests.
    async fn origins_ready(&mut self) -> TestResult {
        self.frame(FederationFrame::OriginReady {
            edge_server_id: EDGE,
            server_incarnation: EDGE_INCARNATION,
        })
        .await
    }

    /// Lets an edge go on that has a copy of the state, and gives another one its first copy.
    async fn resume_base(&mut self) -> TestResult {
        let (frame, _) = self
            .expect_frame(|frame, _| matches!(frame, FederationFrame::Resume { .. }))
            .await?;
        let FederationFrame::Resume {
            projection_generation,
            cursor,
            ..
        } = frame
        else {
            return Err("expected FRESUME".into());
        };
        let has_none = matches!(cursor, DeliveryCursor::At { delivery_sequence, .. }
            if delivery_sequence == u64::MAX);
        if has_none {
            return self.give_empty_snapshot(projection_generation + 1).await;
        }
        self.frame(FederationFrame::ResumeOk {
            edge_server_id: EDGE,
            projection_generation,
            next_delivery_sequence: self.next_sequence,
        })
        .await
    }

    async fn give_empty_snapshot(&mut self, generation: u64) -> TestResult {
        let identity = empty_snapshot(generation)?;
        let edge_server_id = EDGE;
        for frame in [
            FederationFrame::ResumeSnapshot { edge_server_id },
            FederationFrame::SnapshotBegin {
                edge_server_id,
                identity,
                entry_count: 0,
            },
            FederationFrame::SnapshotEnd {
                edge_server_id,
                snapshot_token: identity.snapshot_token,
            },
        ] {
            self.frame(frame).await?;
        }
        self.expect_frame(|frame, _| matches!(frame, FederationFrame::SnapshotReady { .. }))
            .await?;
        self.generation = generation;
        self.next_sequence = 0;
        self.frame(FederationFrame::SnapshotActive {
            edge_server_id,
            identity,
        })
        .await
    }

    /// Acknowledges an origin declaration.
    async fn ack_origin(&mut self) -> TestResult {
        let (frame, object) = self
            .expect_frame(|frame, object| {
                matches!(
                    frame,
                    FederationFrame::OriginAdd { .. } | FederationFrame::OriginUpdate { .. }
                ) && object.is_some()
            })
            .await?;
        let (FederationFrame::OriginAdd { descriptor, .. }
        | FederationFrame::OriginUpdate { descriptor, .. }) = frame
        else {
            return Err("expected an origin declaration".into());
        };
        let object = object.ok_or("origin without object")?;
        self.frame(FederationFrame::OriginAck {
            edge_server_id: EDGE,
            server_incarnation: descriptor.server_incarnation,
            origin_id: descriptor.origin_id,
            generation: descriptor.generation,
            object_id: Some(object.object_id()),
        })
        .await
    }
}

fn cloak(seed: u8) -> TestResult<PublicCloak> {
    Ok(agenc_relay_testkit::deterministic_cloak(seed)?)
}

fn source(user_id: UserId, nickname: &str, seed: u8) -> TestResult<SourceView> {
    Ok(SourceView {
        user_id,
        nickname: Nickname::parse(nickname)?,
        public_cloak: cloak(seed)?,
        account_label: None,
    })
}

fn session_record(
    session_id: SessionId,
    user_id: UserId,
    nickname: &str,
    revision: u64,
    seed: u8,
) -> TestResult<SessionRecord> {
    Ok(SessionRecord {
        session_id,
        user_id,
        home_server_id: EDGE,
        session_revision: Revision::new(revision),
        account: None,
        nickname: Nickname::parse(nickname)?,
        display_name: DisplayName::prepare("Real Name")?,
        public_cloak: cloak(seed)?,
        account_label: None,
        away: None,
    })
}

async fn run_edge<Driver, Output>(
    driver: impl FnOnce(mpsc::Sender<FederationInbound>, mpsc::Sender<StateCoreMessage>) -> Driver,
) -> TestResult<Output>
where
    Driver: Future<Output = TestResult<Output>>,
{
    run_edge_with_closes(|federation, inbox, _closes| driver(federation, inbox)).await
}

/// Runs the edge like `run_edge` and hands the driver the physical-close
/// port, so a test can end a client connection the way the transport does.
async fn run_edge_with_closes<Driver, Output>(
    driver: impl FnOnce(
        mpsc::Sender<FederationInbound>,
        mpsc::Sender<StateCoreMessage>,
        ConnectionClosePort,
    ) -> Driver,
) -> TestResult<Output>
where
    Driver: Future<Output = TestResult<Output>>,
{
    let mut fixture = StateCoreFixture::with_edge(varied_entropy(), coordinator_identity())?;
    let mut parts = fixture.take_run_parts()?;
    let (inbox, inbox_receiver) = mpsc::channel(8);
    let (federation, federation_receiver) = mpsc::channel(64);
    parts.state.install_federation_inbox(federation_receiver);
    let (close_port, close_inbox) = connection_close_channel();
    let (lifecycle, lifecycle_receiver) = lifecycle_channel();
    let token = crate::cancel::CancellationToken::root();
    let driven = async move {
        let output = driver(federation, inbox, close_port).await;
        let _stopped = lifecycle.request(LifecyclePhase::Stop).await;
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
        return Err(format!("edge exited with {exit:?}").into());
    }
    output
}

/// One scripted client.
pub(crate) struct Client {
    generation: ConnectionGeneration,
    pub(crate) sink: std::sync::Arc<FrameSink>,
    inbox: mpsc::Sender<StateCoreMessage>,
    sequence: u64,
}

impl Client {
    pub(crate) async fn open(
        inbox: mpsc::Sender<StateCoreMessage>,
        number: u64,
    ) -> TestResult<Self> {
        let generation = ConnectionGeneration::new(number);
        let sink = FrameSink::new(generation, true);
        let (acknowledgement, accepted) = oneshot::channel();
        inbox
            .send(StateCoreMessage::Opened {
                generation,
                purpose: ListenerPurpose::ClientOnion,
                source: SourceAddressKey::onion_listener(),
                sink: std::sync::Arc::clone(&sink) as std::sync::Arc<dyn ClientSink>,
                acknowledgement,
            })
            .await
            .map_err(|_| "edge inbox closed")?;
        if matches!(accepted.await?, ConnectionOpenOutcome::Refused) {
            return Err(format!("the relay refuses connection {number}").into());
        }
        Ok(Self {
            generation,
            sink,
            inbox,
            sequence: 0,
        })
    }

    /// Reports the physical close of the connection after its last line.
    pub(crate) fn close(&self, closes: &ConnectionClosePort) -> TestResult {
        let reason = CloseReason::TransportLoss;
        report_closed(closes, self.generation, reason, self.sequence)
    }

    pub(crate) async fn line(&mut self, line: &str) -> TestResult {
        self.sequence += 1;
        let message = received(line.as_bytes())?;
        self.inbox
            .send(StateCoreMessage::Line {
                generation: self.generation,
                sequence: self.sequence,
                message: Box::new(message),
                place: None,
            })
            .await
            .map_err(|_| "edge inbox closed")?;
        Ok(())
    }

    async fn wait_for_any(&self, needles: &[&str]) -> TestResult<Vec<String>> {
        let is_one = |line: &String| needles.iter().any(|needle| line.contains(needle));
        wait_until(|| Some(self.sink.lines()).filter(|lines| lines.iter().any(is_one)))
            .await
            .ok_or_else(|| self.never_heard(&format!("{needles:?}")))
    }

    pub(crate) async fn wait_for(&self, needle: &str) -> TestResult<Vec<String>> {
        self.wait_for_any(&[needle]).await
    }

    /// The error of a test that waited in vain. It names only the commands that came instead.
    fn never_heard(&self, expected: &str) -> Box<dyn Error> {
        let lines = self.sink.lines();
        let commands = scripted::commands(&lines);
        format!("the client never heard {expected}, but {commands:?}").into()
    }
}

/// Waits until `look` finds what has to come. A machine that is busy with others takes its time.
async fn wait_until<Found>(look: impl Fn() -> Option<Found>) -> Option<Found> {
    let found = async {
        loop {
            if let Some(found) = look() {
                return found;
            }
            tokio::time::sleep(std::time::Duration::from_millis(2)).await;
        }
    };
    tokio::time::timeout(PATIENCE, found).await.ok()
}

/// The answer to a JOIN says all that the client hears of it. The events that come before it are
/// for the others.
#[tokio::test]
async fn an_edge_registers_a_client_and_brings_it_into_a_channel() -> TestResult {
    run_edge(|federation, inbox| async move {
        let mut hub = Hub::new(federation);
        hub.establish().await?;
        hub.synchronize().await?;
        let mut client = Client::open(inbox, 1).await?;
        hub.ack_origin().await?;
        client.line("NICK quinn").await?;
        client.line("USER quinn 0 * :Quinn Real").await?;
        let (header, operation, bytes) = hub.next_request().await?;
        let FederatedOperation::SessionOpen {
            nickname,
            logged_in,
            ..
        } = &operation
        else {
            return Err("expected session_open".into());
        };
        assert_eq!((nickname.presentation(), *logged_in), ("quinn", false));
        let (_, user_id) = hub.open_session((&header, &bytes), "quinn", None).await?;
        client.wait_for(" 001 quinn ").await?;
        hub.ack_origin().await?;

        client.line("JOIN #Edge").await?;
        let (header, join, bytes) = hub.next_request().await?;
        assert_eq!(asked(&join)?, ("JOIN #Edge", true));
        for event in joined(&mut hub, user_id)? {
            hub.event(&event).await?;
        }
        let topic = numeric(331, &["#Edge"], "No topic is set")?;
        let early = client.sink.lines();
        assert!(
            !early.iter().any(|line| line.contains(" JOIN ")),
            "{early:?}"
        );
        let own = WireMessage::new(QUINN, "JOIN", &["#Edge"], None)?;
        hub.answer((&header, &bytes), vec![own, topic]).await?;

        let (header, names, bytes) = hub.next_request().await?;
        assert_eq!(asked(&names)?, ("NAMES #Edge", false));
        let lines = vec![
            numeric(353, &["=", "#Edge"], "~quinn")?,
            numeric(366, &["#Edge"], "End of NAMES list")?,
        ];
        hub.answer((&header, &bytes), lines).await?;
        let lines = client.wait_for(" 366 quinn #Edge ").await?;
        let heard: Vec<_> = lines
            .iter()
            .filter(|line| line.contains("#Edge"))
            .map(|line| line.split_ascii_whitespace().nth(1))
            .collect();
        assert_eq!(heard, [Some("JOIN"), Some("331"), Some("353"), Some("366")]);
        let names = ":edge.example 353 quinn = #Edge :~quinn".to_owned();
        assert!(lines.contains(&names), "{lines:?}");
        Ok(())
    })
    .await
}

/// The line of a command, and whether the coordinator is to charge it.
fn asked(operation: &FederatedOperation) -> TestResult<(&str, bool)> {
    match operation {
        FederatedOperation::Command(command) => Ok((command.line.as_str(), command.charged)),
        _ => Err("expected a command".into()),
    }
}

/// A line of the coordinator for quinn.
fn numeric(code: u16, middle: &[&str], text: &str) -> TestResult<WireMessage> {
    let line =
        agenc_relay_client_wire::numeric_reply(COORDINATOR_NAME, code, "quinn", middle, Some(text));
    Ok(line?)
}

/// The events that bring quinn into a new channel.
fn joined(hub: &mut Hub, user_id: UserId) -> TestResult<[ProjectedEvent; 2]> {
    let channel_id = ChannelInstanceId::from_bytes([63; 16]);
    hub.state_generation += 1;
    let revision = Revision::new(hub.state_generation);
    let channel = ProjectedEvent::ChannelVisible(ChannelDetailRecord {
        channel_id,
        name: ChannelName::parse("#Edge")?,
        channel_revision: revision,
        visibility: Visibility::Listed,
        persistence: PersistencePolicy::Ephemeral,
        simple_mode_bits: 4,
        history: HistoryPolicy::Off,
    });
    let member = ProjectedEvent::MemberJoined {
        view: MembershipView {
            membership: MembershipRecord {
                channel_id,
                user_id,
                role: Role::Owner,
                membership_revision: revision,
                joined_at: UtcSecond::from_unix_seconds(5),
            },
            source: source(user_id, "quinn", 1)?,
        },
        home_session_revision: Some(revision),
        display_name: DisplayName::prepare("Quinn Real")?,
    };
    Ok([channel, member])
}

#[tokio::test]
async fn global_commands_fail_closed_while_the_link_is_down() -> TestResult {
    run_edge(|federation, inbox| async move {
        let mut hub = Hub::new(federation);
        hub.establish().await?;
        hub.synchronize().await?;
        let mut client = Client::open(inbox, 1).await?;
        hub.ack_origin().await?;
        client.line("NICK rosa").await?;
        client.line("USER rosa 0 * :Rosa Real").await?;
        let (header, _, bytes) = hub.next_request().await?;
        hub.open_session((&header, &bytes), "rosa", None).await?;
        client.wait_for(" 001 rosa ").await?;
        hub.ack_origin().await?;
        // The coordinator link drops; global work fails closed, PING works.
        hub.send(LinkEvent::Closed).await?;
        client.line("PRIVMSG #edge :anyone").await?;
        client
            .wait_for(" 263 rosa PRIVMSG :The network is unavailable")
            .await?;
        client.line("PING :still-here").await?;
        client.wait_for("PONG").await?;
        client.line("MODE rosa").await?;
        let lines = client
            .wait_for_any(&[" 221 rosa +i", " 263 rosa MODE "])
            .await?;
        assert!(
            lines.iter().any(|line| line.contains(" 221 rosa +i")),
            "{lines:?}"
        );
        Ok(())
    })
    .await
}

/// A client can leave while the update of its origin is on its way. Its session is closed once
/// the coordinator has the update, and then its origin is deleted at the updated generation: the
/// coordinator refuses any other one and ends the link.
#[tokio::test]
async fn a_client_that_leaves_before_its_update_is_acknowledged_is_closed_after_it() -> TestResult {
    run_edge_with_closes(|federation, inbox, closes| async move {
        let mut hub = Hub::new(federation);
        hub.establish().await?;
        hub.synchronize().await?;
        let mut client = Client::open(inbox.clone(), 1).await?;
        hub.ack_origin().await?;
        client.line("NICK rosa").await?;
        client.line("USER rosa 0 * :Rosa Real").await?;
        let (header, _, bytes) = hub.next_request().await?;
        hub.open_session((&header, &bytes), "rosa", None).await?;
        client.wait_for(" 001 rosa ").await?;
        // The registration update is sent but not yet acknowledged.
        let (update, object) = hub
            .expect_frame(|frame, object| {
                matches!(frame, FederationFrame::OriginUpdate { .. }) && object.is_some()
            })
            .await?;
        let FederationFrame::OriginUpdate { descriptor, .. } = update else {
            return Err("expected the registration update".into());
        };
        let object = object.ok_or("update without object")?;
        assert_eq!(descriptor.generation, 1);
        // The client leaves before the acknowledgement arrives.
        client.close(&closes)?;
        hub.frame(FederationFrame::OriginAck {
            edge_server_id: EDGE,
            server_incarnation: descriptor.server_incarnation,
            origin_id: descriptor.origin_id,
            generation: 1,
            object_id: Some(object.object_id()),
        })
        .await?;
        let (close, operation, bytes) = hub.next_request().await?;
        let FederatedOperation::SessionClose { reason, .. } = &operation else {
            return Err("expected the end of the session".into());
        };
        assert_eq!(reason, "connection closed");
        hub.answer((&close, &bytes), Vec::new()).await?;
        let (deletion, _) = hub
            .expect_frame(|frame, _| matches!(frame, FederationFrame::OriginDel { .. }))
            .await?;
        let FederationFrame::OriginDel {
            origin_id,
            generation: deleted_generation,
            next_operation_sequence,
            ..
        } = deletion
        else {
            return Err("expected the DEL".into());
        };
        assert_eq!(origin_id, descriptor.origin_id);
        assert_eq!((deleted_generation, next_operation_sequence), (1, 1));
        hub.frame(FederationFrame::OriginAck {
            edge_server_id: EDGE,
            server_incarnation: descriptor.server_incarnation,
            origin_id,
            generation: 1,
            object_id: None,
        })
        .await?;
        let _another = Client::open(inbox, 2).await?;
        hub.ack_origin().await?;
        Ok(())
    })
    .await
}

/// The next link does not declare a client that left while the link was down, and says that the
/// others are all: the coordinator ends what is missing.
#[tokio::test]
async fn a_client_that_leaves_while_the_link_is_down_is_not_declared_again() -> TestResult {
    run_edge_with_closes(|federation, inbox, closes| async move {
        let mut hub = Hub::new(federation);
        hub.establish().await?;
        hub.synchronize().await?;
        let mut leaving = Client::open(inbox.clone(), 1).await?;
        hub.ack_origin().await?;
        leaving.line("NICK rosa").await?;
        leaving.line("USER rosa 0 * :Rosa Real").await?;
        let (header, _, bytes) = hub.next_request().await?;
        hub.open_session((&header, &bytes), "rosa", None).await?;
        leaving.wait_for(" 001 rosa ").await?;
        hub.ack_origin().await?;
        let _staying = Client::open(inbox.clone(), 2).await?;
        let (staying, _) = hub
            .expect_frame(|frame, _| matches!(frame, FederationFrame::OriginAdd { .. }))
            .await?;
        hub.send(LinkEvent::Closed).await?;
        leaving.line("WHO #room").await?;
        leaving.wait_for(" 263 rosa WHO ").await?;
        leaving.close(&closes)?;
        let passing = Client::open(inbox, 3).await?;
        passing.close(&closes)?;

        hub.establish().await?;
        hub.resume_base().await?;
        hub.expect_frame(|frame, _| matches!(frame, FederationFrame::OriginReset { .. }))
            .await?;
        let declared = hub.next_frame().await?;
        assert!(
            declared.render(EDGE_NAME)?.as_str() == staying.render(EDGE_NAME)?.as_str(),
            "the other client is declared as it was before"
        );
        let end = hub.next_frame().await?;
        assert!(matches!(end, FederationFrame::OriginEnd { .. }));
        Ok(())
    })
    .await
}

/// Pumps rendered lines from one side's link queue into the other side's
/// inbox exactly as the link task would, assembling objects on the way.
async fn pump(
    mut queue: LinkQueue,
    expected_prefix: &str,
    inbox: mpsc::Sender<FederationInbound>,
    link: LinkId,
    peer: ServerId,
) {
    let mut assembler = FragmentAssembler::new();
    while let Some(line) = queue.recv().await {
        let text = line.as_str().trim_end_matches("\r\n").to_owned();
        let Ok(frame) = parse_frame(&text, expected_prefix) else {
            break;
        };
        let event = match frame.fragment() {
            Some(fragment) => {
                let Ok((carrier, key)) = carrier_of(&frame) else {
                    break;
                };
                match assembler.admit(key, fragment, 0) {
                    Ok(AssemblyProgress::Complete(object)) => LinkEvent::Object { carrier, object },
                    Ok(AssemblyProgress::Incomplete { .. }) => continue,
                    Err(_) => break,
                }
            }
            None => LinkEvent::Frame(frame),
        };
        if inbox
            .send(FederationInbound {
                link,
                peer,
                event,
                charge: None,
            })
            .await
            .is_err()
        {
            break;
        }
    }
    let _closed = inbox
        .send(FederationInbound {
            link,
            peer,
            event: LinkEvent::Closed,
            charge: None,
        })
        .await;
}

/// A running state owner with its inboxes.
pub(crate) struct Node {
    pub(crate) federation: mpsc::Sender<FederationInbound>,
    pub(crate) relay: Relay,
    pub(crate) lifecycle: crate::state_core::inbox::LifecycleControl,
}

/// Where the clients of one node connect, and where the end of a connection is reported.
#[derive(Clone)]
pub(crate) struct Relay {
    pub(crate) inbox: mpsc::Sender<StateCoreMessage>,
    closes: ConnectionClosePort,
}

pub(crate) fn start_node(
    fixture: &mut StateCoreFixture,
) -> TestResult<(Node, impl Future<Output = StateCoreExit> + use<>)> {
    let mut parts = fixture.take_run_parts()?;
    let (inbox, inbox_receiver) = mpsc::channel(8);
    let (federation, federation_receiver) = mpsc::channel(64);
    parts.state.install_federation_inbox(federation_receiver);
    let (closes, close_inbox) = connection_close_channel();
    let (lifecycle, lifecycle_receiver) = lifecycle_channel();
    let token = crate::cancel::CancellationToken::root();
    let run = async move {
        parts
            .state
            .run(
                inbox_receiver,
                close_inbox,
                lifecycle_receiver,
                parts.storage,
                parts.storage_reads,
                parts.checkpoints,
                parts.crypto,
                token,
            )
            .await
    };
    Ok((
        Node {
            federation,
            relay: Relay { inbox, closes },
            lifecycle,
        },
        run,
    ))
}

fn hub_identity() -> PeerIdentity {
    PeerIdentity::new(HUB, HUB_NAME, [16; 32], [17; 32])
}

fn edge_identity() -> PeerIdentity {
    PeerIdentity::new(EDGE, EDGE_NAME, [14; 32], [15; 32])
}

/// Registers a fresh connection once the edge reports the network as
/// available; the link synchronizes concurrently with the first client.
/// Somebody else with the same name can still be on the way out.
async fn register_when_available(
    inbox: &mpsc::Sender<StateCoreMessage>,
    first_number: u64,
    nickname: &str,
    capabilities: Option<&str>,
) -> TestResult<Client> {
    let begin = std::time::Instant::now();
    let mut number = first_number;
    while begin.elapsed() < PATIENCE {
        let mut client = Client::open(inbox.clone(), number).await?;
        if let Some(capabilities) = capabilities {
            client.line("CAP LS 302").await?;
            client.line(&format!("CAP REQ :{capabilities}")).await?;
        }
        client.line(&format!("NICK {nickname}")).await?;
        client
            .line(&format!("USER {nickname} 0 * :{nickname} Real"))
            .await?;
        if capabilities.is_some() {
            client.line("CAP END").await?;
        }
        let answers = [" 001 ", "The network is unavailable", " 433 "];
        let lines = client.wait_for_any(&answers).await?;
        if lines.iter().any(|line| line.contains(" 001 ")) {
            return Ok(client);
        }
        // No test uses such a number for another client.
        number += 1 << 32;
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    Err("the edge never reported the network as available".into())
}

async fn register(client: &mut Client, nickname: &str) -> TestResult {
    client.line(&format!("NICK {nickname}")).await?;
    client
        .line(&format!("USER {nickname} 0 * :{nickname} Real"))
        .await?;
    client.wait_for(&format!(" 001 {nickname} ")).await?;
    Ok(())
}

#[tokio::test]
async fn edge_and_coordinator_interoperate_over_a_bridged_link() -> TestResult {
    // The coordinator serves no clients here; its inbox stays open until stop.
    run_bridge(|_hub_inbox, edge_inbox| exchange_over_bridge(edge_inbox)).await
}

/// Runs a coordinator and its edge over a bridged link and hands `driver`
/// the coordinator's and the edge's client inboxes.
async fn run_bridge<Driver>(
    driver: impl FnOnce(mpsc::Sender<StateCoreMessage>, mpsc::Sender<StateCoreMessage>) -> Driver,
) -> TestResult
where
    Driver: Future<Output = TestResult>,
{
    run_network(|_| Ok(()), |hub, edge| driver(hub.inbox, edge.inbox)).await
}

/// Runs a coordinator and its edge, each after `prepare`, and hands `driver`
/// what their clients connect to; both nodes stop after the driver ends.
async fn run_network<Driver, Output>(
    prepare: impl Fn(&mut StateCoreFixture) -> TestResult,
    driver: impl FnOnce(Relay, Relay) -> Driver,
) -> TestResult<Output>
where
    Driver: Future<Output = TestResult<Output>>,
{
    let bridged = async |hub: &Node, edge: &Node| drive_bridge(hub, edge, driver).await;
    run_relays(prepare, bridged).await
}

/// Runs a coordinator and its edge without a link between them.
async fn run_relays<Output>(
    prepare: impl Fn(&mut StateCoreFixture) -> TestResult,
    driver: impl AsyncFnOnce(&Node, &Node) -> TestResult<Output>,
) -> TestResult<Output> {
    let mut coordinator_fixture =
        StateCoreFixture::with_federation_coordinator(varied_entropy(), vec![edge_identity()])?;
    let mut edge_fixture = StateCoreFixture::with_edge(varied_entropy(), hub_identity())?;
    prepare(&mut coordinator_fixture)?;
    prepare(&mut edge_fixture)?;
    let (hub, hub_run) = start_node(&mut coordinator_fixture)?;
    let (edge, edge_run) = start_node(&mut edge_fixture)?;
    let hub_task = tokio::spawn(hub_run);
    let edge_task = tokio::spawn(edge_run);
    let outcome = driver(&hub, &edge).await;
    let _stop_edge = edge.lifecycle.request(LifecyclePhase::Stop).await;
    let _stop_hub = hub.lifecycle.request(LifecyclePhase::Stop).await;
    let hub_exit = tokio::time::timeout(std::time::Duration::from_secs(10), hub_task).await??;
    let edge_exit = tokio::time::timeout(std::time::Duration::from_secs(10), edge_task).await??;
    let output = outcome?;
    assert!(matches!(hub_exit, StateCoreExit::Stopped), "{hub_exit:?}");
    assert!(matches!(edge_exit, StateCoreExit::Stopped), "{edge_exit:?}");
    Ok(output)
}

/// Establishes the bridged link and runs `driver` over both nodes.
async fn drive_bridge<Driver, Output>(
    hub: &Node,
    edge: &Node,
    driver: impl FnOnce(Relay, Relay) -> Driver,
) -> TestResult<Output>
where
    Driver: Future<Output = TestResult<Output>>,
{
    let (to_edge_handle, to_edge_queue) = link_queue(1 << 20);
    let (to_hub_handle, to_hub_queue) = link_queue(1 << 20);
    let hub_link = LinkId::new(1);
    let edge_link = LinkId::new(2);
    hub.federation
        .send(FederationInbound {
            link: hub_link,
            peer: EDGE,
            event: LinkEvent::Established {
                session: LinkSession {
                    link: hub_link,
                    peer: EDGE,
                    peer_incarnation: EDGE_INCARNATION,
                    peer_recovery_epoch: RecoveryEpoch::from_bytes([0; 16]),
                },
                handle: to_edge_handle,
            },
            charge: None,
        })
        .await
        .map_err(|_| "hub inbox closed")?;
    edge.federation
        .send(FederationInbound {
            link: edge_link,
            peer: HUB,
            event: LinkEvent::Established {
                session: LinkSession {
                    link: edge_link,
                    peer: HUB,
                    peer_incarnation: HUB_INCARNATION,
                    peer_recovery_epoch: HUB_EPOCH,
                },
                handle: to_hub_handle,
            },
            charge: None,
        })
        .await
        .map_err(|_| "edge inbox closed")?;
    let (to_edge, to_hub) = (edge.federation.clone(), hub.federation.clone());
    let pumps = tokio::spawn(async move {
        tokio::join!(
            pump(to_edge_queue, HUB_NAME, to_edge, edge_link, HUB),
            pump(to_hub_queue, EDGE_NAME, to_hub, hub_link, EDGE),
        );
    });
    let outcome = driver(hub.relay.clone(), edge.relay.clone()).await;
    pumps.abort();
    outcome
}

/// Registers two clients on the edge and relays a channel conversation.
async fn exchange_over_bridge(inbox: mpsc::Sender<StateCoreMessage>) -> TestResult {
    let mut sam = register_when_available(
        &inbox,
        1,
        "sam",
        Some("away-notify setname extended-join account-notify"),
    )
    .await?;
    let mut tess = Client::open(inbox, 2).await?;
    register(&mut tess, "tess").await?;
    sam.line("CAP REQ :message-tags batch labeled-response")
        .await?;
    sam.line("@label=joined JOIN #bridge").await?;
    assert_join_burst(&labelled_reply(&sam, "joined").await?);
    sam.line("CAP REQ :-labeled-response -batch -message-tags")
        .await?;
    tess.line("JOIN #bridge").await?;
    let lines = sam.wait_for(":tess!").await?;
    assert!(
        lines
            .iter()
            .any(|line| has_framed_source(line, "tess") && line.contains(" JOIN #bridge")),
        "{lines:?}"
    );
    tess.line("PRIVMSG #bridge :hello sam").await?;
    let lines = sam.wait_for("PRIVMSG #bridge :hello sam").await?;
    assert!(
        lines
            .iter()
            .any(|line| has_framed_source(line, "tess")
                && line.ends_with(" PRIVMSG #bridge :hello sam")),
        "{lines:?}"
    );
    assert!(
        !tess
            .sink
            .lines()
            .iter()
            .any(|line| line.contains("PRIVMSG #bridge :hello sam")),
        "no echo without echo-message"
    );
    tess.line("PART #bridge :done").await?;
    sam.wait_for(" PART #bridge :done").await?;
    exchange_more_over_bridge(&mut sam, &mut tess).await
}

fn assert_join_burst(answer: &[String]) {
    let expected = [
        " BATCH +",
        " JOIN #bridge",
        " 331 sam #bridge ",
        " 353 sam = #bridge ",
        " 366 sam #bridge ",
        " BATCH -",
    ];
    assert_eq!(answer.len(), expected.len(), "{answer:?}");
    for (line, content) in answer.iter().zip(expected) {
        assert!(
            line.contains(content),
            "no {content:?} in place: {answer:?}"
        );
    }
}

/// Topic, mode, invite, away, setname, nick, and quit traffic between the
/// two clients, with the recipient holding the capabilities that render the
/// optional lines.
async fn exchange_more_over_bridge(sam: &mut Client, tess: &mut Client) -> TestResult {
    sam.line("TOPIC #bridge :bridged topic").await?;
    sam.wait_for("TOPIC #bridge :bridged topic").await?;
    sam.line("MODE #bridge +m").await?;
    sam.wait_for("MODE #bridge +m").await?;
    sam.line("INVITE tess #bridge").await?;
    let lines = sam
        .wait_for_any(&[
            " 341 ",
            "FAIL INVITE",
            " 401 ",
            " 442 ",
            " 443 ",
            " 482 ",
            " 481 ",
        ])
        .await?;
    assert!(
        lines
            .iter()
            .any(|line| line.contains(" 341 sam tess #bridge")),
        "{lines:?}"
    );
    tess.wait_for("INVITE tess").await?;
    tess.line("JOIN #bridge").await?;
    tess.wait_for(" 366 tess #bridge ").await?;
    sam.wait_for(":tess!").await?;
    tess.line("AWAY :back later").await?;
    sam.wait_for("AWAY :back later").await?;
    tess.line("SETNAME :Tess Renamed").await?;
    sam.wait_for("SETNAME :Tess Renamed").await?;
    tess.line("NICK tessa").await?;
    sam.wait_for("NICK :tessa").await?;
    sam.line("MODE #bridge -m").await?;
    sam.wait_for("MODE #bridge -m").await?;
    tess.line("PRIVMSG sam :direct hello").await?;
    let lines = sam.wait_for("PRIVMSG sam :direct hello").await?;
    assert!(
        lines.iter().any(|line| has_framed_source(line, "tessa")),
        "{lines:?}"
    );
    explicit_queries_over_bridge(sam).await?;
    tess.line("MODE tessa").await?;
    tess.wait_for(" 221 tessa +i").await?;
    // The in-process harness has no connection task, so a client QUIT
    // never reaches the router as a closed connection; the three-process
    // daemon test covers the QUIT relay.
    Ok(())
}

async fn explicit_queries_over_bridge(client: &mut Client) -> TestResult {
    for (command, ending) in [
        ("NAMES #bridge", " 366 sam #bridge "),
        ("WHO #bridge", " 315 sam #bridge "),
        ("WHOIS tessa", " 318 sam tessa "),
        ("TOPIC #bridge", " 332 sam #bridge :bridged topic"),
        ("LIST #bridge", " 323 sam "),
        ("MODE #bridge", " 324 sam #bridge "),
        ("MODE sam", " 221 sam +i"),
        ("MODE #bridge +b", " 368 sam #bridge "),
        ("ISON sam tessa", " 303 sam "),
        ("USERHOST sam tessa", " 302 sam "),
        ("WHOWAS tess 1", " 369 sam tess "),
        ("MONITOR + tessa,bridge-offline", " 731 sam :bridge-offline"),
        ("MONITOR L", " 733 sam "),
        ("MONITOR S", " 731 sam :bridge-offline"),
    ] {
        let before = client.sink.lines().len();
        client.line(command).await?;
        let replies = new_query_reply(client, before, ending).await?;
        assert!(
            replies.iter().any(|line| line.contains(ending)),
            "explicit query {command} failed: {replies:?}"
        );
        let framed = framed_query_fields(command, &replies);
        let names_a_cloak = ["WHO ", "WHOIS ", "USERHOST ", "WHOWAS "]
            .iter()
            .any(|query| command.starts_with(query));
        assert!(
            framed > 0 || !names_a_cloak,
            "{command} named no framed cloak: {replies:?}"
        );
    }
    let before = client.sink.lines().len();
    client.line("MONITOR C").await?;
    client.line("MONITOR S").await?;
    client.line("MONITOR L").await?;
    let replies = new_query_reply(client, before, " 733 sam ").await?;
    assert_eq!(
        replies.len(),
        1,
        "empty MONITOR status emitted a reply: {replies:?}"
    );
    assert!(
        replies
            .first()
            .is_some_and(|line| line.contains(" 733 sam "))
    );
    let before = client.sink.lines().len();
    client.line("MODE tessa +i").await?;
    let replies = new_query_reply(client, before, " 502 sam ").await?;
    assert!(
        replies.iter().any(|line| line.contains(" 502 sam ")),
        "{replies:?}"
    );
    client
        .line("CAP REQ :message-tags labeled-response batch")
        .await?;
    let before = client.sink.lines().len();
    client.line("@label=own-mode MODE sam").await?;
    let replies = new_query_reply(client, before, " 221 sam +i").await?;
    assert!(
        replies
            .iter()
            .any(|line| line.starts_with("@label=own-mode ") && line.ends_with(" 221 sam +i")),
        "{replies:?}"
    );
    client.line("@label=names-check NAMES #bridge").await?;
    let replies = labelled_reply(client, "names-check").await?;
    assert!(
        replies
            .iter()
            .any(|line| line.contains(" 366 sam #bridge ")),
        "{replies:?}"
    );
    let before = client.sink.lines().len();
    client.line("@label=monitor-empty MONITOR S").await?;
    let replies = new_query_reply(client, before, " ACK").await?;
    assert!(
        replies
            .iter()
            .any(|line| line.starts_with("@label=monitor-empty ") && line.ends_with(" ACK")),
        "{replies:?}"
    );
    client.line("NICK sammy").await?;
    client.wait_for("NICK :sammy").await?;
    Ok(())
}

/// Whether a user field and a host field are a framed public cloak, checked independently of the formatter.
fn is_framed_cloak(user: &str, host: &str) -> bool {
    fn base32(text: &str, length: usize) -> bool {
        text.len() == length
            && text
                .bytes()
                .all(|byte| matches!(byte, b'a'..=b'z' | b'2'..=b'7'))
    }
    user.strip_prefix("u-").is_some_and(|user| base32(user, 10))
        && host
            .strip_prefix("h-")
            .and_then(|host| host.strip_suffix(".invalid"))
            .is_some_and(|host| base32(host, 16))
}

/// The space-separated fields of a line after its tag section.
fn untagged_fields(line: &str) -> Vec<&str> {
    let body = match line.strip_prefix('@') {
        Some(tagged) => tagged.split_once(' ').map_or("", |(_, body)| body),
        None => line,
    };
    body.split(' ').collect()
}

/// Whether a line's source prefix is `nickname`'s framed user mask.
fn has_framed_source(line: &str, nickname: &str) -> bool {
    untagged_fields(line)
        .first()
        .and_then(|source| source.strip_prefix(':'))
        .and_then(|source| source.strip_prefix(nickname))
        .and_then(|source| source.strip_prefix('!'))
        .and_then(|source| source.split_once('@'))
        .is_some_and(|(user, host)| is_framed_cloak(user, host))
}

/// Counts the cloaks of the WHO, WHOIS, WHOWAS and USERHOST replies among
/// `replies`, and fails on any that is not framed.
fn framed_query_fields(command: &str, replies: &[String]) -> usize {
    let mut framed = 0;
    for line in replies {
        let fields = untagged_fields(line);
        let cloaks: Vec<(&str, &str)> = match fields.get(1).copied() {
            Some("311" | "314" | "352") => fields
                .get(4)
                .zip(fields.get(5))
                .map(|(user, host)| (*user, *host))
                .into_iter()
                .collect(),
            Some("302") => line
                .rsplit_once(" :")
                .map_or("", |(_, users)| users)
                .split(' ')
                .filter(|entry| !entry.is_empty())
                .map(|entry| {
                    entry
                        .split_once('=')
                        .and_then(|(_, reply)| reply.get(1..))
                        .and_then(|address| address.split_once('@'))
                        .unwrap_or(("", ""))
                })
                .collect(),
            _ => continue,
        };
        for (user, host) in cloaks {
            assert!(is_framed_cloak(user, host), "{command}: {line}");
            framed += 1;
        }
    }
    framed
}

/// Waits until the line labelled `label` is answered and returns the answer.
async fn labelled_reply(client: &Client, label: &str) -> TestResult<Vec<String>> {
    wait_until(|| crate::test_support::labelled_answer(&client.sink.lines(), label))
        .await
        .ok_or_else(|| client.never_heard(&format!("the answer to {label}")))
}

async fn new_query_reply(client: &Client, before: usize, ending: &str) -> TestResult<Vec<String>> {
    let ends = |line: &String| {
        let endings = [ending, " FAIL ", " 481 ", " 482 ", " 400 ", " 451 "];
        endings.iter().any(|ending| line.contains(ending))
    };
    let answer = || {
        let lines: Vec<_> = client.sink.lines().into_iter().skip(before).collect();
        Some(lines).filter(|lines| lines.iter().any(ends))
    };
    let answer = wait_until(answer).await;
    answer.ok_or_else(|| client.never_heard(ending))
}

#[tokio::test]
async fn a_closed_queue_retires_the_link_without_a_violation() -> TestResult {
    let mut fixture = StateCoreFixture::with_registration_router(varied_entropy())?;
    let context = fixture.context_mut()?;
    let mut edge = EdgeFederation::new(EdgeConfig {
        network_id: NETWORK,
        server_id: EDGE,
        server_name: EDGE_NAME.to_owned(),
        incarnation: EDGE_INCARNATION,
        coordinator: coordinator_identity(),
    });
    // The link task is already gone when the edge writes its FORIGIN RESET.
    let (handle, queue) = link_queue(1 << 20);
    drop(queue);
    let link = LinkId::new(7);
    let session = LinkSession {
        link,
        peer: COORDINATOR,
        peer_incarnation: COORDINATOR_DATABASE.incarnation,
        peer_recovery_epoch: COORDINATOR_DATABASE.recovery_epoch,
    };
    edge.take_in(
        context,
        FederationInbound {
            link,
            peer: COORDINATOR,
            event: LinkEvent::Established { session, handle },
            charge: None,
        },
    );
    assert_eq!(edge.counters().violations, 0);
    assert!(edge.live.is_none(), "the dead link is retired at once");
    assert_eq!(edge.phase, Phase::Down);
    Ok(())
}

pub(super) fn exhaust_fixture_backing(
    context: &StateCoreContext,
) -> Vec<crate::budget::MemoryPermit> {
    let mut held = Vec::new();
    for power in (12..=29).rev() {
        let capacity = (1_usize << power) - 256;
        if let Ok(permit) = context.reserve_output_backing(capacity) {
            held.push(permit);
        }
    }
    assert!(context.reserve_output_backing(1).is_err());
    held
}

fn fixture_backing_available(context: &StateCoreContext) -> u64 {
    let permits = exhaust_fixture_backing(context);
    permits.iter().map(crate::budget::MemoryPermit::bytes).sum()
}

mod logins;
mod origin_acks;

mod origin_deletion;

mod restored_projection;

mod link_loss;
mod local_information;
mod request_completion;
mod request_refusals;
mod result_refusals;
mod snapshot_refusals;

mod welcome_counters;

mod same_answers;
