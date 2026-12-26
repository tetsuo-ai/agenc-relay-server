//! A running link: it reads and writes lines, puts objects together and keeps the link alive. The
//! two queues between a link and the state owner are here as well.

mod objects;
mod queue;

pub(crate) use objects::{link_memory, objects_for};
pub(crate) use queue::room_on_any;
pub use queue::{LinkHandle, LinkQueue, OUTBOUND_QUEUE_ITEMS, SendRefusal, link_queue};

use std::collections::{BTreeMap, VecDeque};
use std::sync::Arc;
use std::time::Duration;

use agenc_relay_client_wire::StreamFramer;
use agenc_relay_conversations::framing::Line;
use agenc_relay_conversations::limits::MAX_LINK_OBJECT_BYTES;
use agenc_relay_federation_wire::{
    AssemblyError, AssemblyProgress, FederationCommandTag, FederationFrame, FederationFrameKind,
    FederationLine, FederationLineText, FragmentAssembler, FragmentDescriptorKey, FrameError,
};
use agenc_relay_types::{
    BASE_FRAGMENT_IDLE_SECONDS, EntropySource, FEDERATION_KEEPALIVE_IDLE_SECONDS,
    FEDERATION_KEEPALIVE_TIMEOUT_SECONDS, ServerId,
};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc};
use tokio::time::Instant;
use zeroize::Zeroizing;

use crate::RuntimeError;
use crate::cancel::CancellationToken;
use crate::connection::Joining;
use crate::federation::line::split_line;
use crate::federation::{
    FederationInbound, IngressCharge, LinkCloseReason, LinkEvent, LinkId, ObjectCarrier, Violation,
};
use crate::tls::close_with_notice;

/// Items the state owner can hold from one link before reads pause.
pub const INBOUND_QUEUE_ITEMS: usize = 256;
/// The most bytes of a link that wait for the state owner or for the rest of their object.
pub const INBOUND_BUDGET_BYTES: u32 = 16 * 1024 * 1024;
/// What a frame without an object counts for among them.
pub const CONTROL_FRAME_CHARGE_BYTES: u32 = 1_024;
/// How long a link waits for the state owner before closing.
pub const INGRESS_STALL_BUDGET: Duration = Duration::from_secs(30);
/// How long a link is quiet before this side sends FPING.
const KEEPALIVE_IDLE: Duration = Duration::from_secs(FEDERATION_KEEPALIVE_IDLE_SECONDS);
/// How long the peer has for the matching FPONG.
const KEEPALIVE_TIMEOUT: Duration = Duration::from_secs(FEDERATION_KEEPALIVE_TIMEOUT_SECONDS);
/// How often objects that are not whole yet are checked for their end.
const ASSEMBLY_SWEEP: Duration = Duration::from_secs(BASE_FRAGMENT_IDLE_SECONDS);
const READ_CHUNK_BYTES: usize = 4_096;
/// The lines of the keepalive that wait for the writer. A peer has one question at a time.
const KEEPALIVE_LINES: usize = 4;

/// Why a frame could not be read.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReadFailure {
    /// The transport failed.
    Io,
    /// The peer closed the transport.
    PeerClosed,
    /// A line violated framing or the line grammar.
    Framing,
    /// A line was well formed but not a valid frame.
    Frame(FrameError),
}

/// Reads the lines of a peer from one transport.
pub struct FrameReader<S> {
    stream: S,
    framer: StreamFramer,
    /// What has arrived and nobody has looked at yet.
    lines: VecDeque<Result<Zeroizing<String>, ReadFailure>>,
    buffer: Vec<u8>,
    expected_prefix: String,
}

impl<S: AsyncRead + Unpin> FrameReader<S> {
    /// Wraps one transport whose peer must use `expected_prefix`.
    pub fn new(stream: S, expected_prefix: &str) -> Result<Self, RuntimeError> {
        let framer = StreamFramer::new().map_err(|_| RuntimeError::MemoryExhausted)?;
        let mut buffer = Vec::new();
        buffer
            .try_reserve_exact(READ_CHUNK_BYTES)
            .map_err(|_| RuntimeError::MemoryExhausted)?;
        buffer.resize(READ_CHUNK_BYTES, 0);
        Ok(Self {
            stream,
            framer,
            lines: VecDeque::new(),
            buffer,
            expected_prefix: expected_prefix.to_owned(),
        })
    }

    /// Borrows the transport, for writes during the hello exchange.
    pub fn stream_mut(&mut self) -> &mut S {
        &mut self.stream
    }

    /// Returns the next frame, reading as needed.
    pub async fn next_frame(&mut self) -> Result<FederationFrame, ReadFailure> {
        let line = self.next_line().await?;
        parse_frame(&line, &self.expected_prefix)
    }

    /// Returns the next line, reading as needed.
    async fn next_line(&mut self) -> Result<Zeroizing<String>, ReadFailure> {
        loop {
            if let Some(line) = self.lines.pop_front() {
                return line;
            }
            let read = self
                .stream
                .read(&mut self.buffer)
                .await
                .map_err(|_| ReadFailure::Io)?;
            if read == 0 {
                return Err(ReadFailure::PeerClosed);
            }
            let chunk = self.buffer.get(..read).ok_or(ReadFailure::Io)?;
            let lines = &mut self.lines;
            let progress = self.framer.feed(chunk, |line| {
                let line = line.map(|line| Zeroizing::new(line.as_str().to_owned()));
                lines.push_back(line.map_err(|_| ReadFailure::Framing));
            });
            if progress.is_err() {
                self.lines.push_back(Err(ReadFailure::Framing));
            }
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> FrameReader<S> {
    /// Splits the transport, so that a link can read and write at the same time. Lines that have
    /// arrived already stay.
    pub fn split(self) -> (FrameReader<tokio::io::ReadHalf<S>>, tokio::io::WriteHalf<S>) {
        let (read, write) = tokio::io::split(self.stream);
        (
            FrameReader {
                stream: read,
                framer: self.framer,
                lines: self.lines,
                buffer: self.buffer,
                expected_prefix: self.expected_prefix,
            },
            write,
        )
    }
}

/// Parses one complete line, which must carry the authenticated peer prefix.
pub fn parse_frame(line: &str, expected_prefix: &str) -> Result<FederationFrame, ReadFailure> {
    let parts = split_line(line).map_err(|_| ReadFailure::Framing)?;
    let tags: Vec<FederationCommandTag<'_>> = parts
        .tag_value
        .into_iter()
        .map(|value| {
            FederationCommandTag::new(
                agenc_relay_federation_wire::FEDERATION_FRAGMENT_TAG_NAME,
                Some(value),
            )
        })
        .collect();
    FederationFrame::parse(
        FederationLine::new(Some(parts.prefix), &tags, parts.command, &parts.parameters),
        expected_prefix,
    )
    .map_err(ReadFailure::Frame)
}

/// The text of a line of the encrypted chats after the command word, or `None` for any other line.
fn object_text<'a>(line: &'a str, expected_prefix: &str) -> Option<&'a str> {
    let line = line.strip_prefix(':')?.strip_prefix(expected_prefix)?;
    line.strip_prefix(" CONV ")
}

/// Writes one rendered line and flushes it.
pub async fn write_line<W: AsyncWrite + Unpin>(
    stream: &mut W,
    line: &FederationLineText,
) -> Result<(), ReadFailure> {
    write_text(stream, line.as_str()).await
}

async fn write_text<W: AsyncWrite + Unpin>(stream: &mut W, line: &str) -> Result<(), ReadFailure> {
    stream
        .write_all(line.as_bytes())
        .await
        .map_err(|_| ReadFailure::Io)?;
    stream.flush().await.map_err(|_| ReadFailure::Io)
}

/// Creates the per-link ingress budget.
#[must_use]
pub fn ingress_budget() -> Arc<Semaphore> {
    Arc::new(Semaphore::new(INBOUND_BUDGET_BYTES as usize))
}

/// What the link loop needs beyond its transport.
pub struct LinkContext {
    /// The link attempt.
    pub link: LinkId,
    /// The configured peer.
    pub peer: ServerId,
    /// This relay.
    pub local: ServerId,
    /// The local prefix used on every rendered line.
    pub local_name: String,
    /// The state owner's inbound queue.
    pub inbound: mpsc::Sender<FederationInbound>,
    /// The per-link ingress budget in bytes.
    pub budget: Arc<Semaphore>,
    /// Takes the objects of the encrypted chats, if the peer may send any.
    pub objects: Option<Joining>,
    /// Cancelled when the link has to end.
    pub token: CancellationToken,
}

struct Keepalive {
    idle_deadline: Instant,
    outstanding: Option<([u8; 32], Instant)>,
}

impl Keepalive {
    fn start(now: Instant) -> Self {
        Self {
            idle_deadline: now + KEEPALIVE_IDLE,
            outstanding: None,
        }
    }

    fn next_deadline(&self) -> Instant {
        match self.outstanding {
            Some((_, deadline)) => deadline,
            None => self.idle_deadline,
        }
    }

    fn line_received(&mut self, now: Instant) {
        self.idle_deadline = now + KEEPALIVE_IDLE;
    }
}

/// Runs one authenticated link until it closes, returning why.
///
/// It reads and writes at the same time. Two relays that only read again after
/// they have written would wait for each other for ever.
pub async fn run_link<R, W, E>(
    reader: FrameReader<R>,
    mut writer: W,
    queue: LinkQueue,
    context: LinkContext,
    entropy: &mut E,
) -> LinkCloseReason
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
    E: EntropySource,
{
    let started = Instant::now();
    let token = context.token.clone();
    let local_name = context.local_name.clone();
    let ended = queue.ended();
    let (keepalive_lines, keepalive_queue) = mpsc::channel(KEEPALIVE_LINES);
    let reading = LinkReader {
        reader,
        keepalive: Keepalive::start(started),
        keepalive_lines,
        assembler: FragmentAssembler::new(),
        reservations: BTreeMap::new(),
        next_sweep: started + ASSEMBLY_SWEEP,
        parts_since: started,
        context,
    };
    // The state owner knows best why a link ends, and the reader better than the writer.
    let reason = tokio::select! {
        biased;
        reason = ended => reason,
        () = token.cancelled() => LinkCloseReason::Cancelled,
        reason = reading.run(entropy) => reason,
        reason = write_lines(&mut writer, queue, keepalive_queue, &local_name) => reason,
    };
    // Otherwise the peer would take it for a broken connection.
    close_with_notice(&mut writer).await;
    reason
}

const fn close_reason(failure: ReadFailure) -> LinkCloseReason {
    match failure {
        ReadFailure::PeerClosed => LinkCloseReason::PeerClosed,
        ReadFailure::Io => LinkCloseReason::Transport,
        ReadFailure::Framing | ReadFailure::Frame(_) => LinkCloseReason::Framing,
    }
}

/// Writes what is queued. The keepalive goes first.
async fn write_lines<W: AsyncWrite + Unpin>(
    writer: &mut W,
    mut queue: LinkQueue,
    mut keepalive: mpsc::Receiver<FederationLineText>,
    local_name: &str,
) -> LinkCloseReason {
    loop {
        let line = tokio::select! {
            biased;
            Some(line) = keepalive.recv() => line.into_text(),
            line = queue.next_line(local_name) => match line {
                Some(line) => line,
                None => return LinkCloseReason::Cancelled,
            },
        };
        if write_text(writer, &line).await.is_err() {
            return LinkCloseReason::Transport;
        }
    }
}

/// The reading half of a running link.
struct LinkReader<R> {
    reader: FrameReader<R>,
    keepalive: Keepalive,
    keepalive_lines: mpsc::Sender<FederationLineText>,
    assembler: FragmentAssembler,
    reservations: BTreeMap<[u8; 32], OwnedSemaphorePermit>,
    next_sweep: Instant,
    /// The beginning of the time that counts for the parts of objects.
    parts_since: Instant,
    context: LinkContext,
}

impl<R: AsyncRead + Unpin> LinkReader<R> {
    async fn run<E: EntropySource>(mut self, entropy: &mut E) -> LinkCloseReason {
        loop {
            let deadline = self.next_deadline();
            // What has arrived counts first. This relay may have been too busy to look at it.
            let read = tokio::select! {
                biased;
                line = self.reader.next_line() => Some(line),
                () = tokio::time::sleep_until(deadline) => None,
            };
            let now = Instant::now();
            let outcome = match read {
                Some(Ok(line)) => self.on_line(&line, now).await,
                Some(Err(failure)) => Err(close_reason(failure)),
                None => self.on_deadline(entropy, now),
            };
            if let Err(reason) = outcome {
                return reason;
            }
            self.postpone(now.elapsed());
        }
    }

    /// Leaves out a time in which this relay has not read. What has come meanwhile is not late.
    fn postpone(&mut self, time: Duration) {
        self.parts_since += time;
        if let Some(objects) = &mut self.context.objects {
            objects.postpone(time);
        }
        if let Some((_, deadline)) = &mut self.keepalive.outstanding {
            *deadline += time;
        }
    }

    fn next_deadline(&self) -> Instant {
        let next = self.keepalive.next_deadline().min(self.next_sweep);
        self.object_deadline()
            .map_or(next, |deadline| deadline.min(next))
    }

    /// When the next line of an unfinished object of the encrypted chats has to be here.
    fn object_deadline(&self) -> Option<Instant> {
        self.context.objects.as_ref().and_then(Joining::deadline)
    }

    async fn on_line(&mut self, line: &str, now: Instant) -> Result<(), LinkCloseReason> {
        self.keepalive.line_received(now);
        let peer_name = &self.reader.expected_prefix;
        if let Some(objects) = &mut self.context.objects
            && let Some(text) = object_text(line, peer_name)
        {
            let line = Line::parse(text).map_err(LinkCloseReason::ServiceObject)?;
            let object = objects
                .push(&line, MAX_LINK_OBJECT_BYTES)
                .map_err(LinkCloseReason::ServiceObject)?;
            return match object.map(LinkEvent::Service) {
                Some(event) => forward(&self.context, event, CONTROL_FRAME_CHARGE_BYTES).await,
                None => Ok(()),
            };
        }
        let frame = parse_frame(line, peer_name).map_err(close_reason)?;
        self.on_frame(frame, now).await
    }

    async fn on_frame(
        &mut self,
        frame: FederationFrame,
        now: Instant,
    ) -> Result<(), LinkCloseReason> {
        match frame {
            FederationFrame::Ping { peer_server_id, .. }
            | FederationFrame::Pong { peer_server_id, .. }
                if peer_server_id != self.context.local =>
            {
                Err(LinkCloseReason::Violation(Violation::Misaddressed))
            }
            FederationFrame::Ping { nonce, .. } => self.keep_alive(&FederationFrame::Pong {
                peer_server_id: self.context.peer,
                nonce,
            }),
            FederationFrame::Pong { nonce, .. } => match self.keepalive.outstanding.take() {
                Some((expected, _)) if expected == nonce => Ok(()),
                _ => Err(LinkCloseReason::Protocol(FederationFrameKind::Pong)),
            },
            FederationFrame::Hello { .. } | FederationFrame::Ready { .. } => {
                Err(LinkCloseReason::Protocol(frame.kind()))
            }
            frame if frame.fragment().is_some() => self.admit_fragment(frame, now).await,
            frame => {
                let event = LinkEvent::Frame(frame);
                forward(&self.context, event, CONTROL_FRAME_CHARGE_BYTES).await
            }
        }
    }

    /// Ends the link if a part of an object or an answer is late, or asks whether the peer is
    /// still there.
    fn on_deadline<E: EntropySource>(
        &mut self,
        entropy: &mut E,
        now: Instant,
    ) -> Result<(), LinkCloseReason> {
        if self
            .object_deadline()
            .is_some_and(|deadline| now >= deadline)
        {
            return Err(LinkCloseReason::Assembly(AssemblyError::Timeout));
        }
        if now >= self.next_sweep {
            if self.assembler.expire(millis_since(self.parts_since, now)) > 0 {
                return Err(LinkCloseReason::Assembly(AssemblyError::Timeout));
            }
            self.next_sweep = now + ASSEMBLY_SWEEP;
        }
        if now >= self.keepalive.next_deadline() {
            if self.keepalive.outstanding.is_some() {
                return Err(LinkCloseReason::KeepaliveTimeout);
            }
            self.send_ping(entropy, now)?;
        }
        Ok(())
    }

    fn send_ping<E: EntropySource>(
        &mut self,
        entropy: &mut E,
        now: Instant,
    ) -> Result<(), LinkCloseReason> {
        let mut nonce = [0_u8; 32];
        entropy
            .fill_exact(&mut nonce)
            .map_err(|_| LinkCloseReason::Transport)?;
        self.keep_alive(&FederationFrame::Ping {
            peer_server_id: self.context.peer,
            nonce,
        })?;
        self.keepalive.outstanding = Some((nonce, now + KEEPALIVE_TIMEOUT));
        Ok(())
    }

    /// Hands a line of the keepalive to the writer. A peer that asks faster
    /// than it takes the answers loses the link.
    fn keep_alive(&self, frame: &FederationFrame) -> Result<(), LinkCloseReason> {
        let line = frame
            .render(&self.context.local_name)
            .map_err(|_| LinkCloseReason::Transport)?;
        self.keepalive_lines
            .try_send(line)
            .map_err(|_| LinkCloseReason::Protocol(FederationFrameKind::Ping))
    }

    async fn admit_fragment(
        &mut self,
        frame: FederationFrame,
        now: Instant,
    ) -> Result<(), LinkCloseReason> {
        let (carrier, key) = carrier_of(&frame)?;
        let Some(fragment) = frame.fragment() else {
            return Err(LinkCloseReason::Protocol(frame.kind()));
        };
        let object_id = *fragment.object_id().as_bytes();
        if fragment.part() == 0 && !self.reservations.contains_key(&object_id) {
            let permit = acquire(&self.context, fragment.total()).await?;
            self.reservations.insert(object_id, permit);
        }
        let now = millis_since(self.parts_since, now);
        match self.assembler.admit(key, fragment, now) {
            Ok(AssemblyProgress::Incomplete { .. }) => Ok(()),
            Ok(AssemblyProgress::Complete(object)) => {
                let bytes = u32::try_from(object.len()).map_err(|_| LinkCloseReason::Transport)?;
                let permit = self
                    .reservations
                    .remove(&object_id)
                    .ok_or(LinkCloseReason::Transport)?;
                let event = LinkEvent::Object { carrier, object };
                forward_charged(&self.context, event, IngressCharge::new(permit, bytes)).await
            }
            Err(error) => {
                self.reservations.remove(&object_id);
                Err(LinkCloseReason::Assembly(error))
            }
        }
    }
}

fn millis_since(started: Instant, now: Instant) -> u64 {
    u64::try_from(now.saturating_duration_since(started).as_millis()).unwrap_or(u64::MAX)
}

pub(crate) fn carrier_of(
    frame: &FederationFrame,
) -> Result<(ObjectCarrier, FragmentDescriptorKey), LinkCloseReason> {
    let carrier = match frame {
        FederationFrame::Request { descriptor, .. } => ObjectCarrier::Request(*descriptor),
        FederationFrame::Result { descriptor, .. } => ObjectCarrier::Result(*descriptor),
        FederationFrame::Event { descriptor, .. } => ObjectCarrier::Event(*descriptor),
        FederationFrame::OriginAdd { descriptor, .. } => ObjectCarrier::OriginAdd(*descriptor),
        FederationFrame::OriginUpdate { descriptor, .. } => {
            ObjectCarrier::OriginUpdate(*descriptor)
        }
        FederationFrame::SnapshotEntry {
            edge_server_id,
            snapshot_token,
            entry_index,
            object_id,
            ..
        } => ObjectCarrier::SnapshotEntry {
            edge_server_id: *edge_server_id,
            snapshot_token: *snapshot_token,
            entry_index: *entry_index,
            object_id: *object_id,
        },
        other => return Err(LinkCloseReason::Protocol(other.kind())),
    };
    let key = descriptor_key(&carrier);
    Ok((carrier, key))
}

/// Stands for the command and all its parameters. Every part of an object has to repeat them.
pub(crate) fn descriptor_key(carrier: &ObjectCarrier) -> FragmentDescriptorKey {
    match carrier {
        ObjectCarrier::Request(descriptor) | ObjectCarrier::Result(descriptor) => {
            let form = if matches!(carrier, ObjectCarrier::Request(_)) {
                "FREQUEST"
            } else {
                "FRESULT"
            };
            FragmentDescriptorKey::derive(
                form,
                &[
                    &descriptor.addressed_server_id.to_base64url(),
                    &descriptor.server_incarnation.to_base64url(),
                    &descriptor.origin_id.to_base64url(),
                    &descriptor.origin_generation.to_string(),
                    &descriptor.operation_sequence.to_string(),
                    &descriptor.request_id.to_base64url(),
                    &descriptor.object_id.to_text(),
                ],
            )
        }
        ObjectCarrier::Event(descriptor) => FragmentDescriptorKey::derive(
            "FEVENT",
            &[
                &descriptor.target_server_id.to_base64url(),
                &descriptor.delivery_sequence.to_string(),
                &descriptor.event_id.to_base64url(),
                &descriptor.object_id.to_text(),
            ],
        ),
        ObjectCarrier::OriginAdd(descriptor) | ObjectCarrier::OriginUpdate(descriptor) => {
            let form = if matches!(carrier, ObjectCarrier::OriginAdd(_)) {
                "FORIGIN_ADD"
            } else {
                "FORIGIN_UPDATE"
            };
            FragmentDescriptorKey::derive(
                form,
                &[
                    &descriptor.coordinator_server_id.to_base64url(),
                    &descriptor.server_incarnation.to_base64url(),
                    &descriptor.origin_id.to_base64url(),
                    &descriptor.generation.to_string(),
                    &descriptor.object_id.to_text(),
                ],
            )
        }
        ObjectCarrier::SnapshotEntry {
            edge_server_id,
            snapshot_token,
            entry_index,
            object_id,
        } => FragmentDescriptorKey::derive(
            "FSNAPSHOT_ENTRY",
            &[
                &edge_server_id.to_base64url(),
                &snapshot_token.to_text(),
                &entry_index.to_string(),
                &object_id.to_text(),
            ],
        ),
    }
}

async fn acquire(
    context: &LinkContext,
    bytes: u32,
) -> Result<OwnedSemaphorePermit, LinkCloseReason> {
    let budget = Arc::clone(&context.budget);
    match tokio::time::timeout(INGRESS_STALL_BUDGET, budget.acquire_many_owned(bytes)).await {
        Ok(Ok(permit)) => Ok(permit),
        Ok(Err(_)) => Err(LinkCloseReason::Cancelled),
        Err(_) => Err(LinkCloseReason::IngressStall),
    }
}

async fn forward(
    context: &LinkContext,
    event: LinkEvent,
    bytes: u32,
) -> Result<(), LinkCloseReason> {
    let permit = acquire(context, bytes).await?;
    forward_charged(context, event, IngressCharge::new(permit, bytes)).await
}

async fn forward_charged(
    context: &LinkContext,
    event: LinkEvent,
    charge: IngressCharge,
) -> Result<(), LinkCloseReason> {
    let message = FederationInbound {
        link: context.link,
        peer: context.peer,
        event,
        charge: Some(charge),
    };
    match tokio::time::timeout(INGRESS_STALL_BUDGET, context.inbound.send(message)).await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(_)) => Err(LinkCloseReason::Cancelled),
        Err(_) => Err(LinkCloseReason::IngressStall),
    }
}

#[cfg(test)]
#[path = "link/tests/malformed_line.rs"]
mod malformed_line_tests;

#[cfg(test)]
#[path = "link/tests/objects.rs"]
mod object_tests;
