//! The lines between relays: what each one says, and how it is read and written.
//!
//! [`FederationFrame::parse`] takes the words of a line. What it accepts is the only way to write
//! the frame, so [`FederationFrame::render`] gives the same line again.

use std::error::Error;
use std::fmt;

use agenc_relay_types::{
    EventId, OriginId, RecoveryEpoch, RequestId, ServerId, ServerIncarnation, ServerName,
};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use zeroize::Zeroizing;

use crate::codec::CodecError;
use crate::objects::{FederationHello, ReplayKey};
use crate::text::{
    FEDERATION_FRAGMENT_TAG_NAME, FederationFragment, FederationHash32, FederationTextError,
    command_form, parse_fixed, parse_number,
};

/// Why a line cannot be read or written.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FrameError {
    /// Its words are wrong.
    Text(FederationTextError),
    /// The greeting is no `FederationHello`.
    Codec(CodecError),
    /// It names another relay as its sender.
    WrongPrefix,
    /// The tag and the parameters name different objects.
    ObjectIdMismatch,
    /// Only one half of a cursor is a star.
    CursorShape,
    /// This is no name of a relay.
    InvalidServerName,
}

impl fmt::Display for FrameError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Text(error) => error.fmt(formatter),
            Self::Codec(error) => error.fmt(formatter),
            Self::WrongPrefix => formatter.write_str("federation prefix is not the peer name"),
            Self::ObjectIdMismatch => {
                formatter.write_str("federation fragment and descriptor object IDs differ")
            }
            Self::CursorShape => formatter.write_str("federation cursor pair is inconsistent"),
            Self::InvalidServerName => formatter.write_str("federation server name is invalid"),
        }
    }
}

impl Error for FrameError {}

impl From<FederationTextError> for FrameError {
    fn from(error: FederationTextError) -> Self {
        Self::Text(error)
    }
}

impl From<CodecError> for FrameError {
    fn from(error: CodecError) -> Self {
        Self::Codec(error)
    }
}

/// The words of a line.
#[derive(Clone, Copy)]
pub struct FederationLine<'a> {
    /// The name of the relay that sends it.
    pub sender: &'a str,
    /// The value of the tag, if it has one.
    pub fragment: Option<&'a str>,
    /// The command.
    pub command: &'a str,
    /// What follows the command.
    pub parameters: &'a [&'a str],
}

/// The parameters of `FREQUEST` and `FRESULT`. All but the first one repeat what the object says.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OperationDescriptor {
    /// The relay that receives the line.
    pub addressed_server_id: ServerId,
    /// The identity of the database of the edge.
    pub server_incarnation: ServerIncarnation,
    /// The connection of the client.
    pub origin_id: OriginId,
    /// 0 before the client has a session, 1 with it.
    pub origin_generation: u64,
    /// The number of the operation in this generation.
    pub operation_sequence: u64,
    /// The random name of the request.
    pub request_id: RequestId,
    /// The object that the line carries.
    pub object_id: FederationHash32,
}

impl OperationDescriptor {
    /// Whether the object says the same.
    #[must_use]
    pub fn describes(
        &self,
        key: &ReplayKey,
        request_id: RequestId,
        object_id: FederationHash32,
    ) -> bool {
        self.server_incarnation == key.server_incarnation
            && self.origin_id == key.origin_id
            && self.origin_generation == key.origin_generation
            && self.operation_sequence == key.operation_sequence
            && self.request_id == request_id
            && self.object_id == object_id
    }
}

/// The parameters of `FEVENT`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EventDescriptor {
    /// The edge that receives the line.
    pub target_server_id: ServerId,
    /// The number of the event.
    pub delivery_sequence: u64,
    /// The random name of the event.
    pub event_id: EventId,
    /// The object that the line carries.
    pub object_id: FederationHash32,
}

/// The parameters of `FORIGIN ADD` and `FORIGIN UPDATE`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OriginDescriptor {
    /// The coordinator, which receives the line.
    pub coordinator_server_id: ServerId,
    /// The identity of the database of the edge.
    pub server_incarnation: ServerIncarnation,
    /// The connection of the client.
    pub origin_id: OriginId,
    /// 0 without a session, 1 with it.
    pub generation: u64,
    /// The object that the line carries.
    pub object_id: FederationHash32,
}

/// The last event that an edge has stored for its copy.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DeliveryCursor {
    /// `* *`: there was none yet.
    Empty,
    /// This one.
    At {
        /// Its number.
        delivery_sequence: u64,
        /// Its random name.
        event_id: EventId,
    },
}

/// What names a copy in `FSNAPSHOT BEGIN`, `READY` and `ACTIVE`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SnapshotIdentity {
    /// A random name, used once.
    pub snapshot_token: FederationHash32,
    /// The identity of the unbroken history of the coordinator.
    pub recovery_epoch: RecoveryEpoch,
    /// The number of the copy.
    pub projection_generation: u64,
    /// The state of the coordinator that the copy shows.
    pub state_generation: u64,
    /// The digest of its entries.
    pub snapshot_digest: FederationHash32,
}

/// A line. The document says in section 3.2 who sends which one, and with which parameters.
pub enum FederationFrame {
    /// `FHELLO <peer-server-id> <base64url-FederationHello>`.
    Hello {
        /// The relay that receives the line.
        peer_server_id: ServerId,
        /// What the sender says of itself.
        hello: FederationHello,
    },
    /// `FREADY <peer-server-id> <hello-nonce>`.
    Ready {
        /// The relay that receives the line.
        peer_server_id: ServerId,
        /// The nonce from the hello of the receiver.
        hello_nonce: [u8; 32],
    },
    /// `FPING <peer-server-id> <nonce>`.
    Ping {
        /// The relay that receives the line.
        peer_server_id: ServerId,
        /// Random.
        nonce: [u8; 32],
    },
    /// `FPONG <peer-server-id> <nonce>`.
    Pong {
        /// The relay that receives the line.
        peer_server_id: ServerId,
        /// The one from the `FPING`.
        nonce: [u8; 32],
    },
    /// `FREQUEST` with a part of a request.
    Request {
        /// The parameters, the same for all parts of the object.
        descriptor: OperationDescriptor,
        /// The part of the object.
        fragment: FederationFragment,
    },
    /// `FRESULT` with a part of a result.
    Result {
        /// The parameters, the same for all parts of the object.
        descriptor: OperationDescriptor,
        /// The part of the object.
        fragment: FederationFragment,
    },
    /// `FEVENT` with a part of an event.
    Event {
        /// The parameters, the same for all parts of the object.
        descriptor: EventDescriptor,
        /// The part of the object.
        fragment: FederationFragment,
    },
    /// `FACK <coordinator-id> <delivery-sequence> <event-id>`.
    Ack {
        /// The coordinator, which receives the line.
        coordinator_server_id: ServerId,
        /// The number of the last event that is stored.
        delivery_sequence: u64,
        /// Its random name.
        event_id: EventId,
    },
    /// `FORIGIN RESET <coordinator-id> <server-incarnation>`.
    OriginReset {
        /// The coordinator, which receives the line.
        coordinator_server_id: ServerId,
        /// The identity of the database of the edge.
        server_incarnation: ServerIncarnation,
    },
    /// `FORIGIN ADD` with a part of a connection.
    OriginAdd {
        /// The parameters, the same for all parts of the object.
        descriptor: OriginDescriptor,
        /// The part of the object.
        fragment: FederationFragment,
    },
    /// `FORIGIN UPDATE` with a part of a connection.
    OriginUpdate {
        /// The parameters, the same for all parts of the object.
        descriptor: OriginDescriptor,
        /// The part of the object.
        fragment: FederationFragment,
    },
    /// `FORIGIN END <coordinator-id> <server-incarnation>`.
    OriginEnd {
        /// The coordinator, which receives the line.
        coordinator_server_id: ServerId,
        /// The identity of the database of the edge.
        server_incarnation: ServerIncarnation,
    },
    /// `FORIGIN DEL ...`.
    OriginDel {
        /// The coordinator, which receives the line.
        coordinator_server_id: ServerId,
        /// The identity of the database of the edge.
        server_incarnation: ServerIncarnation,
        /// The connection that is gone.
        origin_id: OriginId,
        /// Its last generation.
        generation: u64,
        /// The number that the next request would have had.
        next_operation_sequence: u64,
    },
    /// `FORIGIN ACK ...`.
    OriginAck {
        /// The edge, which receives the line.
        edge_server_id: ServerId,
        /// The identity of the database of the edge.
        server_incarnation: ServerIncarnation,
        /// The connection.
        origin_id: OriginId,
        /// Its generation.
        generation: u64,
        /// The object that is confirmed, or nothing for the end of the connection.
        object_id: Option<FederationHash32>,
    },
    /// `FORIGIN READY <edge-id> <server-incarnation>`.
    OriginReady {
        /// The edge, which receives the line.
        edge_server_id: ServerId,
        /// The identity of the database of the edge.
        server_incarnation: ServerIncarnation,
    },
    /// `FRESUME <coordinator-id> <projection-generation> <cursor>`.
    Resume {
        /// The coordinator, which receives the line.
        coordinator_server_id: ServerId,
        /// The number of its copy, 0 without one.
        projection_generation: u64,
        /// The last event that it has stored.
        cursor: DeliveryCursor,
    },
    /// `FRESUME OK <edge-id> <projection-generation> <next-delivery-sequence>`.
    ResumeOk {
        /// The edge, which receives the line.
        edge_server_id: ServerId,
        /// The number of the copy.
        projection_generation: u64,
        /// The number of the next event.
        next_delivery_sequence: u64,
    },
    /// `FRESUME SNAPSHOT <edge-id>`.
    ResumeSnapshot {
        /// The edge, which receives the line.
        edge_server_id: ServerId,
    },
    /// `FSNAPSHOT BEGIN ...`.
    SnapshotBegin {
        /// The edge, which receives the line.
        edge_server_id: ServerId,
        /// The copy that follows.
        identity: SnapshotIdentity,
        /// How many entries it has.
        entry_count: u64,
    },
    /// `FSNAPSHOT ENTRY` with a part of an entry.
    SnapshotEntry {
        /// The edge, which receives the line.
        edge_server_id: ServerId,
        /// The random name of the copy.
        snapshot_token: FederationHash32,
        /// The number of the entry, from 0.
        entry_index: u32,
        /// The entry.
        object_id: FederationHash32,
        /// The part of the object.
        fragment: FederationFragment,
    },
    /// `FSNAPSHOT END <edge-id> <snapshot-token>`.
    SnapshotEnd {
        /// The edge, which receives the line.
        edge_server_id: ServerId,
        /// The random name of the copy.
        snapshot_token: FederationHash32,
    },
    /// `FSNAPSHOT READY <coordinator-id> ...`.
    SnapshotReady {
        /// The coordinator, which receives the line.
        coordinator_server_id: ServerId,
        /// The copy, as `BEGIN` has named it.
        identity: SnapshotIdentity,
    },
    /// `FSNAPSHOT ACTIVE <edge-id> ...`.
    SnapshotActive {
        /// The edge, which receives the line.
        edge_server_id: ServerId,
        /// The copy, as `BEGIN` has named it.
        identity: SnapshotIdentity,
    },
}

/// Which line a frame is, without what it says.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FederationFrameKind {
    /// FHELLO.
    Hello,
    /// FREADY.
    Ready,
    /// FPING.
    Ping,
    /// FPONG.
    Pong,
    /// FREQUEST.
    Request,
    /// FRESULT.
    Result,
    /// FEVENT.
    Event,
    /// FACK.
    Ack,
    /// FORIGIN RESET.
    OriginReset,
    /// FORIGIN ADD.
    OriginAdd,
    /// FORIGIN UPDATE.
    OriginUpdate,
    /// FORIGIN END.
    OriginEnd,
    /// FORIGIN DEL.
    OriginDel,
    /// FORIGIN ACK.
    OriginAck,
    /// FORIGIN READY.
    OriginReady,
    /// FRESUME.
    Resume,
    /// FRESUME OK.
    ResumeOk,
    /// FRESUME SNAPSHOT.
    ResumeSnapshot,
    /// FSNAPSHOT BEGIN.
    SnapshotBegin,
    /// FSNAPSHOT ENTRY.
    SnapshotEntry,
    /// FSNAPSHOT END.
    SnapshotEnd,
    /// FSNAPSHOT READY.
    SnapshotReady,
    /// FSNAPSHOT ACTIVE.
    SnapshotActive,
}

impl FederationFrameKind {
    const fn command(self) -> (&'static str, Option<&'static str>) {
        match self {
            Self::Hello => ("FHELLO", None),
            Self::Ready => ("FREADY", None),
            Self::Ping => ("FPING", None),
            Self::Pong => ("FPONG", None),
            Self::Request => ("FREQUEST", None),
            Self::Result => ("FRESULT", None),
            Self::Event => ("FEVENT", None),
            Self::Ack => ("FACK", None),
            Self::OriginReset => ("FORIGIN", Some("RESET")),
            Self::OriginAdd => ("FORIGIN", Some("ADD")),
            Self::OriginUpdate => ("FORIGIN", Some("UPDATE")),
            Self::OriginEnd => ("FORIGIN", Some("END")),
            Self::OriginDel => ("FORIGIN", Some("DEL")),
            Self::OriginAck => ("FORIGIN", Some("ACK")),
            Self::OriginReady => ("FORIGIN", Some("READY")),
            Self::Resume => ("FRESUME", None),
            Self::ResumeOk => ("FRESUME", Some("OK")),
            Self::ResumeSnapshot => ("FRESUME", Some("SNAPSHOT")),
            Self::SnapshotBegin => ("FSNAPSHOT", Some("BEGIN")),
            Self::SnapshotEntry => ("FSNAPSHOT", Some("ENTRY")),
            Self::SnapshotEnd => ("FSNAPSHOT", Some("END")),
            Self::SnapshotReady => ("FSNAPSHOT", Some("READY")),
            Self::SnapshotActive => ("FSNAPSHOT", Some("ACTIVE")),
        }
    }
}

/// A line with its CR LF. It can contain a part of an object with secrets, so its memory is erased.
#[must_use]
pub struct FederationLineText(Zeroizing<String>);

impl FederationLineText {
    /// The line.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The line, for whoever writes it.
    #[must_use]
    pub fn into_text(self) -> Zeroizing<String> {
        self.0
    }
}

impl FederationFrame {
    /// Which line this is.
    #[must_use]
    pub const fn kind(&self) -> FederationFrameKind {
        match self {
            Self::Hello { .. } => FederationFrameKind::Hello,
            Self::Ready { .. } => FederationFrameKind::Ready,
            Self::Ping { .. } => FederationFrameKind::Ping,
            Self::Pong { .. } => FederationFrameKind::Pong,
            Self::Request { .. } => FederationFrameKind::Request,
            Self::Result { .. } => FederationFrameKind::Result,
            Self::Event { .. } => FederationFrameKind::Event,
            Self::Ack { .. } => FederationFrameKind::Ack,
            Self::OriginReset { .. } => FederationFrameKind::OriginReset,
            Self::OriginAdd { .. } => FederationFrameKind::OriginAdd,
            Self::OriginUpdate { .. } => FederationFrameKind::OriginUpdate,
            Self::OriginEnd { .. } => FederationFrameKind::OriginEnd,
            Self::OriginDel { .. } => FederationFrameKind::OriginDel,
            Self::OriginAck { .. } => FederationFrameKind::OriginAck,
            Self::OriginReady { .. } => FederationFrameKind::OriginReady,
            Self::Resume { .. } => FederationFrameKind::Resume,
            Self::ResumeOk { .. } => FederationFrameKind::ResumeOk,
            Self::ResumeSnapshot { .. } => FederationFrameKind::ResumeSnapshot,
            Self::SnapshotBegin { .. } => FederationFrameKind::SnapshotBegin,
            Self::SnapshotEntry { .. } => FederationFrameKind::SnapshotEntry,
            Self::SnapshotEnd { .. } => FederationFrameKind::SnapshotEnd,
            Self::SnapshotReady { .. } => FederationFrameKind::SnapshotReady,
            Self::SnapshotActive { .. } => FederationFrameKind::SnapshotActive,
        }
    }

    /// The part of an object, if the line carries one.
    #[must_use]
    pub const fn fragment(&self) -> Option<&FederationFragment> {
        match self {
            Self::Request { fragment, .. }
            | Self::Result { fragment, .. }
            | Self::Event { fragment, .. }
            | Self::OriginAdd { fragment, .. }
            | Self::OriginUpdate { fragment, .. }
            | Self::SnapshotEntry { fragment, .. } => Some(fragment),
            _ => None,
        }
    }

    /// Reads a line of the relay with this name.
    pub fn parse(line: FederationLine<'_>, expected_prefix: &str) -> Result<Self, FrameError> {
        if line.sender != expected_prefix {
            return Err(FrameError::WrongPrefix);
        }
        let form = command_form(line.command, line.parameters, line.fragment.is_some())?;
        let fragment = line.fragment.map(FederationFragment::parse).transpose()?;
        let mut parameters = line.parameters.iter();
        if form.subcommand.is_some() {
            parameters.next();
        }
        parse_form(form.form, &mut Parameters(parameters), fragment)
    }

    /// Writes the line of the relay with this name.
    pub fn render(&self, server_name: &str) -> Result<FederationLineText, FrameError> {
        ServerName::validate(server_name).map_err(|_| FrameError::InvalidServerName)?;
        let (command, subcommand) = self.kind().command();
        let mut line = format!(":{server_name} {command}");
        if let Some(subcommand) = subcommand {
            push_parameter(&mut line, subcommand);
        }
        self.render_parameters(&mut line)?;
        line.push_str("\r\n");
        if let Some(fragment) = self.fragment() {
            // The part of the object is written once and never moves, or a copy of it would stay in
            // the memory.
            let tag = fragment.to_text();
            line = ["@", FEDERATION_FRAGMENT_TAG_NAME, "=", &tag, " ", &line].concat();
        }
        Ok(FederationLineText(Zeroizing::new(line)))
    }

    fn render_parameters(&self, text: &mut String) -> Result<(), FrameError> {
        match self {
            Self::Hello {
                peer_server_id,
                hello,
            } => {
                push_id(text, peer_server_id.as_bytes());
                let encoded = hello.encode()?;
                push_parameter(text, &URL_SAFE_NO_PAD.encode(encoded.as_slice()));
            }
            Self::Ready {
                peer_server_id,
                hello_nonce: nonce,
            }
            | Self::Ping {
                peer_server_id,
                nonce,
            }
            | Self::Pong {
                peer_server_id,
                nonce,
            } => {
                push_id(text, peer_server_id.as_bytes());
                push_hash(text, nonce);
            }
            Self::Request { descriptor, .. } | Self::Result { descriptor, .. } => {
                push_id(text, descriptor.addressed_server_id.as_bytes());
                push_id(text, descriptor.server_incarnation.as_bytes());
                push_id(text, descriptor.origin_id.as_bytes());
                push_u64(text, descriptor.origin_generation);
                push_u64(text, descriptor.operation_sequence);
                push_id(text, descriptor.request_id.as_bytes());
                push_hash(text, descriptor.object_id.as_bytes());
            }
            Self::Event { descriptor, .. } => {
                push_id(text, descriptor.target_server_id.as_bytes());
                push_u64(text, descriptor.delivery_sequence);
                push_id(text, descriptor.event_id.as_bytes());
                push_hash(text, descriptor.object_id.as_bytes());
            }
            Self::Ack {
                coordinator_server_id,
                delivery_sequence,
                event_id,
            } => {
                push_id(text, coordinator_server_id.as_bytes());
                push_u64(text, *delivery_sequence);
                push_id(text, event_id.as_bytes());
            }
            Self::OriginReset {
                coordinator_server_id: server_id,
                server_incarnation,
            }
            | Self::OriginEnd {
                coordinator_server_id: server_id,
                server_incarnation,
            }
            | Self::OriginReady {
                edge_server_id: server_id,
                server_incarnation,
            } => {
                push_id(text, server_id.as_bytes());
                push_id(text, server_incarnation.as_bytes());
            }
            Self::OriginAdd { descriptor, .. } | Self::OriginUpdate { descriptor, .. } => {
                push_id(text, descriptor.coordinator_server_id.as_bytes());
                push_id(text, descriptor.server_incarnation.as_bytes());
                push_id(text, descriptor.origin_id.as_bytes());
                push_u64(text, descriptor.generation);
                push_hash(text, descriptor.object_id.as_bytes());
            }
            Self::OriginDel {
                coordinator_server_id,
                server_incarnation,
                origin_id,
                generation,
                next_operation_sequence,
            } => {
                push_id(text, coordinator_server_id.as_bytes());
                push_id(text, server_incarnation.as_bytes());
                push_id(text, origin_id.as_bytes());
                push_u64(text, *generation);
                push_u64(text, *next_operation_sequence);
            }
            Self::OriginAck {
                edge_server_id,
                server_incarnation,
                origin_id,
                generation,
                object_id,
            } => {
                push_id(text, edge_server_id.as_bytes());
                push_id(text, server_incarnation.as_bytes());
                push_id(text, origin_id.as_bytes());
                push_u64(text, *generation);
                match object_id {
                    Some(object_id) => push_hash(text, object_id.as_bytes()),
                    None => push_parameter(text, "*"),
                }
            }
            Self::Resume {
                coordinator_server_id,
                projection_generation,
                cursor,
            } => {
                push_id(text, coordinator_server_id.as_bytes());
                push_u64(text, *projection_generation);
                push_cursor(text, *cursor);
            }
            Self::ResumeOk {
                edge_server_id,
                projection_generation,
                next_delivery_sequence,
            } => {
                push_id(text, edge_server_id.as_bytes());
                push_u64(text, *projection_generation);
                push_u64(text, *next_delivery_sequence);
            }
            Self::ResumeSnapshot { edge_server_id } => push_id(text, edge_server_id.as_bytes()),
            Self::SnapshotBegin {
                edge_server_id,
                identity,
                entry_count,
            } => {
                push_id(text, edge_server_id.as_bytes());
                push_hash(text, identity.snapshot_token.as_bytes());
                push_id(text, identity.recovery_epoch.as_bytes());
                push_u64(text, identity.projection_generation);
                push_u64(text, identity.state_generation);
                push_u64(text, *entry_count);
                push_hash(text, identity.snapshot_digest.as_bytes());
            }
            Self::SnapshotEntry {
                edge_server_id,
                snapshot_token,
                entry_index,
                object_id,
                ..
            } => {
                push_id(text, edge_server_id.as_bytes());
                push_hash(text, snapshot_token.as_bytes());
                push_u64(text, u64::from(*entry_index));
                push_hash(text, object_id.as_bytes());
            }
            Self::SnapshotEnd {
                edge_server_id,
                snapshot_token,
            } => {
                push_id(text, edge_server_id.as_bytes());
                push_hash(text, snapshot_token.as_bytes());
            }
            Self::SnapshotReady {
                coordinator_server_id,
                identity,
            } => {
                push_id(text, coordinator_server_id.as_bytes());
                push_snapshot_echo(text, identity);
            }
            Self::SnapshotActive {
                edge_server_id,
                identity,
            } => {
                push_id(text, edge_server_id.as_bytes());
                push_snapshot_echo(text, identity);
            }
        }
        Ok(())
    }
}

/// The parameters that nobody has read yet.
struct Parameters<'a>(std::slice::Iter<'a, &'a str>);

impl<'a> Parameters<'a> {
    fn take(&mut self) -> Result<&'a str, FrameError> {
        let word = self.0.next().copied();
        Ok(word.ok_or(FederationTextError::WrongArity)?)
    }

    fn id16(&mut self) -> Result<[u8; 16], FrameError> {
        Ok(parse_fixed(self.take()?)?)
    }

    fn hash32(&mut self) -> Result<FederationHash32, FrameError> {
        Ok(FederationHash32::parse(self.take()?)?)
    }

    fn u64(&mut self) -> Result<u64, FrameError> {
        Ok(parse_number(self.take()?)?)
    }

    fn u32(&mut self) -> Result<u32, FrameError> {
        Ok(parse_number(self.take()?)?)
    }

    fn cursor(&mut self) -> Result<DeliveryCursor, FrameError> {
        match (self.take()?, self.take()?) {
            ("*", "*") => Ok(DeliveryCursor::Empty),
            ("*", _) | (_, "*") => Err(FrameError::CursorShape),
            (sequence, event) => Ok(DeliveryCursor::At {
                delivery_sequence: parse_number(sequence)?,
                event_id: EventId::from_bytes(parse_fixed(event)?),
            }),
        }
    }

    fn snapshot_identity(&mut self) -> Result<SnapshotIdentity, FrameError> {
        Ok(SnapshotIdentity {
            snapshot_token: self.hash32()?,
            recovery_epoch: RecoveryEpoch::from_bytes(self.id16()?),
            projection_generation: self.u64()?,
            state_generation: self.u64()?,
            snapshot_digest: self.hash32()?,
        })
    }

    fn operation_descriptor(&mut self) -> Result<OperationDescriptor, FrameError> {
        Ok(OperationDescriptor {
            addressed_server_id: ServerId::from_bytes(self.id16()?),
            server_incarnation: ServerIncarnation::from_bytes(self.id16()?),
            origin_id: OriginId::from_bytes(self.id16()?),
            origin_generation: self.u64()?,
            operation_sequence: self.u64()?,
            request_id: RequestId::from_bytes(self.id16()?),
            object_id: self.hash32()?,
        })
    }

    fn origin_descriptor(&mut self) -> Result<OriginDescriptor, FrameError> {
        Ok(OriginDescriptor {
            coordinator_server_id: ServerId::from_bytes(self.id16()?),
            server_incarnation: ServerIncarnation::from_bytes(self.id16()?),
            origin_id: OriginId::from_bytes(self.id16()?),
            generation: self.u64()?,
            object_id: self.hash32()?,
        })
    }
}

fn parse_form(
    form: &str,
    cursor: &mut Parameters<'_>,
    fragment: Option<FederationFragment>,
) -> Result<FederationFrame, FrameError> {
    Ok(match form {
        "FHELLO" => {
            let peer_server_id = ServerId::from_bytes(cursor.id16()?);
            let hello = decode_hello(cursor.take()?)?;
            FederationFrame::Hello {
                peer_server_id,
                hello,
            }
        }
        "FREADY" => FederationFrame::Ready {
            peer_server_id: ServerId::from_bytes(cursor.id16()?),
            hello_nonce: *cursor.hash32()?.as_bytes(),
        },
        "FPING" => FederationFrame::Ping {
            peer_server_id: ServerId::from_bytes(cursor.id16()?),
            nonce: *cursor.hash32()?.as_bytes(),
        },
        "FPONG" => FederationFrame::Pong {
            peer_server_id: ServerId::from_bytes(cursor.id16()?),
            nonce: *cursor.hash32()?.as_bytes(),
        },
        "FREQUEST" => {
            let descriptor = cursor.operation_descriptor()?;
            let fragment = take_fragment(fragment, descriptor.object_id)?;
            FederationFrame::Request {
                descriptor,
                fragment,
            }
        }
        "FRESULT" => {
            let descriptor = cursor.operation_descriptor()?;
            let fragment = take_fragment(fragment, descriptor.object_id)?;
            FederationFrame::Result {
                descriptor,
                fragment,
            }
        }
        "FEVENT" => {
            let descriptor = EventDescriptor {
                target_server_id: ServerId::from_bytes(cursor.id16()?),
                delivery_sequence: cursor.u64()?,
                event_id: EventId::from_bytes(cursor.id16()?),
                object_id: cursor.hash32()?,
            };
            let fragment = take_fragment(fragment, descriptor.object_id)?;
            FederationFrame::Event {
                descriptor,
                fragment,
            }
        }
        "FACK" => FederationFrame::Ack {
            coordinator_server_id: ServerId::from_bytes(cursor.id16()?),
            delivery_sequence: cursor.u64()?,
            event_id: EventId::from_bytes(cursor.id16()?),
        },
        "FORIGIN_RESET" => FederationFrame::OriginReset {
            coordinator_server_id: ServerId::from_bytes(cursor.id16()?),
            server_incarnation: ServerIncarnation::from_bytes(cursor.id16()?),
        },
        "FORIGIN_ADD" => {
            let descriptor = cursor.origin_descriptor()?;
            let fragment = take_fragment(fragment, descriptor.object_id)?;
            FederationFrame::OriginAdd {
                descriptor,
                fragment,
            }
        }
        "FORIGIN_UPDATE" => {
            let descriptor = cursor.origin_descriptor()?;
            let fragment = take_fragment(fragment, descriptor.object_id)?;
            FederationFrame::OriginUpdate {
                descriptor,
                fragment,
            }
        }
        "FORIGIN_END" => FederationFrame::OriginEnd {
            coordinator_server_id: ServerId::from_bytes(cursor.id16()?),
            server_incarnation: ServerIncarnation::from_bytes(cursor.id16()?),
        },
        "FORIGIN_DEL" => FederationFrame::OriginDel {
            coordinator_server_id: ServerId::from_bytes(cursor.id16()?),
            server_incarnation: ServerIncarnation::from_bytes(cursor.id16()?),
            origin_id: OriginId::from_bytes(cursor.id16()?),
            generation: cursor.u64()?,
            next_operation_sequence: cursor.u64()?,
        },
        "FORIGIN_ACK" => FederationFrame::OriginAck {
            edge_server_id: ServerId::from_bytes(cursor.id16()?),
            server_incarnation: ServerIncarnation::from_bytes(cursor.id16()?),
            origin_id: OriginId::from_bytes(cursor.id16()?),
            generation: cursor.u64()?,
            object_id: match cursor.take()? {
                "*" => None,
                token => Some(FederationHash32::parse(token)?),
            },
        },
        "FORIGIN_READY" => FederationFrame::OriginReady {
            edge_server_id: ServerId::from_bytes(cursor.id16()?),
            server_incarnation: ServerIncarnation::from_bytes(cursor.id16()?),
        },
        "FRESUME" => FederationFrame::Resume {
            coordinator_server_id: ServerId::from_bytes(cursor.id16()?),
            projection_generation: cursor.u64()?,
            cursor: cursor.cursor()?,
        },
        "FRESUME_OK" => FederationFrame::ResumeOk {
            edge_server_id: ServerId::from_bytes(cursor.id16()?),
            projection_generation: cursor.u64()?,
            next_delivery_sequence: cursor.u64()?,
        },
        "FRESUME_SNAPSHOT" => FederationFrame::ResumeSnapshot {
            edge_server_id: ServerId::from_bytes(cursor.id16()?),
        },
        "FSNAPSHOT_BEGIN" => {
            let edge_server_id = ServerId::from_bytes(cursor.id16()?);
            let snapshot_token = cursor.hash32()?;
            let recovery_epoch = RecoveryEpoch::from_bytes(cursor.id16()?);
            let projection_generation = cursor.u64()?;
            let state_generation = cursor.u64()?;
            let entry_count = cursor.u64()?;
            let snapshot_digest = cursor.hash32()?;
            FederationFrame::SnapshotBegin {
                edge_server_id,
                identity: SnapshotIdentity {
                    snapshot_token,
                    recovery_epoch,
                    projection_generation,
                    state_generation,
                    snapshot_digest,
                },
                entry_count,
            }
        }
        "FSNAPSHOT_ENTRY" => {
            let edge_server_id = ServerId::from_bytes(cursor.id16()?);
            let snapshot_token = cursor.hash32()?;
            let entry_index = cursor.u32()?;
            let object_id = cursor.hash32()?;
            let fragment = take_fragment(fragment, object_id)?;
            FederationFrame::SnapshotEntry {
                edge_server_id,
                snapshot_token,
                entry_index,
                object_id,
                fragment,
            }
        }
        "FSNAPSHOT_END" => FederationFrame::SnapshotEnd {
            edge_server_id: ServerId::from_bytes(cursor.id16()?),
            snapshot_token: cursor.hash32()?,
        },
        "FSNAPSHOT_READY" => {
            let coordinator_server_id = ServerId::from_bytes(cursor.id16()?);
            let identity = cursor.snapshot_identity()?;
            FederationFrame::SnapshotReady {
                coordinator_server_id,
                identity,
            }
        }
        "FSNAPSHOT_ACTIVE" => {
            let edge_server_id = ServerId::from_bytes(cursor.id16()?);
            FederationFrame::SnapshotActive {
                edge_server_id,
                identity: cursor.snapshot_identity()?,
            }
        }
        _ => return Err(FederationTextError::UnknownCommandForm.into()),
    })
}

fn decode_hello(token: &str) -> Result<FederationHello, FrameError> {
    let decoded = URL_SAFE_NO_PAD
        .decode(token)
        .map_err(|_| FederationTextError::NonCanonical)?;
    Ok(FederationHello::decode(&decoded)?)
}

fn take_fragment(
    fragment: Option<FederationFragment>,
    object_id: FederationHash32,
) -> Result<FederationFragment, FrameError> {
    let fragment = fragment.ok_or(FederationTextError::WrongTagPolicy)?;
    if fragment.object_id() != object_id {
        return Err(FrameError::ObjectIdMismatch);
    }
    Ok(fragment)
}

fn push_parameter(text: &mut String, parameter: &str) {
    text.push(' ');
    text.push_str(parameter);
}

fn push_id(text: &mut String, id: &[u8; 16]) {
    push_parameter(text, &URL_SAFE_NO_PAD.encode(id));
}

fn push_hash(text: &mut String, hash: &[u8; 32]) {
    push_parameter(text, &URL_SAFE_NO_PAD.encode(hash));
}

fn push_u64(text: &mut String, value: u64) {
    push_parameter(text, &value.to_string());
}

fn push_cursor(text: &mut String, cursor: DeliveryCursor) {
    match cursor {
        DeliveryCursor::Empty => {
            push_parameter(text, "*");
            push_parameter(text, "*");
        }
        DeliveryCursor::At {
            delivery_sequence,
            event_id,
        } => {
            push_u64(text, delivery_sequence);
            push_id(text, event_id.as_bytes());
        }
    }
}

fn push_snapshot_echo(text: &mut String, identity: &SnapshotIdentity) {
    push_hash(text, identity.snapshot_token.as_bytes());
    push_id(text, identity.recovery_epoch.as_bytes());
    push_u64(text, identity.projection_generation);
    push_u64(text, identity.state_generation);
    push_hash(text, identity.snapshot_digest.as_bytes());
}

#[cfg(test)]
#[path = "tests/frames.rs"]
mod tests;
