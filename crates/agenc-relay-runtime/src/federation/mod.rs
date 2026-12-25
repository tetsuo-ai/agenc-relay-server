//! Federation link ownership: identities, transport, the authenticated hello,
//! and the bounded reader and writer loops.
//!
//! A link is one TLS connection between this node and one configured peer.
//! The link task owns the socket, framing, fragment reassembly, and the
//! keepalive; it hands complete typed frames and objects to the state owner
//! through one bounded channel and takes rendered lines back through another.
//! Nothing here executes protocol state: that is `StateCore`'s job.

pub(crate) mod codec;
pub mod coordinator;
pub mod dial;
pub mod edge;
mod generations;
pub mod hello;
pub mod line;
pub mod link;
pub mod owner;

use std::sync::Arc;

use agenc_relay_config::{NodeRole, PeerConfig};
use agenc_relay_conversations::framing::FramingError;
use agenc_relay_crypto::SigningKey;
use agenc_relay_federation_wire::{
    AssembledObject, AssemblyError, EventDescriptor, FederationFrame, FederationFrameKind,
    FederationHash32, OperationDescriptor, OriginDescriptor,
};
use agenc_relay_types::{
    FederationRole, NetworkId, RecoveryEpoch, ServerId, ServerIncarnation, ServerName,
};
use rustls::ServerConfig;
use tokio::net::TcpStream;
use tokio::sync::OwnedSemaphorePermit;

use crate::RuntimeError;
use crate::connection::Joined;

/// The fixed ceiling on configured peers and therefore on simultaneously
/// accepted federation sockets.
pub const MAX_FEDERATION_PEERS: usize = 64;
/// The most bytes that the entries of an edge's copy can have.
pub(crate) const MAX_COPY_BYTES: usize = 536_870_912;

/// One TCP socket accepted on the federation listener, handed to the link
/// owner before TLS with the listener and handshake slots it already holds.
pub struct AcceptedFederationSocket {
    stream: TcpStream,
    tls: Arc<ServerConfig>,
    _listener_slot: OwnedSemaphorePermit,
    _handshake_slot: Option<OwnedSemaphorePermit>,
}

impl AcceptedFederationSocket {
    pub(crate) fn new(
        stream: TcpStream,
        tls: Arc<ServerConfig>,
        listener_slot: OwnedSemaphorePermit,
        handshake_slot: Option<OwnedSemaphorePermit>,
    ) -> Self {
        Self {
            stream,
            tls,
            _listener_slot: listener_slot,
            _handshake_slot: handshake_slot,
        }
    }

    /// Splits the socket from its TLS configuration; the slots stay held by
    /// the returned guard until the link owner drops it.
    pub fn into_parts(self) -> (TcpStream, Arc<ServerConfig>, FederationSocketSlots) {
        (
            self.stream,
            self.tls,
            FederationSocketSlots {
                _listener_slot: self._listener_slot,
                _handshake_slot: self._handshake_slot,
            },
        )
    }
}

/// The listener and handshake permits of one accepted federation socket.
pub struct FederationSocketSlots {
    _listener_slot: OwnedSemaphorePermit,
    _handshake_slot: Option<OwnedSemaphorePermit>,
}

impl FederationSocketSlots {
    /// Releases the handshake slot once TLS finished, keeping the listener slot.
    pub fn handshake_finished(&mut self) {
        self._handshake_slot = None;
    }
}

/// The identity of one link attempt; a reconnect is a new link.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct LinkId(u64);

impl LinkId {
    /// Wraps one attempt counter value.
    #[must_use]
    pub const fn new(value: u64) -> Self {
        Self(value)
    }

    /// Returns the attempt counter value.
    #[must_use]
    pub const fn get(self) -> u64 {
        self.0
    }
}

/// Everything this node asserts and signs in its own hello.
pub struct LocalIdentity {
    network_id: NetworkId,
    server_id: ServerId,
    server_name: String,
    incarnation: ServerIncarnation,
    recovery_epoch: RecoveryEpoch,
    role: FederationRole,
    signing_key: Arc<SigningKey>,
}

impl LocalIdentity {
    /// Validates the configured name and binds the signing key.
    pub fn new(
        network_id: NetworkId,
        server_id: ServerId,
        server_name: &str,
        incarnation: ServerIncarnation,
        recovery_epoch: RecoveryEpoch,
        role: FederationRole,
        signing_key: Arc<SigningKey>,
    ) -> Result<Self, RuntimeError> {
        let server_name = ServerName::parse(server_name).map_err(|_| RuntimeError::InvalidValue)?;
        Ok(Self {
            network_id,
            server_id,
            server_name: server_name.as_str().to_owned(),
            incarnation,
            recovery_epoch,
            role,
            signing_key,
        })
    }

    /// Returns the network identity.
    #[must_use]
    pub const fn network_id(&self) -> NetworkId {
        self.network_id
    }

    /// Returns the local Server ID.
    #[must_use]
    pub const fn server_id(&self) -> ServerId {
        self.server_id
    }

    /// Returns the configured server name used as the line prefix.
    #[must_use]
    pub fn server_name(&self) -> &str {
        &self.server_name
    }

    /// Returns the current incarnation.
    #[must_use]
    pub const fn incarnation(&self) -> ServerIncarnation {
        self.incarnation
    }

    /// Returns the current recovery epoch.
    #[must_use]
    pub const fn recovery_epoch(&self) -> RecoveryEpoch {
        self.recovery_epoch
    }

    /// Returns the configured role.
    #[must_use]
    pub const fn role(&self) -> FederationRole {
        self.role
    }

    /// Borrows the hello signing key.
    #[must_use]
    pub fn signing_key(&self) -> &SigningKey {
        &self.signing_key
    }
}

/// The static expectation of one configured peer.
#[derive(Clone)]
pub struct PeerIdentity {
    server_id: ServerId,
    server_name: String,
    role: FederationRole,
    signing_key_fingerprint: [u8; 32],
    tls_spki_sha256: [u8; 32],
}

impl PeerIdentity {
    /// Builds the expectation from one validated peer record.
    #[must_use]
    pub fn from_config(peer: &PeerConfig) -> Self {
        let role = match peer.role {
            NodeRole::Coordinator => FederationRole::Coordinator,
            NodeRole::Edge => FederationRole::Edge,
        };
        Self {
            server_id: peer.server_id,
            server_name: peer.server_name.as_str().to_owned(),
            role,
            signing_key_fingerprint: peer.signing_key_fingerprint,
            tls_spki_sha256: peer.tls_spki_sha256,
        }
    }

    /// Builds the expectation from explicit values.
    #[must_use]
    pub fn new(
        server_id: ServerId,
        server_name: &str,
        role: FederationRole,
        signing_key_fingerprint: [u8; 32],
        tls_spki_sha256: [u8; 32],
    ) -> Self {
        Self {
            server_id,
            server_name: server_name.to_owned(),
            role,
            signing_key_fingerprint,
            tls_spki_sha256,
        }
    }

    /// Returns the peer Server ID.
    #[must_use]
    pub const fn server_id(&self) -> ServerId {
        self.server_id
    }

    /// Returns the peer's configured name, the only prefix its lines may use.
    #[must_use]
    pub fn server_name(&self) -> &str {
        &self.server_name
    }

    /// Returns the peer's configured role.
    #[must_use]
    pub const fn role(&self) -> FederationRole {
        self.role
    }

    /// Returns the fingerprint of the key that signs the peer's hello.
    #[must_use]
    pub const fn signing_key_fingerprint(&self) -> &[u8; 32] {
        &self.signing_key_fingerprint
    }

    /// Returns the SHA-256 of the peer's TLS key, by which the handshake knows it.
    #[must_use]
    pub const fn tls_spki_sha256(&self) -> &[u8; 32] {
        &self.tls_spki_sha256
    }
}

/// The authenticated facts of one established link.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LinkSession {
    /// The link attempt.
    pub link: LinkId,
    /// The authenticated peer.
    pub peer: ServerId,
    /// The peer's incarnation from its hello.
    pub peer_incarnation: ServerIncarnation,
    /// The peer's recovery epoch from its hello.
    pub peer_recovery_epoch: RecoveryEpoch,
}

/// The descriptor of one complete object handed to the state owner.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ObjectCarrier {
    /// FREQUEST.
    Request(OperationDescriptor),
    /// FRESULT.
    Result(OperationDescriptor),
    /// FEVENT.
    Event(EventDescriptor),
    /// FORIGIN ADD.
    OriginAdd(OriginDescriptor),
    /// FORIGIN UPDATE.
    OriginUpdate(OriginDescriptor),
    /// FSNAPSHOT ENTRY.
    SnapshotEntry {
        /// The edge addressed.
        edge_server_id: ServerId,
        /// The snapshot token.
        snapshot_token: FederationHash32,
        /// The zero-based entry index.
        entry_index: u32,
        /// The object identity.
        object_id: FederationHash32,
    },
}

/// What a relay does not put up with on a link.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Violation {
    /// A frame or an object for another relay, or from another network.
    Misaddressed,
    /// Not allowed at this point of the exchange.
    Phase,
    /// The declaration of a connection, or a request of it, contradicts what is known.
    Origin,
    /// An object that cannot be read.
    Codec,
    /// The acknowledgement of an event that the edge has not got.
    Acknowledgement,
    /// An event or a result that contradicts what is known.
    Consistency,
    /// The peer does not take what it has asked for.
    SlowConsumer,
    /// A limit is reached, or this relay has no memory, storage or clock for its next step.
    Ceiling,
}

impl Violation {
    const fn label(self) -> &'static str {
        match self {
            Self::Misaddressed => "misaddressed",
            Self::Phase => "out_of_turn",
            Self::Origin => "wrong_origin",
            Self::Codec => "unreadable_object",
            Self::Acknowledgement => "wrong_acknowledgement",
            Self::Consistency => "contradiction",
            Self::SlowConsumer => "slow_consumer",
            Self::Ceiling => "limit",
        }
    }
}

impl From<RuntimeError> for Violation {
    fn from(_: RuntimeError) -> Self {
        Self::Ceiling
    }
}

/// Why a link has ended.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LinkCloseReason {
    /// An operator has ended it, or the relay stops.
    Cancelled,
    /// The peer has closed the connection.
    PeerClosed,
    /// The connection has failed.
    Transport,
    /// A line that is no frame.
    Framing,
    /// A frame that has no place on a running link.
    Protocol(FederationFrameKind),
    /// An object whose parts do not fit together, or do not all come.
    Assembly(AssemblyError),
    /// The same of an object of the encrypted chats.
    ServiceObject(FramingError),
    /// The peer has not answered a keepalive in time.
    KeepaliveTimeout,
    /// The state owner has not taken what the peer has sent for too long.
    IngressStall,
    /// The state owner has gone.
    QueueClosed,
    /// The relay does not admit the peer any more.
    Refused,
    /// The state owner does not put up with the peer.
    Violation(Violation),
}

impl LinkCloseReason {
    /// The word for it in the log.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Cancelled => "cancelled",
            Self::PeerClosed => "peer_closed",
            Self::Transport => "transport",
            Self::Framing => "unreadable_line",
            Self::Protocol(_) => "unexpected_frame",
            Self::Assembly(_) | Self::ServiceObject(_) => "broken_object",
            Self::KeepaliveTimeout => "no_answer",
            Self::IngressStall => "overload",
            Self::QueueClosed => "stopped",
            Self::Refused => "refused",
            Self::Violation(violation) => violation.label(),
        }
    }

    /// Whether something went wrong here. The peer that closes a connection knows why.
    pub(crate) const fn is_failure(self) -> bool {
        !matches!(self, Self::Cancelled | Self::PeerClosed)
    }
}

/// Bytes charged against the per-link ingress budget until the state owner
/// drops the carrying message.
pub struct IngressCharge {
    _permit: OwnedSemaphorePermit,
    bytes: u32,
}

impl IngressCharge {
    pub(crate) const fn new(permit: OwnedSemaphorePermit, bytes: u32) -> Self {
        Self {
            _permit: permit,
            bytes,
        }
    }

    /// Returns the charged byte count.
    #[must_use]
    pub const fn bytes(&self) -> u32 {
        self.bytes
    }
}

/// One item a link delivers to the state owner.
pub enum LinkEvent {
    /// The hello completed and the link is authenticated.
    Established {
        /// The authenticated link identity.
        session: LinkSession,
        /// The bounded outbound queue of the link writer.
        handle: crate::federation::link::LinkHandle,
    },
    /// A complete control frame.
    Frame(FederationFrame),
    /// A complete reassembled object with its carrier descriptor.
    Object {
        /// The descriptor every fragment repeated.
        carrier: ObjectCarrier,
        /// The verified object bytes.
        object: AssembledObject,
    },
    /// A call, an answer or a notice of the encrypted chats.
    Service(Joined),
    /// The link ended.
    Closed,
}

/// The message a link task submits to the state owner.
pub struct FederationInbound {
    /// The link attempt.
    pub link: LinkId,
    /// The configured peer the link belongs to.
    pub peer: ServerId,
    /// The delivered item.
    pub event: LinkEvent,
    /// The ingress charge released when this message is dropped.
    pub charge: Option<IngressCharge>,
}
