//! What reaches the state owner about connections, from the daemon and as time goes by.

use std::io;

use agenc_relay_client_wire::{ConnectionEnd, ParsedMessage, WebSocketClose};
use tokio::sync::{mpsc, oneshot};

use crate::RuntimeError;
use crate::budget::MemoryPermit;
use crate::connection::reader::ClientLinePermit;
use crate::connection::sink::{ClientSink, ConnectionGeneration};
use crate::listener::MAX_CLIENT_CONNECTIONS;
use crate::purpose::ListenerPurpose;
use crate::sync::Arc;

/// How many minutes and hours can wait to be told.
pub const MAINTENANCE_EVENT_CAPACITY: usize = 64;
/// New connections that wait. Their lines come another way ([`super::client_input`]).
pub const CLIENT_EVENT_CAPACITY: usize = 64;
/// Requests for the encrypted chats that wait. As many messages can be stored together.
pub const SERVICE_REQUEST_CAPACITY: usize = 1_024;
/// The phases of a stop that wait.
pub const LIFECYCLE_EVENT_CAPACITY: usize = 8;
/// Every connection has a place for the notice that it has ended, so none is lost.
pub const CONNECTION_CLOSE_CAPACITY: usize = MAX_CLIENT_CONNECTIONS;
/// The most lines of a connection that can be under way, however it is configured.
pub(crate) const MAX_REQUESTS_PER_CONNECTION: usize = 128;

/// Where a connection gets the place for the notice of its end.
#[derive(Clone)]
pub struct ConnectionClosePort {
    sender: mpsc::Sender<PhysicalCloseNotice>,
}

/// Where the state owner hears that connections have ended.
pub struct ConnectionCloseInbox {
    receiver: mpsc::Receiver<PhysicalCloseNotice>,
}

pub(crate) type ConnectionClosePermit = mpsc::OwnedPermit<PhysicalCloseNotice>;

/// The way of these notices.
#[must_use]
pub fn connection_close_channel() -> (ConnectionClosePort, ConnectionCloseInbox) {
    let (sender, receiver) = mpsc::channel(CONNECTION_CLOSE_CAPACITY);
    (
        ConnectionClosePort { sender },
        ConnectionCloseInbox { receiver },
    )
}

impl ConnectionClosePort {
    pub(crate) fn try_reserve(&self) -> Result<ConnectionClosePermit, ()> {
        self.sender.clone().try_reserve_owned().map_err(|_| ())
    }
}

impl ConnectionCloseInbox {
    pub(crate) async fn recv(&mut self) -> Option<PhysicalCloseNotice> {
        self.receiver.recv().await
    }

    pub(crate) fn len(&self) -> usize {
        self.receiver.len()
    }
}

/// A connection has ended.
pub(crate) struct PhysicalCloseNotice {
    pub(crate) generation: ConnectionGeneration,
    pub(crate) reason: CloseReason,
    /// The number of the last line that the client has sent. It may still be on its way.
    pub(crate) final_line_sequence: u64,
    /// The base charge of the connection. The state owner holds it until it has forgotten the
    /// connection.
    pub(crate) state_permit: MemoryPermit,
}

/// What the state owner says to a new connection.
#[derive(Debug)]
pub enum ConnectionOpenOutcome {
    /// It is accepted, and its lines go where the connection was announced. Only tests do that,
    /// because they can read the lines there.
    Accepted,
    /// It is accepted, and its lines go here.
    AcceptedInput(super::client_input::ClientInputPort),
    /// The relay cannot take it.
    Refused,
}

#[derive(Clone, Copy, Eq, Hash, PartialEq)]
enum AddressFamily {
    Ipv4,
    Ipv6,
    Onion,
}

/// Where a client comes from. The listeners count connections for an IPv4 address or an IPv6 /64.
/// StateCore gets to know only the network ([`Self::prefix_key`]). All clients that come through
/// Tor have the same key. The type has no `Debug` and no `Display`, so that no address gets into
/// the log.
#[derive(Clone, Copy, Eq, Hash, PartialEq)]
pub struct SourceAddressKey {
    family: AddressFamily,
    host: [u8; 16],
}

impl SourceAddressKey {
    /// The key of an IPv4 address.
    #[must_use]
    pub const fn ipv4(octets: [u8; 4]) -> Self {
        let [a, b, c, d] = octets;
        Self {
            family: AddressFamily::Ipv4,
            host: [a, b, c, d, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        }
    }

    /// The key of an IPv6 address. Its last 64 bits do not count, because every computer can choose
    /// them as it likes.
    #[must_use]
    pub const fn ipv6(octets: [u8; 16]) -> Self {
        let [a, b, c, d, e, f, g, h, ..] = octets;
        Self {
            family: AddressFamily::Ipv6,
            host: [a, b, c, d, e, f, g, h, 0, 0, 0, 0, 0, 0, 0, 0],
        }
    }

    /// The key of all clients that come through Tor.
    #[must_use]
    pub const fn onion_listener() -> Self {
        Self {
            family: AddressFamily::Onion,
            host: [0_u8; 16],
        }
    }

    /// The key of its network (IPv4 /24, IPv6 /56), for which the rates count.
    #[must_use]
    pub const fn prefix_key(self) -> Self {
        let [a, b, c, d, e, f, g, ..] = self.host;
        let host = match self.family {
            AddressFamily::Ipv4 => [a, b, c, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            AddressFamily::Ipv6 => [a, b, c, d, e, f, g, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            AddressFamily::Onion => [0_u8; 16],
        };
        Self {
            family: self.family,
            host,
        }
    }
}

/// Why a connection left the transport.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CloseReason {
    /// The session is over: the client sent QUIT, another session of the same device took its
    /// place, or a change of the account ended it.
    SessionEnded,
    /// An operator ended the session or suspended its account.
    EndedByOperator,
    /// The relay does not admit the other side, or no longer: a wrong access token, a
    /// registration that it does not take, or a key that may not log in as an operator.
    Refused,
    /// The transport ended without a protocol close.
    TransportLoss,
    /// The other side sent a malformed line or frame, or more than it may.
    ProtocolError,
    /// The output queue reached its hard limit.
    SlowConsumer,
    /// The reader could not hand over a line for 30 seconds.
    ReadStall,
    /// A write stalled past its 30-second grace.
    WriteStall,
    /// The handshake, the registration or the answer to a `PING` took too long, or the relay itself
    /// had no time for the new connection.
    Deadline,
    /// The relay has too little memory to keep the connection or to answer it, or its limits
    /// leave no room for the answer.
    Overload,
    /// What this edge knew of the network is void: it gets the state anew, or had no link for too
    /// long. The client has to connect again.
    NetworkReset,
    /// The relay failed to serve the connection.
    Internal,
    /// The daemon is shutting down.
    Shutdown,
}

impl CloseReason {
    /// Why a connection closes that the registration ends.
    pub(crate) const fn of_end(end: &ConnectionEnd) -> Self {
        match end {
            ConnectionEnd::Quit(_) => Self::SessionEnded,
            ConnectionEnd::RegistrationTimeout | ConnectionEnd::PingTimeout => Self::Deadline,
            ConnectionEnd::BrokenStream(_) => Self::ProtocolError,
            ConnectionEnd::EndOfStream => Self::TransportLoss,
            ConnectionEnd::WrongAccessToken | ConnectionEnd::RegistrationRefused => Self::Refused,
        }
    }

    /// Why a connection closes whose stream has failed.
    pub(crate) fn of_stream_error(error: &io::Error) -> Self {
        let fault = error.get_ref().and_then(|fault| fault.downcast_ref());
        match fault {
            Some(WebSocketClose::Internal) => Self::Overload,
            Some(_) => Self::ProtocolError,
            // The client of a WebSocket has not taken the answer to its ping, or the last frame.
            None if error.kind() == io::ErrorKind::TimedOut => Self::WriteStall,
            None => Self::TransportLoss,
        }
    }

    /// Why a connection closes that the relay cannot serve because of this error.
    pub(crate) const fn of_failure(error: RuntimeError) -> Self {
        match error {
            RuntimeError::MemoryExhausted | RuntimeError::LimitExceeded => Self::Overload,
            RuntimeError::Cancelled => Self::Shutdown,
            _ => Self::Internal,
        }
    }
}

/// The phases of a stop, in their order.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum LifecyclePhase {
    /// Take nothing new.
    Quiesce,
    /// Finish what has begun.
    Drain,
    /// Wait until all output is written and the end of every session is stored.
    Flush,
    /// End the state owner.
    Stop,
}

/// The state owner has ended before the phase was over.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LifecycleFailure;

/// How the daemon asks for the phases.
#[derive(Clone)]
pub struct LifecycleControl {
    sender: mpsc::Sender<LifecycleRequest>,
}

impl LifecycleControl {
    /// Asks for a phase and returns when it is over.
    pub async fn request(&self, phase: LifecyclePhase) -> Result<(), LifecycleFailure> {
        let (reply, end) = oneshot::channel();
        self.sender
            .send(LifecycleRequest { phase, reply })
            .await
            .map_err(|_| LifecycleFailure)?;
        end.await.map_err(|_| LifecycleFailure)
    }
}

/// A phase that the daemon asks for, and how it hears of its end.
pub struct LifecycleRequest {
    pub(crate) phase: LifecyclePhase,
    pub(crate) reply: oneshot::Sender<()>,
}

/// The way of the phases to the state owner.
#[must_use]
pub fn lifecycle_channel() -> (LifecycleControl, mpsc::Receiver<LifecycleRequest>) {
    let (sender, receiver) = mpsc::channel(LIFECYCLE_EVENT_CAPACITY);
    (LifecycleControl { sender }, receiver)
}

/// What the daemon tells as time goes by.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MaintenanceEvent {
    /// Another minute is over.
    Minute,
    /// Another hour is over.
    Hour,
}

/// What a connection tells the state owner.
pub enum StateCoreMessage {
    /// It is new.
    Opened {
        /// Its number.
        generation: ConnectionGeneration,
        /// What the listener that has accepted it is for.
        purpose: ListenerPurpose,
        /// The network of the client ([`SourceAddressKey::prefix_key`]), never its address.
        source: SourceAddressKey,
        /// Where to put what is sent to the client.
        sink: Arc<dyn ClientSink>,
        /// Whether the state owner takes the connection.
        acknowledgement: oneshot::Sender<ConnectionOpenOutcome>,
    },
    /// The client has sent a line.
    Line {
        /// The number of the connection.
        generation: ConnectionGeneration,
        /// The number of the line on this connection, from 1 on.
        sequence: u64,
        /// What it says.
        message: Box<ParsedMessage>,
        /// Its place among the lines that the reader may have taken, which it
        /// keeps until it is answered. A line that no reader has read has none.
        place: Option<ClientLinePermit>,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_key_hides_the_end_of_the_address_and_differs_for_every_kind() {
        let v4 = SourceAddressKey::ipv4([203, 0, 113, 77]);
        let v4_sibling = SourceAddressKey::ipv4([203, 0, 113, 78]);
        assert!(v4 != v4_sibling);
        assert!(v4.prefix_key() == v4_sibling.prefix_key());

        let v6 = SourceAddressKey::ipv6([
            0x20, 0x01, 0x0d, 0xb8, 0x00, 0x01, 0x00, 0x02, 9, 9, 9, 9, 9, 9, 9, 9,
        ]);
        let v6_same_host = SourceAddressKey::ipv6([
            0x20, 0x01, 0x0d, 0xb8, 0x00, 0x01, 0x00, 0x02, 1, 1, 1, 1, 1, 1, 1, 1,
        ]);
        let v6_sibling = SourceAddressKey::ipv6([
            0x20, 0x01, 0x0d, 0xb8, 0x00, 0x01, 0x00, 0x03, 0, 0, 0, 0, 0, 0, 0, 0,
        ]);
        assert!(v6 == v6_same_host);
        assert!(v6 != v6_sibling);
        assert!(v6.prefix_key() == v6_sibling.prefix_key());

        let onion = SourceAddressKey::onion_listener();
        assert!(onion.prefix_key() == onion);
        let zero = SourceAddressKey::ipv4([0, 0, 0, 0]);
        assert!(onion != zero && zero != SourceAddressKey::ipv6([0; 16]));
    }
}
