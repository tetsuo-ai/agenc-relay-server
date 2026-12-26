//! Messages that reach StateCore through its bounded inbox.

use agenc_relay_client_wire::{ConnectionEnd, ParsedMessage};
use tokio::sync::{mpsc, oneshot};

use crate::RuntimeError;
use crate::budget::MemoryPermit;
use crate::connection::reader::ClientLinePermit;
use crate::connection::sink::{ClientSink, ConnectionGeneration};
use crate::listener::MAX_CLIENT_CONNECTIONS;
use crate::purpose::ListenerPurpose;
use crate::sync::Arc;

/// Maintenance ticks have reserved capacity independent of client traffic.
pub const MAINTENANCE_EVENT_CAPACITY: usize = 64;
/// Connection-open/control notices and explicit in-process fixture input.
pub const CLIENT_EVENT_CAPACITY: usize = 64;
/// Requests for the encrypted chats that wait for StateCore. As many messages
/// can be stored together.
pub const SERVICE_REQUEST_CAPACITY: usize = 1_024;
/// Lifecycle commands queued independently of the public protocol inbox.
///
/// The dedicated channel remains selectable while a durable batch is in
/// flight, so shutdown cannot be held behind client work.
pub const LIFECYCLE_EVENT_CAPACITY: usize = 8;
/// One reserved physical-close slot for every tracked client connection.
pub const CONNECTION_CLOSE_CAPACITY: usize = MAX_CLIENT_CONNECTIONS;
/// Hard maximum outstanding requests per connection.
pub const MAX_REQUESTS_PER_CONNECTION: usize = 128;
/// Hard maximum parsed command arena per connection.
pub const MAX_PARSED_ARENA_BYTES: usize = 131_072;

/// Sender used only by connection admission leases.
#[derive(Clone)]
pub struct ConnectionClosePort {
    sender: mpsc::Sender<PhysicalCloseNotice>,
}

/// StateCore's sole receiver for physical connection-close notices.
pub struct ConnectionCloseInbox {
    receiver: mpsc::Receiver<PhysicalCloseNotice>,
}

pub(crate) type ConnectionClosePermit = mpsc::OwnedPermit<PhysicalCloseNotice>;

/// Constructs the bounded physical-close channel.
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

pub(crate) struct PhysicalCloseNotice {
    pub(crate) generation: ConnectionGeneration,
    pub(crate) reason: CloseReason,
    pub(crate) final_line_sequence: u64,
    /// The base charge of the connection. The state owner holds it until it has forgotten the
    /// connection.
    pub(crate) state_permit: MemoryPermit,
}

/// StateCore's closed response to one connection-open request.
#[derive(Debug)]
pub enum ConnectionOpenOutcome {
    /// The session and its source-prefix state are installed.
    Accepted,
    /// Session state and an independently bounded reader queue are installed.
    AcceptedInput(super::client_input::ClientInputPort),
    /// The generation was refused without installing session state.
    Refused,
}

/// Address family of an admitted transport peer.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum AddressFamily {
    /// A direct IPv4 peer.
    Ipv4,
    /// A direct IPv6 peer.
    Ipv6,
    /// A peer of the onion listener; Tor hides the address.
    OnionListener,
}

/// The rate-prefix key a raw source address is reduced to.
///
/// Direct transport admission may keep an IPv4 /32 or IPv6 /64 host key;
/// only the /24 or /56 result of [`Self::prefix_key`] may cross into protocol
/// state. Onion peers share one key. The type deliberately has no `Debug` or
/// `Display`.
#[derive(Clone, Copy, Eq, Hash, PartialEq)]
pub struct SourceAddressKey {
    family: AddressFamily,
    host: [u8; 16],
}

impl SourceAddressKey {
    /// Keys a direct IPv4 peer by its /32 host address.
    #[must_use]
    pub const fn ipv4(octets: [u8; 4]) -> Self {
        let [a, b, c, d] = octets;
        Self {
            family: AddressFamily::Ipv4,
            host: [a, b, c, d, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        }
    }

    /// Keys a direct IPv6 peer by its /64 prefix; the lower 64 bits are
    /// discarded so a single host cannot spread across interface identifiers.
    #[must_use]
    pub const fn ipv6(octets: [u8; 16]) -> Self {
        let [a, b, c, d, e, f, g, h, ..] = octets;
        Self {
            family: AddressFamily::Ipv6,
            host: [a, b, c, d, e, f, g, h, 0, 0, 0, 0, 0, 0, 0, 0],
        }
    }

    /// Keys every peer of the onion listener identically.
    #[must_use]
    pub const fn onion_listener() -> Self {
        Self {
            family: AddressFamily::OnionListener,
            host: [0_u8; 16],
        }
    }

    /// Returns the address family.
    #[must_use]
    pub const fn family(self) -> AddressFamily {
        self.family
    }

    /// Returns the per-host key (IPv4 /32, IPv6 /64) used by connection
    /// count limits.
    #[must_use]
    pub const fn host_key(self) -> Self {
        self
    }

    /// Returns the bucket prefix key (IPv4 /24, IPv6 /56) used by the
    /// new-connection and handshake buckets.
    #[must_use]
    pub const fn prefix_key(self) -> Self {
        let [a, b, c, d, e, f, g, ..] = self.host;
        let host = match self.family {
            AddressFamily::Ipv4 => [a, b, c, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            AddressFamily::Ipv6 => [a, b, c, d, e, f, g, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            AddressFamily::OnionListener => [0_u8; 16],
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
    /// The other side sent a malformed line, or more than it may.
    ProtocolError,
    /// The output queue reached its hard limit.
    SlowConsumer,
    /// The reader could not hand over a line for 30 seconds.
    ReadStall,
    /// A write stalled past its 30-second grace.
    WriteStall,
    /// A registration, handshake, open-acknowledgement, or keepalive
    /// deadline expired.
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

    /// Why a connection closes that the relay cannot serve because of this error.
    pub(crate) const fn of_failure(error: RuntimeError) -> Self {
        match error {
            RuntimeError::MemoryExhausted | RuntimeError::LimitExceeded => Self::Overload,
            RuntimeError::Cancelled => Self::Shutdown,
            _ => Self::Internal,
        }
    }
}

/// An ordered phase requested by the daemon shutdown driver.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum LifecyclePhase {
    /// Stop accepting work and reject new protocol messages.
    Quiesce,
    /// Finish every mutation accepted before quiescence.
    Drain,
    /// Wait until all output is written and the end of every session is stored.
    Flush,
    /// End the StateCore task.
    Stop,
}

/// The state owner has ended before the phase was over.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LifecycleFailure;

/// Cloneable request handle held by the shutdown driver.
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

/// Constructs the one bounded lifecycle channel for a StateCore owner.
#[must_use]
pub fn lifecycle_channel() -> (LifecycleControl, mpsc::Receiver<LifecycleRequest>) {
    let (sender, receiver) = mpsc::channel(LIFECYCLE_EVENT_CAPACITY);
    (LifecycleControl { sender }, receiver)
}

/// Maintenance ticks that StateCore coalesces when identical.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MaintenanceEvent {
    /// Another minute is over.
    Minute,
    /// Another hour is over.
    Hour,
}

/// One message on the bounded StateCore inbox.
pub enum StateCoreMessage {
    /// A connection was admitted and its sink is ready.
    Opened {
        /// The queue generation of the new connection.
        generation: ConnectionGeneration,
        /// The listener that accepted it.
        purpose: ListenerPurpose,
        /// The already-masked rate-prefix or onion key. Raw host keys never
        /// enter StateCore.
        source: SourceAddressKey,
        /// The output owner StateCore reserves against.
        sink: Arc<dyn ClientSink>,
        /// Completed only after StateCore accepts or rejects the generation.
        acknowledgement: oneshot::Sender<ConnectionOpenOutcome>,
    },
    /// One line of a client.
    Line {
        /// The queue generation the line arrived on.
        generation: ConnectionGeneration,
        /// Per-connection order assigned after the inbox accepts the line.
        sequence: u64,
        /// The parsed message; boxed to keep the inbox item small.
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
    fn source_keys_mask_to_the_spec_prefixes_and_stay_distinct_per_family() {
        let v4 = SourceAddressKey::ipv4([203, 0, 113, 77]);
        let v4_sibling = SourceAddressKey::ipv4([203, 0, 113, 78]);
        assert!(v4.host_key() != v4_sibling.host_key());
        assert!(v4.prefix_key() == v4_sibling.prefix_key());
        assert_eq!(v4.family(), AddressFamily::Ipv4);

        let v6 = SourceAddressKey::ipv6([
            0x20, 0x01, 0x0d, 0xb8, 0x00, 0x01, 0x00, 0x02, 9, 9, 9, 9, 9, 9, 9, 9,
        ]);
        let v6_same_host = SourceAddressKey::ipv6([
            0x20, 0x01, 0x0d, 0xb8, 0x00, 0x01, 0x00, 0x02, 1, 1, 1, 1, 1, 1, 1, 1,
        ]);
        let v6_sibling = SourceAddressKey::ipv6([
            0x20, 0x01, 0x0d, 0xb8, 0x00, 0x01, 0x00, 0x03, 0, 0, 0, 0, 0, 0, 0, 0,
        ]);
        assert!(v6.host_key() == v6_same_host.host_key());
        assert!(v6.host_key() != v6_sibling.host_key());
        assert!(v6.prefix_key() == v6_sibling.prefix_key());

        let onion = SourceAddressKey::onion_listener();
        assert!(onion.prefix_key() == onion);
        assert_eq!(onion.family(), AddressFamily::OnionListener);
        assert!(onion != SourceAddressKey::ipv4([0, 0, 0, 0]));
    }
}
