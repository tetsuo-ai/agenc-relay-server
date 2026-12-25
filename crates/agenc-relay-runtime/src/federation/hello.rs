//! The greeting of two relays, FHELLO and FREADY.
//!
//! Both send a signed hello at once. Each checks the other's hello and
//! answers it with FREADY and the number that is in it. The first line that
//! arrives has to be the hello and the second one the answer, each within
//! five seconds.

use std::time::Duration;

use agenc_relay_crypto::{PublicKey, Signature, SignatureDomain, sign, verify};
use agenc_relay_federation_wire::{
    BASE_FEDERATION_PROFILE_SHA256, FederationFrame, FederationHello, HelloExpectation,
    HelloRejection, HelloTbs, verify_hello_tuple,
};
use agenc_relay_types::{
    EntropySource, FHELLO_TIMEOUT_SECONDS, RecoveryEpoch, ServerId, ServerIncarnation,
};
use tokio::io::{AsyncRead, AsyncWrite};

use crate::federation::link::{FrameReader, ReadFailure, write_line};
use crate::federation::{LocalIdentity, PeerIdentity};

/// The one deadline applied to each hello message.
pub const HELLO_DEADLINE: Duration = Duration::from_secs(FHELLO_TIMEOUT_SECONDS);

/// Why the hello exchange failed; every value is safe to log.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HelloFailure {
    /// A message did not arrive within five seconds.
    Timeout,
    /// The transport failed or the peer closed.
    Transport,
    /// A line violated the framing or federation grammar.
    Framing,
    /// A frame other than the expected FHELLO or FREADY arrived.
    UnexpectedFrame,
    /// The peer hello named a different peer for this receiver.
    WrongAddressee,
    /// The hello was not signed by the configured key.
    Signature,
    /// One hello tuple field disqualified the peer.
    Tuple(HelloRejection),
    /// FREADY did not have the number of our hello.
    NonceMismatch,
    /// Encoding or entropy failed locally.
    Local,
}

impl HelloFailure {
    /// The word for it in the log.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Timeout => "hello_timeout",
            Self::Transport => "hello_closed",
            Self::Framing | Self::UnexpectedFrame => "hello_unreadable",
            Self::WrongAddressee
            | Self::Tuple(HelloRejection::SenderId | HelloRejection::ExpectedPeerId) => {
                "hello_server_id"
            }
            Self::Signature => "hello_signature",
            Self::Tuple(HelloRejection::Role) => "hello_role",
            Self::Tuple(HelloRejection::Network) => "hello_network",
            Self::Tuple(HelloRejection::ProfileHash) => "hello_version",
            Self::Tuple(HelloRejection::Exporter) | Self::NonceMismatch => "hello_replayed",
            Self::Local => "internal",
        }
    }
}

impl From<ReadFailure> for HelloFailure {
    fn from(failure: ReadFailure) -> Self {
        match failure {
            ReadFailure::Io | ReadFailure::PeerClosed => Self::Transport,
            ReadFailure::Framing | ReadFailure::Frame(_) => Self::Framing,
        }
    }
}

/// What the peer's hello has said about it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HelloOutcome {
    /// The peer's incarnation.
    pub peer_incarnation: ServerIncarnation,
    /// The peer's recovery epoch.
    pub peer_recovery_epoch: RecoveryEpoch,
}

/// Builds and signs this node's hello for one connection.
pub fn build_hello(
    local: &LocalIdentity,
    peer: &PeerIdentity,
    exporter: [u8; 32],
    nonce: [u8; 32],
) -> Result<FederationHello, HelloFailure> {
    let tbs = HelloTbs {
        network_id: local.network_id(),
        sender_server_id: local.server_id(),
        expected_peer_server_id: peer.server_id(),
        server_incarnation: local.incarnation(),
        recovery_epoch: local.recovery_epoch(),
        role: local.role(),
        hello_nonce: nonce,
        profile_hash: BASE_FEDERATION_PROFILE_SHA256,
        tls_exporter: exporter,
    };
    let encoded = tbs.encode().map_err(|_| HelloFailure::Local)?;
    let key = local.signing_key();
    let signature = sign(key, SignatureDomain::FederationHello, encoded.as_slice())
        .map_err(|_| HelloFailure::Local)?;
    Ok(FederationHello {
        tbs,
        signing_key: Box::new(*key.public_key().as_bytes()),
        signature: Box::new(*signature.as_bytes()),
    })
}

/// Verifies one received peer hello against the local expectation.
pub fn verify_hello(
    hello: &FederationHello,
    local: &LocalIdentity,
    peer: &PeerIdentity,
    exporter: [u8; 32],
) -> Result<(), HelloFailure> {
    let encoded = hello.tbs.encode().map_err(|_| HelloFailure::Local)?;
    let key = PublicKey::from_slice(&*hello.signing_key).map_err(|_| HelloFailure::Signature)?;
    if key.fingerprint() != *peer.signing_key_fingerprint() {
        return Err(HelloFailure::Signature);
    }
    let signature =
        Signature::from_slice(&*hello.signature).map_err(|_| HelloFailure::Signature)?;
    verify(
        &key,
        SignatureDomain::FederationHello,
        encoded.as_slice(),
        &signature,
    )
    .map_err(|_| HelloFailure::Signature)?;
    let expectation = HelloExpectation {
        local_role: local.role(),
        network_id: local.network_id(),
        local_server_id: local.server_id(),
        peer_server_id: peer.server_id(),
        tls_exporter: exporter,
        profile_hash: BASE_FEDERATION_PROFILE_SHA256,
    };
    verify_hello_tuple(&hello.tbs, &expectation).map_err(HelloFailure::Tuple)
}

/// Greets the other relay on a connection whose TLS handshake is done, and makes sure of it.
pub async fn exchange_hello<S>(
    reader: &mut FrameReader<S>,
    local: &LocalIdentity,
    peer: &PeerIdentity,
    exporter: [u8; 32],
    entropy: &mut (dyn EntropySource + Send),
) -> Result<HelloOutcome, HelloFailure>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut nonce = [0_u8; 32];
    entropy
        .fill_exact(&mut nonce)
        .map_err(|_| HelloFailure::Local)?;
    let ours = FederationFrame::Hello {
        peer_server_id: peer.server_id(),
        hello: build_hello(local, peer, exporter, nonce)?,
    };
    send(reader, local, &ours).await?;

    let FederationFrame::Hello {
        peer_server_id,
        hello,
    } = receive(reader).await?
    else {
        return Err(HelloFailure::UnexpectedFrame);
    };
    require_addressee(local, peer_server_id)?;
    verify_hello(&hello, local, peer, exporter)?;
    let ready = FederationFrame::Ready {
        peer_server_id: peer.server_id(),
        hello_nonce: hello.tbs.hello_nonce,
    };
    send(reader, local, &ready).await?;

    let FederationFrame::Ready {
        peer_server_id,
        hello_nonce,
    } = receive(reader).await?
    else {
        return Err(HelloFailure::UnexpectedFrame);
    };
    require_addressee(local, peer_server_id)?;
    if hello_nonce != nonce {
        return Err(HelloFailure::NonceMismatch);
    }
    Ok(HelloOutcome {
        peer_incarnation: hello.tbs.server_incarnation,
        peer_recovery_epoch: hello.tbs.recovery_epoch,
    })
}

async fn send<S>(
    reader: &mut FrameReader<S>,
    local: &LocalIdentity,
    frame: &FederationFrame,
) -> Result<(), HelloFailure>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let line = frame
        .render(local.server_name())
        .map_err(|_| HelloFailure::Local)?;
    write_line(reader.stream_mut(), &line)
        .await
        .map_err(|_| HelloFailure::Transport)
}

async fn receive<S>(reader: &mut FrameReader<S>) -> Result<FederationFrame, HelloFailure>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let frame = tokio::time::timeout(HELLO_DEADLINE, reader.next_frame())
        .await
        .map_err(|_| HelloFailure::Timeout)?;
    Ok(frame?)
}

fn require_addressee(local: &LocalIdentity, addressee: ServerId) -> Result<(), HelloFailure> {
    if addressee == local.server_id() {
        Ok(())
    } else {
        Err(HelloFailure::WrongAddressee)
    }
}
