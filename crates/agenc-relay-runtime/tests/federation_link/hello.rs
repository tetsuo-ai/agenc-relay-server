//! The first frames on a connection between two relays, by which each makes sure of the other.

use agenc_relay_federation_wire::{
    FEDERATION_EXPORTER_LABEL, FederationFrame, HelloRejection, exporter_context,
};
use agenc_relay_runtime::federation::LocalIdentity;
use agenc_relay_runtime::federation::hello::{
    HELLO_DEADLINE, HelloFailure, HelloOutcome, build_hello, exchange_hello,
};
use agenc_relay_runtime::federation::link::{FrameReader, write_line};
use agenc_relay_runtime::tls::{ACCEPT_TO_TLS_DEADLINE, TlsHandshakeError, TlsStream};
use agenc_relay_transport::{
    ClientTlsStream, FEDERATION_ALPN, ServerTrust, client_config, server_config,
};
use agenc_relay_types::{EventId, FederationRole, RecoveryEpoch};
use rustls::pki_types::ServerName;
use tokio::io::duplex;
use tokio::time::Instant;

use crate::support::{
    COORDINATOR, COORDINATOR_INCARNATION, COORDINATOR_NAME, COORDINATOR_SEED, Counter, EDGE,
    EDGE_INCARNATION, EDGE_NAME, EDGE_SEED, EPOCH, NETWORK, TestResult, configured_coordinator,
    configured_edge, coordinator, edge, edge_with, tls_identity,
};

const PIPE_BYTES: usize = 1 << 16;
/// Names the TLS connection in the tests that have none.
const EXPORTER: [u8; 32] = [7; 32];
const EDGE_NONCE: [u8; 32] = [9; 32];
/// The first number of the coordinator, which it expects back from the edge.
const COORDINATOR_NONCE: [u8; 32] = [1; 32];

/// Completes the handshake between the coordinator and a relay with this TLS key.
async fn connect(
    seed: u8,
) -> TestResult<(
    Result<TlsStream<tokio::io::DuplexStream>, TlsHandshakeError>,
    ClientTlsStream<tokio::io::DuplexStream>,
)> {
    let known = vec![*configured_edge()?.tls_spki_sha256()];
    let server = server_config(
        tls_identity(COORDINATOR_SEED)?,
        FEDERATION_ALPN,
        Some(known),
    )?;
    let trust = ServerTrust::Key(*configured_coordinator()?.tls_spki_sha256());
    let client = client_config(trust, FEDERATION_ALPN, Some(tls_identity(seed)?))?;
    let name = ServerName::try_from(COORDINATOR_NAME)?;
    let (local, remote) = duplex(PIPE_BYTES);
    let (server, client) = tokio::join!(
        TlsStream::handshake(local, server, FEDERATION_ALPN, ACCEPT_TO_TLS_DEADLINE),
        ClientTlsStream::handshake(remote, client, name, FEDERATION_ALPN),
    );
    Ok((server, client?))
}

#[tokio::test]
async fn two_relays_that_know_each_other_agree_on_who_they_are() -> TestResult {
    let (server, client) = connect(EDGE_SEED).await?;
    let server = server?;
    let context = exporter_context(&NETWORK, &COORDINATOR, &EDGE);
    let (mut ours, mut theirs) = ([0; 32], [0; 32]);
    server.export_keying_material(&mut ours, FEDERATION_EXPORTER_LABEL, &context)?;
    client.export_keying_material(&mut theirs, FEDERATION_EXPORTER_LABEL, &context)?;

    let (coordinator, edge) = (coordinator()?, edge()?);
    let (known_edge, known_coordinator) = (configured_edge()?, configured_coordinator()?);
    let mut to_edge = FrameReader::new(server, EDGE_NAME)?;
    let mut to_coordinator = FrameReader::new(client, COORDINATOR_NAME)?;
    let (mut one, mut other) = (Counter(0), Counter(100));
    let (at_coordinator, at_edge) = tokio::join!(
        exchange_hello(&mut to_edge, &coordinator, &known_edge, ours, &mut one),
        exchange_hello(
            &mut to_coordinator,
            &edge,
            &known_coordinator,
            theirs,
            &mut other
        ),
    );
    let at_coordinator = at_coordinator.map_err(HelloFailure::label)?;
    let at_edge = at_edge.map_err(HelloFailure::label)?;
    assert_eq!(at_coordinator.peer_incarnation, EDGE_INCARNATION);
    assert_eq!(at_edge.peer_incarnation, COORDINATOR_INCARNATION);
    for outcome in [at_coordinator, at_edge] {
        assert_eq!(outcome.peer_recovery_epoch, EPOCH);
    }
    Ok(())
}

#[tokio::test]
async fn a_relay_with_an_unknown_tls_key_does_not_get_as_far_as_a_hello() -> TestResult {
    let (server, _client) = connect(EDGE_SEED + 1).await?;
    assert_eq!(server.err(), Some(TlsHandshakeError::Protocol));
    Ok(())
}

fn hello_from(sender: &LocalIdentity, exporter: [u8; 32]) -> TestResult<FederationFrame> {
    let hello = build_hello(sender, &configured_coordinator()?, exporter, EDGE_NONCE)
        .map_err(HelloFailure::label)?;
    Ok(FederationFrame::Hello {
        peer_server_id: COORDINATOR,
        hello,
    })
}

const fn ready(hello_nonce: [u8; 32]) -> FederationFrame {
    FederationFrame::Ready {
        peer_server_id: COORDINATOR,
        hello_nonce,
    }
}

/// How the coordinator takes a relay that sends these frames and then waits.
async fn answer_to(frames: Vec<FederationFrame>) -> TestResult<Result<HelloOutcome, HelloFailure>> {
    let (local, mut remote) = duplex(PIPE_BYTES);
    for frame in frames {
        write_line(&mut remote, &frame.render(EDGE_NAME)?)
            .await
            .map_err(|_| "the pipe is closed")?;
    }
    let mut reader = FrameReader::new(local, EDGE_NAME)?;
    let (coordinator, edge) = (coordinator()?, configured_edge()?);
    let mut numbers = Counter(0);
    let exchange = exchange_hello(&mut reader, &coordinator, &edge, EXPORTER, &mut numbers);
    Ok(exchange.await)
}

async fn refusal_of(frames: Vec<FederationFrame>) -> TestResult<HelloFailure> {
    let answer = answer_to(frames).await?;
    Ok(answer.err().ok_or("the coordinator accepted the relay")?)
}

#[tokio::test]
async fn a_hello_that_the_edge_did_not_sign_is_refused() -> TestResult {
    let impostor = edge_with(FederationRole::Edge, EPOCH, EDGE_SEED + 1)?;
    let mut forged = hello_from(&edge()?, EXPORTER)?;
    if let FederationFrame::Hello { hello, .. } = &mut forged {
        hello.tbs.recovery_epoch = RecoveryEpoch::from_bytes([6; 16]);
    }
    for hello in [hello_from(&impostor, EXPORTER)?, forged] {
        assert_eq!(refusal_of(vec![hello]).await?, HelloFailure::Signature);
    }
    Ok(())
}

#[tokio::test]
async fn a_hello_that_does_not_fit_the_connection_or_the_configuration_is_refused() -> TestResult {
    let another_role = edge_with(FederationRole::Coordinator, EPOCH, EDGE_SEED)?;
    for (hello, reason) in [
        (hello_from(&edge()?, [8; 32])?, HelloRejection::Exporter),
        (hello_from(&another_role, EXPORTER)?, HelloRejection::Role),
    ] {
        assert_eq!(refusal_of(vec![hello]).await?, HelloFailure::Tuple(reason));
    }
    Ok(())
}

#[tokio::test]
async fn a_greeting_for_another_relay_is_refused() -> TestResult {
    let mut hello = hello_from(&edge()?, EXPORTER)?;
    if let FederationFrame::Hello { peer_server_id, .. } = &mut hello {
        *peer_server_id = EDGE;
    }
    let answer = FederationFrame::Ready {
        peer_server_id: EDGE,
        hello_nonce: COORDINATOR_NONCE,
    };
    for frames in [vec![hello], vec![hello_from(&edge()?, EXPORTER)?, answer]] {
        assert_eq!(refusal_of(frames).await?, HelloFailure::WrongAddressee);
    }
    Ok(())
}

#[tokio::test]
async fn nothing_but_one_hello_and_the_right_number_leads_to_a_link() -> TestResult {
    let hello = || hello_from(&edge()?, EXPORTER);
    let acknowledgement = FederationFrame::Ack {
        coordinator_server_id: COORDINATOR,
        delivery_sequence: 1,
        event_id: EventId::from_bytes([1; 16]),
    };
    for (frames, reason) in [
        (vec![acknowledgement], HelloFailure::UnexpectedFrame),
        (
            vec![ready(COORDINATOR_NONCE)],
            HelloFailure::UnexpectedFrame,
        ),
        (vec![hello()?, hello()?], HelloFailure::UnexpectedFrame),
        (vec![hello()?, ready([0; 32])], HelloFailure::NonceMismatch),
    ] {
        assert_eq!(refusal_of(frames).await?, reason);
    }
    let accepted = answer_to(vec![hello()?, ready(COORDINATOR_NONCE)]).await?;
    assert_eq!(
        accepted.map(|outcome| outcome.peer_incarnation),
        Ok(EDGE_INCARNATION)
    );
    Ok(())
}

/// It is known by its keys, so nobody has to be told of the restore.
#[tokio::test]
async fn a_relay_that_was_restored_is_known_by_its_keys() -> TestResult {
    let epoch = RecoveryEpoch::from_bytes([6; 16]);
    let restored = edge_with(FederationRole::Edge, epoch, EDGE_SEED)?;
    let frames = vec![hello_from(&restored, EXPORTER)?, ready(COORDINATOR_NONCE)];
    let outcome = answer_to(frames).await?.map_err(HelloFailure::label)?;
    assert_eq!(outcome.peer_recovery_epoch, epoch);
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn a_relay_that_stops_half_way_is_given_up() -> TestResult {
    for frames in [vec![], vec![hello_from(&edge()?, EXPORTER)?]] {
        let started = Instant::now();
        assert_eq!(refusal_of(frames).await?, HelloFailure::Timeout);
        assert_eq!(started.elapsed(), HELLO_DEADLINE);
    }
    Ok(())
}
