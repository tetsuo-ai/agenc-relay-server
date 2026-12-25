#![forbid(unsafe_code)]

//! The relay's end of a TLS connection: how a handshake ends, how a stream ends, and what happens
//! when the peer does not read.

use std::error::Error;
use std::io::{self, Read as _, Write as _};
use std::os::unix::net::UnixStream;
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::Duration;

use agenc_relay_runtime::tls::{ACCEPT_TO_TLS_DEADLINE, TlsHandshakeError, TlsStream};
use agenc_relay_transport::{
    ADMIN_ALPN, CLIENT_ALPN, ClientTlsStream, ServerTrust, TLS_PLAINTEXT_BUFFER_LIMIT_BYTES,
    TlsHandshakeError as ClientHandshakeError, TlsIdentity, client_config, server_config,
};
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, NamedGroup, ServerConfig, StreamOwned};
use tokio::io::{
    AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _, DuplexStream, duplex,
};
use tokio::time::Instant;

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

const PIPE_BYTES: usize = 4_096;

fn identity() -> TestResult<TlsIdentity> {
    Ok(TlsIdentity::self_signed(&[31; 32])?)
}

fn relay(alpn: &[u8]) -> TestResult<Arc<ServerConfig>> {
    Ok(server_config(identity()?, alpn, None)?)
}

fn client(alpn: &[u8]) -> TestResult<Arc<ClientConfig>> {
    let trust = ServerTrust::Key(*identity()?.key_sha256());
    Ok(client_config(trust, alpn, None)?)
}

fn name() -> TestResult<ServerName<'static>> {
    Ok(ServerName::try_from("relay.example")?)
}

/// A client in its own thread, which sends its line and then reads to the end of the stream.
/// It fails unless the relay ends the stream properly.
fn blocking_client(
    config: Arc<ClientConfig>,
    line: &'static [u8],
) -> TestResult<(tokio::net::UnixStream, JoinHandle<io::Result<Vec<u8>>>)> {
    let (local, remote) = UnixStream::pair()?;
    let connection = ClientConnection::new(config, name()?)?;
    let client = thread::spawn(move || {
        let mut stream = StreamOwned::new(connection, remote);
        stream.write_all(line)?;
        let mut answer = Vec::new();
        stream.read_to_end(&mut answer)?;
        Ok(answer)
    });
    local.set_nonblocking(true)?;
    Ok((tokio::net::UnixStream::from_std(local)?, client))
}

fn finished<T>(client: JoinHandle<T>) -> TestResult<T> {
    client.join().map_err(|_| "the client panicked".into())
}

/// Both ends of a connection over a pipe that holds [`PIPE_BYTES`] in each direction.
async fn connected() -> TestResult<(TlsStream<DuplexStream>, ClientTlsStream<DuplexStream>)> {
    let (local, remote) = duplex(PIPE_BYTES);
    let (relay, client) = tokio::join!(
        TlsStream::handshake(
            local,
            relay(CLIENT_ALPN)?,
            CLIENT_ALPN,
            ACCEPT_TO_TLS_DEADLINE
        ),
        ClientTlsStream::handshake(remote, client(CLIENT_ALPN)?, name()?, CLIENT_ALPN),
    );
    Ok((relay?, client?))
}

#[tokio::test]
async fn both_ends_exchange_lines_and_derive_the_same_secret() -> TestResult {
    let (mut relay, mut client) = connected().await?;
    assert_eq!(relay.negotiated_group(), Some(NamedGroup::X25519MLKEM768));
    assert_eq!(relay.alpn(), Some(CLIENT_ALPN));
    assert!(relay.peer_certificates().is_none());

    let mut line = [0; 9];
    client.write_all(b"PING :x\r\n").await?;
    relay.read_exact(&mut line).await?;
    assert_eq!(&line, b"PING :x\r\n");
    relay.write_all(b"PONG :x\r\n").await?;
    client.read_exact(&mut line).await?;
    assert_eq!(&line, b"PONG :x\r\n");

    let (mut ours, mut theirs, mut other) = ([0; 32], [0; 32], [0; 32]);
    relay.export_keying_material(&mut ours, b"EXPORTER-one", b"context")?;
    client.export_keying_material(&mut theirs, b"EXPORTER-one", b"context")?;
    relay.export_keying_material(&mut other, b"EXPORTER-one", b"another")?;
    assert_eq!(ours, theirs);
    assert_ne!(ours, other);
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn a_peer_that_does_not_finish_the_handshake_is_given_up_at_the_deadline() -> TestResult {
    // The beginning of a TLS record that never becomes complete.
    let record = [[0x16, 0x03, 0x01, 0x20, 0x00].as_slice(), &[0; 256]].concat();
    for sent in [&[][..], &record] {
        let (local, mut remote) = duplex(PIPE_BYTES);
        let started = Instant::now();
        let slow_peer = async {
            for byte in sent {
                tokio::time::sleep(Duration::from_secs(1)).await;
                if remote.write_all(&[*byte]).await.is_err() {
                    break;
                }
            }
            std::future::pending::<()>().await;
        };
        let handshake = TlsStream::handshake(
            local,
            relay(CLIENT_ALPN)?,
            CLIENT_ALPN,
            ACCEPT_TO_TLS_DEADLINE,
        );
        let outcome = tokio::select! {
            outcome = handshake => outcome.err(),
            () = slow_peer => None,
        };
        assert_eq!(outcome, Some(TlsHandshakeError::Timeout));
        assert_eq!(
            started.elapsed().as_secs(),
            ACCEPT_TO_TLS_DEADLINE.as_secs()
        );
    }
    Ok(())
}

#[tokio::test]
async fn a_peer_that_leaves_or_does_not_speak_tls_is_refused() -> TestResult {
    let header = &b"PROXY TCP4 192.0.2.1 192.0.2.2 1000 6697\r\n"[..];
    for (sent, expected) in [
        (&b""[..], TlsHandshakeError::PeerClosed),
        (header, TlsHandshakeError::Protocol),
    ] {
        let (local, mut remote) = duplex(PIPE_BYTES);
        remote.write_all(sent).await?;
        remote.shutdown().await?;
        let handshake = TlsStream::handshake(
            local,
            relay(CLIENT_ALPN)?,
            CLIENT_ALPN,
            ACCEPT_TO_TLS_DEADLINE,
        );
        assert_eq!(handshake.await.err(), Some(expected));
    }
    Ok(())
}

#[tokio::test]
async fn a_client_that_names_another_protocol_does_not_get_through_the_handshake() -> TestResult {
    let (local, remote) = duplex(PIPE_BYTES);
    let (relay, client) = tokio::join!(
        TlsStream::handshake(
            local,
            relay(CLIENT_ALPN)?,
            CLIENT_ALPN,
            ACCEPT_TO_TLS_DEADLINE
        ),
        ClientTlsStream::handshake(remote, client(b"another/1")?, name()?, b"another/1"),
    );
    assert_eq!(relay.err(), Some(TlsHandshakeError::AlpnMismatch));
    assert_eq!(client.err(), Some(ClientHandshakeError::Protocol));
    Ok(())
}

/// TLS completes in both cases, so it is the relay that has to look.
#[tokio::test]
async fn a_connection_without_the_right_protocol_is_ended_after_the_handshake() -> TestResult {
    let mut without = ClientConfig::clone(&*client(CLIENT_ALPN)?);
    without.alpn_protocols.clear();
    for (config, offered, expected) in [
        (
            Arc::new(without),
            CLIENT_ALPN,
            TlsHandshakeError::AlpnMissing,
        ),
        (
            client(ADMIN_ALPN)?,
            ADMIN_ALPN,
            TlsHandshakeError::AlpnMismatch,
        ),
    ] {
        let (socket, client) = blocking_client(config, b"")?;
        let handshake =
            TlsStream::handshake(socket, relay(offered)?, CLIENT_ALPN, ACCEPT_TO_TLS_DEADLINE);
        assert_eq!(handshake.await.err(), Some(expected));
        assert_eq!(finished(client)??, b"", "the client sees a proper end");
    }
    Ok(())
}

#[tokio::test]
async fn a_client_can_tell_a_proper_end_from_a_lost_connection() -> TestResult {
    for is_proper in [true, false] {
        let (socket, client) = blocking_client(client(CLIENT_ALPN)?, b"PING :x\r\n")?;
        let mut stream = TlsStream::handshake(
            socket,
            relay(CLIENT_ALPN)?,
            CLIENT_ALPN,
            ACCEPT_TO_TLS_DEADLINE,
        )
        .await?;
        let mut line = [0; 9];
        stream.read_exact(&mut line).await?;
        stream.write_all(b"PONG :x\r\n").await?;
        if is_proper {
            stream.shutdown().await?;
        }
        drop(stream);
        let outcome = finished(client)?;
        if is_proper {
            assert_eq!(outcome?, b"PONG :x\r\n");
        } else {
            assert_eq!(
                outcome.err().map(|error| error.kind()),
                Some(io::ErrorKind::UnexpectedEof)
            );
        }
    }
    Ok(())
}

/// Says something and ends the connection. The result is what the other end reads.
async fn last_words<W, R>(mut one: W, mut other: R, is_proper: bool) -> TestResult<io::Result<()>>
where
    W: AsyncWrite + Unpin,
    R: AsyncRead + Unpin,
{
    one.write_all(b"PING :x\r\n").await?;
    one.flush().await?;
    if is_proper {
        one.shutdown().await?;
    }
    drop(one);
    let mut read = Vec::new();
    let end = other.read_to_end(&mut read).await;
    assert_eq!(read, b"PING :x\r\n");
    Ok(end.map(|_| ()))
}

/// The TLS of the relay itself, as links between relays and operators have it at both ends.
#[tokio::test]
async fn both_ends_can_tell_a_proper_end_from_a_lost_connection() -> TestResult {
    for is_proper in [true, false] {
        let (relay, client) = connected().await?;
        let read_by_client = last_words(relay, client, is_proper).await?;
        let (relay, client) = connected().await?;
        let read_by_relay = last_words(client, relay, is_proper).await?;
        for end in [read_by_client, read_by_relay] {
            let failure = end.err().map(|error| error.kind());
            assert_eq!(
                failure,
                (!is_proper).then_some(io::ErrorKind::UnexpectedEof)
            );
        }
    }
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn a_client_that_does_not_read_holds_the_relay_back_and_loses_nothing() -> TestResult {
    let (mut relay, mut client) = connected().await?;
    let block: Vec<u8> = (0..=u8::MAX).collect();
    let mut sent = Vec::new();
    while let Ok(written) = tokio::time::timeout(Duration::from_secs(1), relay.write(&block)).await
    {
        sent.extend_from_slice(&block[..written?]);
    }
    assert!(!sent.is_empty());
    assert!(
        sent.len() <= TLS_PLAINTEXT_BUFFER_LIMIT_BYTES + PIPE_BYTES,
        "{} bytes are waiting for a client that does not read",
        sent.len()
    );

    let mut received = vec![0; sent.len()];
    let (flushed, read) = tokio::join!(relay.flush(), client.read_exact(&mut received));
    flushed?;
    read?;
    assert!(received == sent, "the client reads what the relay wrote");
    assert_eq!(relay.write(&block).await?, block.len());
    Ok(())
}
