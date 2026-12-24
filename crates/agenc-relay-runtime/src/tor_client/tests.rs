#![forbid(unsafe_code)]

//! The SOCKS5 exchange of an outbound federation connection against a scripted proxy.

use std::error::Error;
use std::net::SocketAddr;

use agenc_relay_testkit::ScriptedEntropy;
use tokio::net::{TcpListener, UnixListener};

use super::*;

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

const HOSTNAME: &str = "hub.example";
const PORT: u16 = 6699;
const SOCKS_SUCCESS: [u8; 10] = [5, 0, 0, 1, 127, 0, 0, 1, 26, 41];

/// The bytes a scripted proxy answers each step with.
struct Replies {
    selection: [u8; 2],
    authentication: [u8; 2],
    connect: Vec<u8>,
}

impl Replies {
    /// Accepts the isolation credentials, then answers CONNECT with `connect`.
    fn connect(connect: &[u8]) -> Self {
        Self {
            selection: [5, 2],
            authentication: [1, 0],
            connect: connect.to_vec(),
        }
    }
}

/// What the proxy read before it closed or accepted the connection.
#[derive(Debug, Default, Eq, PartialEq)]
struct Request {
    username: Vec<u8>,
    password: Vec<u8>,
    destination: Option<(String, u16)>,
}

async fn counted<S: AsyncRead + Unpin>(stream: &mut S) -> io::Result<Vec<u8>> {
    let mut length = [0_u8; 1];
    stream.read_exact(&mut length).await?;
    let mut bytes = vec![0_u8; usize::from(length[0])];
    stream.read_exact(&mut bytes).await?;
    Ok(bytes)
}

/// Runs one proxied exchange and returns the stream after its last reply.
/// A client that hangs up instead of sending the next step ends it early.
async fn serve<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    replies: Replies,
) -> TestResult<(S, Request)> {
    let mut request = Request::default();
    let mut greeting = [0_u8; 3];
    stream.read_exact(&mut greeting).await?;
    assert_eq!(greeting, [5, 1, 2], "only username/password is offered");
    stream.write_all(&replies.selection).await?;
    let mut version = [0_u8; 1];
    if stream.read(&mut version).await? == 0 {
        return Ok((stream, request));
    }
    assert_eq!(version, [1]);
    request.username = counted(&mut stream).await?;
    request.password = counted(&mut stream).await?;
    stream.write_all(&replies.authentication).await?;
    let mut header = [0_u8; 4];
    if stream.read(&mut header).await? == 0 {
        return Ok((stream, request));
    }
    assert_eq!(header, [5, 1, 0, 3], "the proxy resolves the hostname");
    let hostname = String::from_utf8(counted(&mut stream).await?)?;
    let mut port = [0_u8; 2];
    stream.read_exact(&mut port).await?;
    request.destination = Some((hostname, u16::from_be_bytes(port)));
    stream.write_all(&replies.connect).await?;
    Ok((stream, request))
}

fn entropy() -> TestResult<ScriptedEntropy> {
    Ok(ScriptedEntropy::new((0..=255).collect())?)
}

/// Connects to `port` on `HOSTNAME` through a TCP proxy that answers `replies`.
async fn exchange(
    entropy: &mut ScriptedEntropy,
    port: u16,
    replies: Replies,
) -> TestResult<(Result<ProxyStream, TorConnectError>, TcpStream, Request)> {
    let listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0))).await?;
    let proxy = SocksEndpoint::Loopback(listener.local_addr()?);
    let (connected, served) = tokio::join!(
        connect_federation_hostname(&proxy, entropy, HOSTNAME, port),
        async {
            let (stream, _source) = listener.accept().await?;
            serve(stream, replies).await
        },
    );
    let (stream, request) = served?;
    Ok((connected, stream, request))
}

#[tokio::test]
async fn the_proxy_receives_the_hostname_and_relays_the_stream_after_its_reply() -> TestResult {
    let mut entropy = entropy()?;
    for reply in [
        SOCKS_SUCCESS.to_vec(),
        [&[5, 0, 0, 4][..], &[0; 16], &[26, 41]].concat(),
        vec![5, 0, 0, 3, 3, b'a', b'b', b'c', 26, 41],
    ] {
        let (connected, mut proxied, request) =
            exchange(&mut entropy, PORT, Replies::connect(&reply)).await?;
        let mut stream = connected?;
        assert_eq!(request.destination, Some((HOSTNAME.to_owned(), PORT)));
        // The reply was read exactly: the first relayed bytes are the peer's.
        proxied.write_all(b"peer").await?;
        let mut relayed = [0_u8; 4];
        stream.read_exact(&mut relayed).await?;
        assert_eq!(&relayed, b"peer");
        stream.write_all(b"edge").await?;
        stream.shutdown().await?;
        proxied.read_exact(&mut relayed).await?;
        assert_eq!(&relayed, b"edge");
    }
    Ok(())
}

#[tokio::test]
async fn a_unix_socket_proxy_serves_the_same_exchange() -> TestResult {
    let directory = crate::test_support::TestDirectory::create()?;
    let path = directory.0.join("tor.sock");
    let listener = UnixListener::bind(&path)?;
    let proxy = SocksEndpoint::Unix(path);
    let mut entropy = entropy()?;
    let (connected, served) = tokio::join!(
        connect_federation_hostname(&proxy, &mut entropy, HOSTNAME, PORT),
        async {
            let (stream, _source) = listener.accept().await?;
            serve(stream, Replies::connect(&SOCKS_SUCCESS)).await
        },
    );
    let (mut proxied, request) = served?;
    let mut stream = connected?;
    assert_eq!(request.destination, Some((HOSTNAME.to_owned(), PORT)));
    stream.write_all(b"edge").await?;
    let mut relayed = [0_u8; 4];
    proxied.read_exact(&mut relayed).await?;
    assert_eq!(&relayed, b"edge");
    Ok(())
}

#[tokio::test]
async fn every_connection_uses_a_fresh_isolation_credential() -> TestResult {
    let mut entropy = entropy()?;
    let mut credentials = Vec::new();
    for _ in 0..3 {
        let (connected, _proxied, request) =
            exchange(&mut entropy, PORT, Replies::connect(&SOCKS_SUCCESS)).await?;
        connected?;
        assert!(!request.username.is_empty() && !request.password.is_empty());
        assert!(!credentials.contains(&request.username));
        assert!(!credentials.contains(&request.password));
        credentials.extend([request.username, request.password]);
    }
    Ok(())
}

#[tokio::test]
async fn every_refused_or_malformed_proxy_reply_ends_the_attempt() -> TestResult {
    use TorConnectError::{AuthenticationRefused, InvalidProxyReply, TargetRefused};
    let accepted = || Replies::connect(&SOCKS_SUCCESS);
    let cases = [
        (
            "a selection of another version",
            Replies {
                selection: [4, 2],
                ..accepted()
            },
            InvalidProxyReply,
        ),
        (
            "an unsupported method",
            Replies {
                selection: [5, 0],
                ..accepted()
            },
            AuthenticationRefused,
        ),
        (
            "refused credentials",
            Replies {
                authentication: [1, 1],
                ..accepted()
            },
            AuthenticationRefused,
        ),
        (
            "another authentication version",
            Replies {
                authentication: [2, 0],
                ..accepted()
            },
            InvalidProxyReply,
        ),
        (
            "a refused destination",
            Replies::connect(&[5, 5, 0, 1]),
            TargetRefused,
        ),
        (
            "a reply of another version",
            Replies::connect(&[4, 0, 0, 1, 127, 0, 0, 1, 26, 41]),
            InvalidProxyReply,
        ),
        (
            "a reserved byte set",
            Replies::connect(&[5, 0, 1, 1, 127, 0, 0, 1, 26, 41]),
            InvalidProxyReply,
        ),
        (
            "a reply code out of range",
            Replies::connect(&[5, 9, 0, 1, 127, 0, 0, 1, 26, 41]),
            InvalidProxyReply,
        ),
        (
            "an unknown address type",
            Replies::connect(&[5, 0, 0, 9, 0, 0]),
            InvalidProxyReply,
        ),
        (
            "an empty domain reply",
            Replies::connect(&[5, 0, 0, 3, 0, 0, 0]),
            InvalidProxyReply,
        ),
    ];
    let mut entropy = entropy()?;
    for (name, replies, expected) in cases {
        let (connected, _proxied, request) = exchange(&mut entropy, PORT, replies).await?;
        assert_eq!(connected.err(), Some(expected), "{name}");
        if matches!(name, "refused credentials" | "an unsupported method") {
            assert_eq!(request.destination, None, "{name}");
        }
        entropy = self::entropy()?;
    }
    Ok(())
}

#[tokio::test]
async fn a_zero_port_is_refused_before_the_destination_is_sent() -> TestResult {
    let (connected, _proxied, request) =
        exchange(&mut entropy()?, 0, Replies::connect(&SOCKS_SUCCESS)).await?;
    assert_eq!(connected.err(), Some(TorConnectError::InvalidProxyReply));
    assert_eq!(request.destination, None);
    Ok(())
}

#[tokio::test]
async fn an_unreachable_proxy_and_missing_entropy_are_reported() -> TestResult {
    let listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0))).await?;
    let proxy = SocksEndpoint::Loopback(listener.local_addr()?);
    drop(listener);
    let refused = connect_federation_hostname(&proxy, &mut entropy()?, HOSTNAME, PORT).await;
    assert_eq!(refused.err(), Some(TorConnectError::ProxyUnavailable));
    let mut empty = ScriptedEntropy::new(Vec::new())?;
    let refused = connect_federation_hostname(&proxy, &mut empty, HOSTNAME, PORT).await;
    assert_eq!(refused.err(), Some(TorConnectError::EntropyUnavailable));
    Ok(())
}
