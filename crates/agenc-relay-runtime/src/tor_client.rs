//! Outbound federation connections through the configured Tor SOCKS5 proxy,
//! each under its own stream-isolation credential.

use std::fmt;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use agenc_relay_client_support::socks::{
    ConnectReplyTail, ISOLATION_GREETING, IsolationCredentials, MAX_DOMAIN_REPLY_TAIL_BYTES,
    SocksError, check_authentication_reply, check_connect_reply, check_method_selection,
    domain_reply_tail_length, hostname_request,
};
use agenc_relay_config::SocksEndpoint;
use agenc_relay_types::EntropySource;
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _, ReadBuf};
use tokio::net::{TcpStream, UnixStream};

use crate::listener::socket::connect;

/// Why a connection through the Tor proxy could not be opened.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TorConnectError {
    /// Fresh isolation credentials could not be obtained.
    EntropyUnavailable,
    /// A small bounded allocation could not be reserved.
    ResourceUnavailable,
    /// The configured local Tor proxy could not be reached or stopped responding.
    ProxyUnavailable,
    /// The proxy returned malformed or unsupported SOCKS bytes.
    InvalidProxyReply,
    /// The proxy refused username/password stream isolation.
    AuthenticationRefused,
    /// Tor refused the requested destination.
    TargetRefused,
}

impl fmt::Display for TorConnectError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::EntropyUnavailable => "Tor isolation entropy unavailable",
            Self::ResourceUnavailable => "Tor connection resources unavailable",
            Self::ProxyUnavailable => "Tor proxy unavailable",
            Self::InvalidProxyReply => "invalid Tor proxy reply",
            Self::AuthenticationRefused => "Tor stream isolation refused",
            Self::TargetRefused => "Tor destination refused",
        })
    }
}

impl std::error::Error for TorConnectError {}

impl From<SocksError> for TorConnectError {
    fn from(error: SocksError) -> Self {
        match error {
            SocksError::EntropyUnavailable => Self::EntropyUnavailable,
            SocksError::ResourceUnavailable => Self::ResourceUnavailable,
            SocksError::InvalidReply => Self::InvalidProxyReply,
            SocksError::AuthenticationRefused => Self::AuthenticationRefused,
            SocksError::TargetRefused => Self::TargetRefused,
        }
    }
}

/// Opens one proxied stream to `hostname:port` under a fresh isolation
/// credential, for a federation link that completes its own TLS.
pub(crate) async fn connect_federation_hostname<E: EntropySource>(
    proxy: &SocksEndpoint,
    entropy: &mut E,
    hostname: &str,
    port: u16,
) -> Result<ProxyStream, TorConnectError> {
    let credentials = IsolationCredentials::draw(entropy)?;
    let mut stream = connect_proxy(proxy).await?;
    negotiate_isolation(&mut stream, &credentials).await?;
    request_hostname(&mut stream, hostname, port).await?;
    Ok(stream)
}

async fn connect_proxy(proxy: &SocksEndpoint) -> Result<ProxyStream, TorConnectError> {
    match proxy {
        SocksEndpoint::Loopback(address) => connect(*address)
            .await
            .map(ProxyStream::Tcp)
            .map_err(|_| TorConnectError::ProxyUnavailable),
        SocksEndpoint::Unix(path) => UnixStream::connect(path)
            .await
            .map(ProxyStream::Unix)
            .map_err(|_| TorConnectError::ProxyUnavailable),
    }
}

async fn negotiate_isolation(
    stream: &mut ProxyStream,
    credentials: &IsolationCredentials,
) -> Result<(), TorConnectError> {
    write_proxy(stream, &ISOLATION_GREETING).await?;
    let mut selection = [0_u8; 2];
    read_proxy(stream, &mut selection).await?;
    check_method_selection(selection)?;

    let request = credentials.authentication_request()?;
    write_proxy(stream, request.as_bytes()).await?;
    drop(request);

    let mut reply = [0_u8; 2];
    read_proxy(stream, &mut reply).await?;
    check_authentication_reply(reply)?;
    Ok(())
}

async fn request_hostname(
    stream: &mut ProxyStream,
    hostname: &str,
    port: u16,
) -> Result<(), TorConnectError> {
    let request = hostname_request(hostname, port)?;
    write_proxy(stream, &request).await?;
    read_connect_reply(stream).await
}

async fn read_connect_reply(stream: &mut ProxyStream) -> Result<(), TorConnectError> {
    let mut header = [0_u8; 4];
    read_proxy(stream, &mut header).await?;
    match check_connect_reply(header)? {
        ConnectReplyTail::Ipv4 => read_reply_tail::<6>(stream).await,
        ConnectReplyTail::Ipv6 => read_reply_tail::<18>(stream).await,
        ConnectReplyTail::Domain => read_domain_reply_tail(stream).await,
    }
}

async fn read_reply_tail<const SIZE: usize>(
    stream: &mut ProxyStream,
) -> Result<(), TorConnectError> {
    let mut tail = [0_u8; SIZE];
    read_proxy(stream, &mut tail).await
}

async fn read_domain_reply_tail(stream: &mut ProxyStream) -> Result<(), TorConnectError> {
    let mut encoded_length = [0_u8; 1];
    read_proxy(stream, &mut encoded_length).await?;
    let [encoded_length] = encoded_length;
    let tail_length = domain_reply_tail_length(encoded_length)?;
    let mut tail = [0_u8; MAX_DOMAIN_REPLY_TAIL_BYTES];
    let body = tail
        .get_mut(..tail_length)
        .ok_or(TorConnectError::InvalidProxyReply)?;
    read_proxy(stream, body).await
}

async fn write_proxy(stream: &mut ProxyStream, bytes: &[u8]) -> Result<(), TorConnectError> {
    stream
        .write_all(bytes)
        .await
        .map_err(|_| TorConnectError::ProxyUnavailable)
}

async fn read_proxy(stream: &mut ProxyStream, bytes: &mut [u8]) -> Result<(), TorConnectError> {
    stream
        .read_exact(bytes)
        .await
        .map(|_read| ())
        .map_err(|_| TorConnectError::ProxyUnavailable)
}

/// The raw stream to the local SOCKS proxy before TLS.
pub enum ProxyStream {
    /// A loopback TCP proxy.
    Tcp(TcpStream),
    /// A Unix-socket proxy.
    Unix(UnixStream),
}

impl AsyncRead for ProxyStream {
    fn poll_read(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Tcp(stream) => Pin::new(stream).poll_read(context, buffer),
            Self::Unix(stream) => Pin::new(stream).poll_read(context, buffer),
        }
    }
}

impl AsyncWrite for ProxyStream {
    fn poll_write(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Tcp(stream) => Pin::new(stream).poll_write(context, bytes),
            Self::Unix(stream) => Pin::new(stream).poll_write(context, bytes),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Tcp(stream) => Pin::new(stream).poll_flush(context),
            Self::Unix(stream) => Pin::new(stream).poll_flush(context),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Tcp(stream) => Pin::new(stream).poll_shutdown(context),
            Self::Unix(stream) => Pin::new(stream).poll_shutdown(context),
        }
    }
}

#[cfg(test)]
mod tests;
