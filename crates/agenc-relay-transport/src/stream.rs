//! A TLS connection over any stream of bytes, for both sides.

use std::error::Error;
use std::fmt;
use std::future::poll_fn;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};
use std::time::Duration;

use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{
    CertificateError, ClientConfig, ClientConnection, Connection, ServerConfig, ServerConnection,
};
#[cfg(not(target_family = "wasm"))]
use tokio::io::AsyncWriteExt as _;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::TLS_PLAINTEXT_BUFFER_LIMIT_BYTES;

/// How long the other side has to hear that a connection ends.
pub const CLOSE_NOTIFY_GRACE: Duration = Duration::from_secs(1);

/// What is wrong with the certificate of the other side.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CertificateFault {
    /// It has another key than the one by which the other side is known.
    OtherKey,
    /// It is for another name.
    OtherName,
    /// It has expired.
    Expired,
    /// It is not valid yet.
    NotYetValid,
    /// No authority that this side trusts has issued it.
    UnknownIssuer,
    /// It is damaged, withdrawn, or meant for something else.
    Unusable,
}

impl CertificateFault {
    const fn of(error: &CertificateError) -> Self {
        match error {
            // This is what is said of any other key.
            CertificateError::ApplicationVerificationFailure => Self::OtherKey,
            CertificateError::NotValidForName | CertificateError::NotValidForNameContext { .. } => {
                Self::OtherName
            }
            CertificateError::Expired | CertificateError::ExpiredContext { .. } => Self::Expired,
            CertificateError::NotValidYet | CertificateError::NotValidYetContext { .. } => {
                Self::NotYetValid
            }
            CertificateError::UnknownIssuer => Self::UnknownIssuer,
            _ => Self::Unusable,
        }
    }
}

impl fmt::Display for CertificateFault {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::OtherKey => "the certificate has another key than expected",
            Self::OtherName => "the certificate is for another name",
            Self::Expired => "the certificate has expired",
            Self::NotYetValid => "the certificate is not valid yet",
            Self::UnknownIssuer => "no trusted authority has issued the certificate",
            Self::Unusable => "the certificate is of no use",
        })
    }
}

/// Why there is no TLS connection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TlsHandshakeError {
    /// The stream below has failed.
    Io,
    /// The other side has not proved who it is.
    Certificate(CertificateFault),
    /// The other side has refused, or does not speak TLS as relays do.
    Protocol,
    /// The other side has gone before the end of the handshake.
    PeerClosed,
    /// The other side has not said which protocol it wants to speak.
    AlpnMissing,
    /// The other side wants to speak another protocol.
    AlpnMismatch,
}

impl TlsHandshakeError {
    /// Reads why rustls has refused the other side.
    fn of(error: &io::Error) -> Self {
        let error = error.get_ref().and_then(|error| error.downcast_ref());
        match error {
            Some(rustls::Error::InvalidCertificate(error)) => {
                Self::Certificate(CertificateFault::of(error))
            }
            Some(rustls::Error::NoApplicationProtocol) => Self::AlpnMismatch,
            _ => Self::Protocol,
        }
    }
}

impl fmt::Display for TlsHandshakeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Certificate(fault) => return fault.fmt(formatter),
            Self::Io => "the connection failed during the TLS handshake",
            Self::Protocol => "the TLS handshake was refused",
            Self::PeerClosed => "the other side closed the connection during the TLS handshake",
            Self::AlpnMissing => "the other side does not say which protocol it speaks",
            Self::AlpnMismatch => "the other side speaks another protocol",
        })
    }
}

impl Error for TlsHandshakeError {}

/// A TLS connection whose handshake is over.
///
/// To read is also to write what TLS itself has to say, so the two halves of a split stream belong
/// into the same task: the stream below wakes only the last task that waited to write.
pub struct TlsStream<S> {
    inner: S,
    connection: Connection,
}

/// Lets rustls, which cannot wait, use a stream. `WouldBlock` says that it has to be called again.
struct Waiting<'a, 'b, S> {
    inner: Pin<&'a mut S>,
    context: &'a mut Context<'b>,
}

impl<S: AsyncRead + Unpin> io::Read for Waiting<'_, '_, S> {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        let mut buffer = ReadBuf::new(bytes);
        match self.inner.as_mut().poll_read(self.context, &mut buffer) {
            Poll::Ready(Ok(())) => Ok(buffer.filled().len()),
            Poll::Ready(Err(error)) => Err(error),
            Poll::Pending => Err(io::ErrorKind::WouldBlock.into()),
        }
    }
}

impl<S: AsyncWrite + Unpin> io::Write for Waiting<'_, '_, S> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        match self.inner.as_mut().poll_write(self.context, bytes) {
            Poll::Ready(result) => result,
            Poll::Pending => Err(io::ErrorKind::WouldBlock.into()),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self.inner.as_mut().poll_flush(self.context) {
            Poll::Ready(result) => result,
            Poll::Pending => Err(io::ErrorKind::WouldBlock.into()),
        }
    }
}

fn is_would_block(error: &io::Error) -> bool {
    error.kind() == io::ErrorKind::WouldBlock
}

impl<S: AsyncRead + AsyncWrite + Unpin> TlsStream<S> {
    /// Completes the handshake of a client with a server that has to speak this protocol.
    pub async fn connect(
        inner: S,
        config: Arc<ClientConfig>,
        server_name: ServerName<'static>,
        alpn: &[u8],
    ) -> Result<Self, TlsHandshakeError> {
        let connection =
            ClientConnection::new(config, server_name).map_err(|_| TlsHandshakeError::Protocol)?;
        Self::handshake(inner, connection.into(), alpn).await
    }

    /// Completes the handshake of a server with a client that has to speak this protocol.
    pub async fn accept(
        inner: S,
        config: Arc<ServerConfig>,
        alpn: &[u8],
    ) -> Result<Self, TlsHandshakeError> {
        let connection = ServerConnection::new(config).map_err(|_| TlsHandshakeError::Protocol)?;
        Self::handshake(inner, connection.into(), alpn).await
    }

    async fn handshake(
        inner: S,
        mut connection: Connection,
        alpn: &[u8],
    ) -> Result<Self, TlsHandshakeError> {
        connection.set_buffer_limit(Some(TLS_PLAINTEXT_BUFFER_LIMIT_BYTES));
        let mut stream = Self { inner, connection };
        poll_fn(|context| stream.poll_handshake(context)).await?;
        let fault = match stream.connection.alpn_protocol() {
            Some(agreed) if agreed == alpn => return Ok(stream),
            Some(_) => TlsHandshakeError::AlpnMismatch,
            None => TlsHandshakeError::AlpnMissing,
        };
        stream.farewell().await;
        Err(fault)
    }

    /// Tells the other side that the connection ends, and gives it [`CLOSE_NOTIFY_GRACE`] to hear
    /// that.
    #[cfg(not(target_family = "wasm"))]
    async fn farewell(&mut self) {
        let _ = tokio::time::timeout(CLOSE_NOTIFY_GRACE, self.shutdown()).await;
    }

    /// Tells the other side that the connection ends, as far as the stream below takes that at
    /// once: a page has no clock of Tokio to wait by.
    #[cfg(target_family = "wasm")]
    async fn farewell(&mut self) {
        poll_fn(|context| Poll::Ready(Pin::new(&mut *self).poll_shutdown(context).is_ready()))
            .await;
    }

    /// The certificates of the other side, its own first.
    #[must_use]
    pub fn peer_certificates(&self) -> Option<&[CertificateDer<'static>]> {
        self.connection.peer_certificates()
    }

    /// Derives a secret that only the two ends of this connection have.
    pub fn export_keying_material(
        &self,
        output: &mut [u8; 32],
        label: &[u8],
        context: &[u8],
    ) -> Result<(), rustls::Error> {
        self.connection
            .export_keying_material(output, label, Some(context))
            .map(|_| ())
    }

    fn poll_handshake(&mut self, context: &mut Context<'_>) -> Poll<Result<(), TlsHandshakeError>> {
        loop {
            ready!(self.poll_write_tls(context)).map_err(|_| TlsHandshakeError::Io)?;
            if !self.connection.is_handshaking() {
                return Poll::Ready(Ok(()));
            }
            match ready!(self.poll_read_tls(context)) {
                Ok(0) => return Poll::Ready(Err(TlsHandshakeError::PeerClosed)),
                Ok(_) => {}
                Err(error) if error.kind() == io::ErrorKind::InvalidData => {
                    // The other side is told why.
                    let _ = self.poll_write_tls(context);
                    return Poll::Ready(Err(TlsHandshakeError::of(&error)));
                }
                Err(_) => return Poll::Ready(Err(TlsHandshakeError::Io)),
            }
        }
    }

    /// Writes all TLS records that wait.
    fn poll_write_tls(&mut self, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.connection.wants_write() {
            let mut below = Waiting {
                inner: Pin::new(&mut self.inner),
                context,
            };
            match self.connection.write_tls(&mut below) {
                Ok(0) => return Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
                Ok(_) => {}
                Err(error) if is_would_block(&error) => return Poll::Pending,
                Err(error) => return Poll::Ready(Err(error)),
            }
        }
        Poll::Ready(Ok(()))
    }

    /// Reads some TLS records. If rustls refuses them, the error is `InvalidData` and has the
    /// reason.
    fn poll_read_tls(&mut self, context: &mut Context<'_>) -> Poll<io::Result<usize>> {
        let mut below = Waiting {
            inner: Pin::new(&mut self.inner),
            context,
        };
        let read = match self.connection.read_tls(&mut below) {
            Ok(read) => read,
            Err(error) if is_would_block(&error) => return Poll::Pending,
            Err(error) => return Poll::Ready(Err(error)),
        };
        if let Err(error) = self.connection.process_new_packets() {
            return Poll::Ready(Err(io::Error::new(io::ErrorKind::InvalidData, error)));
        }
        Poll::Ready(Ok(read))
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for TlsStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            // What TLS has to say, such as an answer to new keys. If it cannot be written now, the
            // next call tries again.
            let _ = this.poll_write_tls(context);
            match io::Read::read(&mut this.connection.reader(), buffer.initialize_unfilled()) {
                Ok(read) => {
                    buffer.advance(read);
                    return Poll::Ready(Ok(()));
                }
                Err(error) if is_would_block(&error) => {}
                Err(error) => return Poll::Ready(Err(error)),
            }
            // At the end the reader knows whether the other side has said goodbye.
            ready!(this.poll_read_tls(context))?;
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for TlsStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        loop {
            let accepted = io::Write::write(&mut this.connection.writer(), bytes)?;
            if accepted > 0 || bytes.is_empty() {
                let _ = this.poll_write_tls(context);
                return Poll::Ready(Ok(accepted));
            }
            // As much waits already as may wait.
            ready!(this.poll_write_tls(context))?;
        }
    }

    fn poll_flush(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_write_tls(context))?;
        Pin::new(&mut this.inner).poll_flush(context)
    }

    fn poll_shutdown(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.connection.send_close_notify();
        ready!(this.poll_write_tls(context))?;
        Pin::new(&mut this.inner).poll_shutdown(context)
    }
}

#[cfg(test)]
mod tests {
    use rustls::PeerIncompatible;

    use super::*;

    #[test]
    fn the_reason_against_a_certificate_is_told() {
        use CertificateFault::{
            Expired, NotYetValid, OtherKey, OtherName, UnknownIssuer, Unusable,
        };
        let refused = |error: rustls::Error| TlsHandshakeError::of(&io::Error::other(error));
        for (error, fault) in [
            (CertificateError::ApplicationVerificationFailure, OtherKey),
            (CertificateError::NotValidForName, OtherName),
            (CertificateError::Expired, Expired),
            (CertificateError::NotValidYet, NotYetValid),
            (CertificateError::UnknownIssuer, UnknownIssuer),
            (CertificateError::BadEncoding, Unusable),
            (CertificateError::Revoked, Unusable),
        ] {
            assert_eq!(refused(error.into()), TlsHandshakeError::Certificate(fault));
        }
        let other = PeerIncompatible::NoKxGroupsInCommon.into();
        assert_eq!(refused(other), TlsHandshakeError::Protocol);
    }
}
