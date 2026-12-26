//! The way through Tor: what a program and Tor say to each other before a connection. Tor speaks
//! SOCKS5 (RFC 1928, RFC 1929).
//!
//! Every connection has a user name and a password that no other one has. Tor sends connections
//! with different ones on different ways, so nobody at the far end can see that they belong
//! together.

use std::io;

use agenc_relay_types::EntropySource;
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use zeroize::Zeroizing;

const VERSION: u8 = 5;
/// The program has a user name and a password.
const LOGIN: u8 = 2;
const LOGIN_VERSION: u8 = 1;
/// The length of the user name and of the password.
const SECRET_BYTES: u8 = 32;
const CONNECT: u8 = 1;
const IPV4: u8 = 1;
const NAME: u8 = 3;
const IPV6: u8 = 4;
const PORT_BYTES: usize = 2;

/// Something that carries a connection: a socket, or a way through Tor.
pub trait Carrier: AsyncRead + AsyncWrite + Send + Unpin {}

impl<T: AsyncRead + AsyncWrite + Send + Unpin> Carrier for T {}

/// Why there is no way through Tor.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TorError {
    /// There is no randomness for a user name and a password.
    NoEntropy,
    /// The connection to Tor has broken off.
    Io,
    /// The program at the other end is not Tor.
    NotTor,
    /// Tor cannot reach the host.
    Unreachable,
}

impl From<io::Error> for TorError {
    fn from(_: io::Error) -> Self {
        Self::Io
    }
}

/// Asks Tor, which is at the other end of the stream, for a connection to a host. Tor looks up the
/// name itself. Afterwards the stream leads to the host.
pub async fn connect_through_tor(
    stream: &mut (impl AsyncRead + AsyncWrite + Unpin),
    entropy: &mut impl EntropySource,
    host: &str,
    port: u16,
) -> Result<(), TorError> {
    let host_bytes = u8::try_from(host.len()).map_err(|_| TorError::Unreachable)?;
    let login = login(entropy)?;

    stream.write_all(&[VERSION, 1, LOGIN]).await?;
    expect(stream, [VERSION, LOGIN]).await?;
    stream.write_all(&login).await?;
    expect(stream, [LOGIN_VERSION, 0]).await?;

    let mut request = vec![VERSION, CONNECT, 0, NAME, host_bytes];
    request.extend_from_slice(host.as_bytes());
    request.extend_from_slice(&port.to_be_bytes());
    stream.write_all(&request).await?;

    let mut answer = [0; 4];
    stream.read_exact(&mut answer).await?;
    let address_bytes = match answer {
        [VERSION, 0, _, IPV4] => 4,
        [VERSION, 0, _, IPV6] => 16,
        [VERSION, 0, _, NAME] => stream.read_u8().await?,
        // Tor has numbers of its own for what can go wrong with an onion service.
        [VERSION, 1..=u8::MAX, ..] => return Err(TorError::Unreachable),
        _ => return Err(TorError::NotTor),
    };
    // The address says nothing that anybody needs. What comes after it is from the host.
    let mut address = vec![0; usize::from(address_bytes) + PORT_BYTES];
    stream.read_exact(&mut address).await?;
    Ok(())
}

/// A user name and a password, each behind its length.
fn login(entropy: &mut impl EntropySource) -> Result<Zeroizing<Vec<u8>>, TorError> {
    let mut login = Zeroizing::new(Vec::with_capacity(3 + 2 * usize::from(SECRET_BYTES)));
    login.push(LOGIN_VERSION);
    for _ in 0..2 {
        let mut secret = Zeroizing::new([0; SECRET_BYTES as usize]);
        let drawn = entropy.fill_exact(secret.as_mut_slice());
        drawn.map_err(|_| TorError::NoEntropy)?;
        login.push(SECRET_BYTES);
        login.extend_from_slice(secret.as_slice());
    }
    Ok(login)
}

/// Reads an answer that is always the same.
async fn expect(stream: &mut (impl AsyncRead + Unpin), answer: [u8; 2]) -> Result<(), TorError> {
    let mut heard = [0; 2];
    stream.read_exact(&mut heard).await?;
    if heard == answer {
        Ok(())
    } else {
        Err(TorError::NotTor)
    }
}
