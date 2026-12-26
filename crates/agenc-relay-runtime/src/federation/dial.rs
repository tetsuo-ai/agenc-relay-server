//! How an edge connects to its coordinator, directly or through Tor, and how long it waits before
//! it tries again.

use std::sync::Arc;
use std::time::Duration;

use agenc_relay_config::{PeerEndpoint, SocksEndpoint};
use agenc_relay_transport::{
    Carrier, FEDERATION_ALPN, TlsHandshakeError, TlsStream, connect_through_tor,
};
use agenc_relay_types::EntropySource;
use rustls::ClientConfig;
use rustls::pki_types::ServerName;
use tokio::net::UnixStream;
use tokio::time::timeout;

use crate::federation::PeerIdentity;
use crate::listener::socket::connect;

/// The shortest wait before another attempt.
pub const RECONNECT_MIN: Duration = Duration::from_secs(1);
/// The longest wait before another attempt.
pub const RECONNECT_MAX: Duration = Duration::from_secs(60);

/// Why there is no connection to the coordinator.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DialError {
    /// The TCP connect failed.
    Connect,
    /// Connecting has taken too long.
    Timeout,
    /// The TLS handshake or peer identity check failed.
    Tls(TlsHandshakeError),
    /// The way through Tor failed.
    Tor,
    /// The configured name could not be used as a TLS server name.
    ServerName,
}

impl DialError {
    /// The word for it in the log.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Connect => "connect",
            Self::Timeout => "connect_timeout",
            Self::Tls(TlsHandshakeError::Certificate(_)) => "tls_key",
            Self::Tls(_) | Self::ServerName => "tls",
            Self::Tor => "tor",
        }
    }
}

/// A connection to the coordinator after its TLS handshake.
pub type DialedStream = TlsStream<Box<dyn Carrier>>;

/// What an attempt to connect needs.
pub struct DialPlan<'a> {
    /// The configured endpoint.
    pub endpoint: &'a PeerEndpoint,
    /// What the configuration says about the coordinator.
    pub peer: &'a PeerIdentity,
    /// The TLS configuration, which accepts only the key of the coordinator.
    pub tls: Arc<ClientConfig>,
    /// The configured connect timeout.
    pub connect_timeout: Duration,
    /// The local Tor proxy, required for an onion endpoint.
    pub tor_proxy: Option<&'a SocksEndpoint>,
}

/// Connects to one endpoint and does the TLS handshake. Each of the two has the configured time.
pub async fn dial<E: EntropySource>(
    plan: DialPlan<'_>,
    entropy: &mut E,
) -> Result<DialedStream, DialError> {
    let server_name = ServerName::try_from(plan.peer.server_name().to_owned())
        .map_err(|_| DialError::ServerName)?;
    let stream = timeout(plan.connect_timeout, reach(&plan, entropy))
        .await
        .map_err(|_| DialError::Timeout)??;
    let handshake = TlsStream::connect(stream, plan.tls, server_name, FEDERATION_ALPN);
    timeout(plan.connect_timeout, handshake)
        .await
        .map_err(|_| DialError::Timeout)?
        .map_err(DialError::Tls)
}

/// Connects to the endpoint. It never tries another kind of endpoint and never looks up a name.
async fn reach<E: EntropySource>(
    plan: &DialPlan<'_>,
    entropy: &mut E,
) -> Result<Box<dyn Carrier>, DialError> {
    match plan.endpoint {
        PeerEndpoint::Tcp(address) => {
            let stream = connect(*address).await.map_err(|_| DialError::Connect)?;
            Ok(Box::new(stream))
        }
        PeerEndpoint::Onion { address, port } => {
            let mut stream = connect_to_tor(plan.tor_proxy.ok_or(DialError::Tor)?).await?;
            connect_through_tor(&mut stream, entropy, address.as_str(), *port)
                .await
                .map_err(|_| DialError::Tor)?;
            Ok(stream)
        }
    }
}

async fn connect_to_tor(proxy: &SocksEndpoint) -> Result<Box<dyn Carrier>, DialError> {
    Ok(match proxy {
        SocksEndpoint::Loopback(address) => {
            Box::new(connect(*address).await.map_err(|_| DialError::Tor)?)
        }
        SocksEndpoint::Unix(path) => {
            let stream = UnixStream::connect(path).await;
            Box::new(stream.map_err(|_| DialError::Tor)?)
        }
    })
}

/// Draws the wait before the next attempt, at least [`RECONNECT_MIN`]. The longest that can be
/// drawn doubles with every attempt up to [`RECONNECT_MAX`].
pub fn reconnect_delay(attempt: u32, entropy: &mut dyn EntropySource) -> Duration {
    let cap_secs = RECONNECT_MIN
        .as_secs()
        .saturating_mul(1_u64 << attempt.min(6))
        .min(RECONNECT_MAX.as_secs());
    let span = cap_secs.saturating_sub(RECONNECT_MIN.as_secs());
    let mut raw = [0_u8; 8];
    let jitter = if span == 0 || entropy.fill_exact(&mut raw).is_err() {
        0
    } else {
        u64::from_be_bytes(raw) % span.saturating_add(1)
    };
    Duration::from_secs(RECONNECT_MIN.as_secs().saturating_add(jitter))
}

#[cfg(test)]
mod tests {
    use agenc_relay_client_support::endpoint::OnionAddress;
    use agenc_relay_transport::{ServerTrust, client_config};
    use agenc_relay_types::ServerId;
    use tokio::net::TcpSocket;

    use super::*;
    use crate::test_support::{TestDirectory, TestResult};

    /// A coordinator is never called at another place than the one in the configuration.
    #[tokio::test]
    async fn without_tor_there_is_no_connection_to_an_onion_address() -> TestResult {
        let endpoint = PeerEndpoint::Onion {
            address: OnionAddress::parse(&format!("{}.onion", "a".repeat(56)))?,
            port: 6697,
        };
        let peer = PeerIdentity::new(ServerId::from_bytes([1; 16]), "a.example", [2; 32], [3; 32]);
        let tls = client_config(ServerTrust::Key([3; 32]), FEDERATION_ALPN, None)?;
        let directory = TestDirectory::create()?;
        // Nobody listens at this port, and nobody else gets it.
        let closed = TcpSocket::new_v4()?;
        closed.bind("127.0.0.1:0".parse()?)?;
        for tor in [
            SocksEndpoint::Loopback(closed.local_addr()?),
            SocksEndpoint::Unix(directory.0.join("tor")),
        ] {
            let plan = DialPlan {
                endpoint: &endpoint,
                peer: &peer,
                tls: Arc::clone(&tls),
                connect_timeout: Duration::from_secs(60),
                tor_proxy: Some(&tor),
            };
            let error = dial(plan, &mut FixedEntropy(1)).await.err();
            assert_eq!(error.map(DialError::label), Some("tor"), "{tor:?}");
        }
        Ok(())
    }

    struct FixedEntropy(u8);

    impl EntropySource for FixedEntropy {
        fn fill_exact(
            &mut self,
            destination: &mut [u8],
        ) -> Result<(), agenc_relay_types::EntropyError> {
            destination.fill(self.0);
            Ok(())
        }
    }

    struct FailingEntropy;

    impl EntropySource for FailingEntropy {
        fn fill_exact(&mut self, _: &mut [u8]) -> Result<(), agenc_relay_types::EntropyError> {
            Err(agenc_relay_types::EntropyError::Unavailable)
        }
    }

    #[test]
    fn reconnect_delays_stay_within_the_jitter_window() {
        for attempt in 0..10 {
            for fill in [0_u8, 1, 0x7f, 0xff] {
                let delay = reconnect_delay(attempt, &mut FixedEntropy(fill));
                assert!(delay >= RECONNECT_MIN);
                assert!(delay <= RECONNECT_MAX);
            }
        }
        assert_eq!(reconnect_delay(0, &mut FixedEntropy(0xff)), RECONNECT_MIN);
        assert_eq!(reconnect_delay(9, &mut FailingEntropy), RECONNECT_MIN);
        assert!(reconnect_delay(9, &mut FixedEntropy(0xff)) > RECONNECT_MIN);
    }
}
