//! The TLS profile and the configurations of both sides.

use std::error::Error;
use std::fmt;
use std::sync::Arc;

use rustls::client::Resumption;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::aws_lc_rs::{self, cipher_suite, kx_group};
use rustls::crypto::{CryptoProvider, WebPkiSupportedAlgorithms, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{
    CertificateError, ClientConfig, DigitallySignedStruct, DistinguishedName, PeerIncompatible,
    RootCertStore, ServerConfig, SignatureScheme,
};

use crate::{TlsIdentity, certificate_key_sha256};

/// ALPN identifier of the chat protocol.
pub const CLIENT_ALPN: &[u8] = b"agenc-chat/1";
/// ALPN identifier of the connection between two relays of a network.
pub const FEDERATION_ALPN: &[u8] = b"agenc-chat-fed/1";
/// ALPN identifier of the administration protocol.
pub const ADMIN_ALPN: &[u8] = b"agenc-chat-admin/1";
/// Bytes of plaintext rustls may buffer for one connection before the writer
/// sees back-pressure: two complete physical lines.
pub const TLS_PLAINTEXT_BUFFER_LIMIT_BYTES: usize = 17_406;

/// Why a TLS configuration could not be made.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TlsConfigError {
    /// There is no certificate, or it is malformed.
    InvalidCertificate,
    /// A private key is malformed or does not belong to its certificate.
    InvalidPrivateKey,
    /// The cryptographic provider does not offer the profile.
    ProviderUnavailable,
}

impl fmt::Display for TlsConfigError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::InvalidCertificate => "TLS certificate document is invalid",
            Self::InvalidPrivateKey => {
                "TLS private key is malformed or does not belong to its certificate"
            }
            Self::ProviderUnavailable => "TLS provider is unavailable",
        })
    }
}

impl Error for TlsConfigError {}

/// How a client recognises the server.
#[derive(Clone, Debug)]
pub enum ServerTrust {
    /// By a certificate for its name that one of these authorities issued.
    Roots(Arc<RootCertStore>),
    /// By its key alone: SHA-256 of the SubjectPublicKeyInfo in its certificate.
    Key([u8; 32]),
}

/// The three TLS 1.3 suites and the one key exchange, X25519 with ML-KEM-768.
#[must_use]
pub fn provider() -> CryptoProvider {
    CryptoProvider {
        cipher_suites: vec![
            cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
            cipher_suite::TLS13_AES_256_GCM_SHA384,
            cipher_suite::TLS13_AES_128_GCM_SHA256,
        ],
        kx_groups: vec![kx_group::X25519MLKEM768],
        ..aws_lc_rs::default_provider()
    }
}

/// Builds the client side of a connection for one ALPN identifier. A server that asks for a client
/// certificate gets `identity`.
///
/// Sessions are not resumed: a ticket would let the server link connections that a client keeps
/// apart, such as two Tor circuits.
pub fn client_config(
    trust: ServerTrust,
    alpn: &[u8],
    identity: Option<TlsIdentity>,
) -> Result<Arc<ClientConfig>, TlsConfigError> {
    let provider = Arc::new(provider());
    let algorithms = provider.signature_verification_algorithms;
    let builder = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|_| TlsConfigError::ProviderUnavailable)?;
    let builder = match trust {
        ServerTrust::Roots(roots) => builder.with_root_certificates(roots),
        ServerTrust::Key(key) => builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(KnownKeys {
                keys: vec![key],
                algorithms,
            })),
    };
    let mut config = match identity {
        None => builder.with_no_client_auth(),
        Some(identity) => builder
            .with_client_auth_cert(identity.chain, identity.key)
            .map_err(|_| TlsConfigError::InvalidPrivateKey)?,
    };
    config.alpn_protocols = vec![alpn.to_vec()];
    config.resumption = Resumption::disabled();
    Ok(Arc::new(config))
}

/// Builds the server side for one ALPN identifier. With `clients`, only a client that holds one of
/// these keys (given like [`TlsIdentity::key_sha256`]) completes the handshake.
pub fn server_config(
    identity: TlsIdentity,
    alpn: &[u8],
    clients: Option<Vec<[u8; 32]>>,
) -> Result<Arc<ServerConfig>, TlsConfigError> {
    let provider = Arc::new(provider());
    let algorithms = provider.signature_verification_algorithms;
    let builder = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|_| TlsConfigError::ProviderUnavailable)?;
    let builder = match clients {
        None => builder.with_no_client_auth(),
        Some(keys) => builder.with_client_cert_verifier(Arc::new(KnownKeys { keys, algorithms })),
    };
    let mut config = builder
        .with_single_cert(identity.chain, identity.key)
        .map_err(|_| TlsConfigError::InvalidPrivateKey)?;
    config.alpn_protocols = vec![alpn.to_vec()];
    config.send_tls13_tickets = 0;
    Ok(Arc::new(config))
}

/// Accepts the holders of known keys. The handshake proves that the peer holds the key of its
/// certificate; names, dates and issuers in the certificate are not looked at.
#[derive(Debug)]
struct KnownKeys {
    keys: Vec<[u8; 32]>,
    algorithms: WebPkiSupportedAlgorithms,
}

impl KnownKeys {
    fn check(&self, certificate: &CertificateDer<'_>) -> Result<(), rustls::Error> {
        let key = certificate_key_sha256(certificate).ok_or(CertificateError::BadEncoding)?;
        if !self.keys.contains(&key) {
            return Err(CertificateError::ApplicationVerificationFailure.into());
        }
        Ok(())
    }
}

impl ServerCertVerifier for KnownKeys {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        self.check(end_entity)
            .map(|()| ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _certificate: &CertificateDer<'_>,
        _signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(PeerIncompatible::ServerTlsVersionIsDisabledByOurConfig.into())
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(message, certificate, signature, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

impl ClientCertVerifier for KnownKeys {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        self.check(end_entity)
            .map(|()| ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        ServerCertVerifier::verify_tls12_signature(self, message, certificate, signature)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        ServerCertVerifier::verify_tls13_signature(self, message, certificate, signature)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        ServerCertVerifier::supported_verify_schemes(self)
    }
}

#[cfg(test)]
mod tests {
    use rustls::pki_types::PrivateKeyDer;
    use rustls::server::ServerSessionMemoryCache;
    use rustls::{ClientConnection, Connection, HandshakeKind, ServerConnection};

    use super::*;
    use crate::identity::tests::issue;

    fn identity(seed: u8) -> TlsIdentity {
        TlsIdentity::self_signed(&[seed; 32]).expect("identity")
    }

    fn key(seed: u8) -> [u8; 32] {
        *identity(seed).key_sha256()
    }

    fn pump(from: &mut Connection, to: &mut Connection) -> Result<(), rustls::Error> {
        while from.wants_write() {
            let mut records = Vec::new();
            from.write_tls(&mut records).expect("in memory");
            let mut unread = records.as_slice();
            while !unread.is_empty() {
                to.read_tls(&mut unread).expect("in memory");
                to.process_new_packets()?;
            }
        }
        Ok(())
    }

    /// Runs a whole handshake and returns the client's and the server's view of it.
    fn connect(
        client: Arc<ClientConfig>,
        server: Arc<ServerConfig>,
    ) -> Result<(Connection, Connection), rustls::Error> {
        let name = ServerName::try_from("relay.example").expect("name");
        let mut client = Connection::from(ClientConnection::new(client, name)?);
        let mut server = Connection::from(ServerConnection::new(server)?);
        for _ in 0..4 {
            pump(&mut client, &mut server)?;
            pump(&mut server, &mut client)?;
        }
        assert!(!client.is_handshaking() && !server.is_handshaking());
        Ok((client, server))
    }

    fn refusal(client: Arc<ClientConfig>, server: Arc<ServerConfig>) -> rustls::Error {
        match connect(client, server) {
            Ok(_) => panic!("the handshake must fail"),
            Err(error) => error,
        }
    }

    fn unknown_key() -> rustls::Error {
        CertificateError::ApplicationVerificationFailure.into()
    }

    #[test]
    fn a_server_known_by_its_key_is_reached_with_the_hybrid_exchange() {
        let server = server_config(identity(1), CLIENT_ALPN, None).expect("server");
        let client = client_config(ServerTrust::Key(key(1)), CLIENT_ALPN, None).expect("client");
        let (client, server) = connect(client, server).expect("handshake");
        for side in [&client, &server] {
            assert_eq!(
                side.negotiated_key_exchange_group()
                    .map(|group| group.name()),
                Some(rustls::NamedGroup::X25519MLKEM768)
            );
            assert_eq!(
                side.protocol_version(),
                Some(rustls::ProtocolVersion::TLSv1_3)
            );
            assert_eq!(side.alpn_protocol(), Some(CLIENT_ALPN));
        }
        assert!(server.peer_certificates().is_none());
    }

    #[test]
    fn another_key_is_refused() {
        let server = server_config(identity(1), CLIENT_ALPN, None).expect("server");
        let client = client_config(ServerTrust::Key(key(2)), CLIENT_ALPN, None).expect("client");
        assert_eq!(refusal(client, server), unknown_key());
    }

    #[test]
    fn a_certificate_does_not_help_without_its_key() {
        let mut stolen = identity(1);
        stolen.key = identity(2).key;
        assert_eq!(
            server_config(stolen, CLIENT_ALPN, None).err(),
            Some(TlsConfigError::InvalidPrivateKey)
        );
        let mut broken = identity(1);
        broken.key = PrivateKeyDer::Pkcs8(vec![0x30, 0x00].into());
        assert_eq!(
            server_config(broken, CLIENT_ALPN, None).err(),
            Some(TlsConfigError::InvalidPrivateKey)
        );
    }

    #[test]
    fn a_peer_without_the_hybrid_exchange_is_refused() {
        let classical = Arc::new(CryptoProvider {
            kx_groups: vec![kx_group::X25519, kx_group::SECP256R1],
            ..provider()
        });
        let server = server_config(identity(1), CLIENT_ALPN, None).expect("server");
        let mut client = ClientConfig::builder_with_provider(Arc::clone(&classical))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("TLS 1.3")
            .with_root_certificates(RootCertStore::empty())
            .with_no_client_auth();
        client.alpn_protocols = vec![CLIENT_ALPN.to_vec()];
        assert_eq!(
            refusal(Arc::new(client), server),
            PeerIncompatible::NoKxGroupsInCommon.into()
        );

        let TlsIdentity {
            chain,
            key: private,
            ..
        } = identity(1);
        let mut server = ServerConfig::builder_with_provider(classical)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("TLS 1.3")
            .with_no_client_auth()
            .with_single_cert(chain, private)
            .expect("server");
        server.alpn_protocols = vec![CLIENT_ALPN.to_vec()];
        let client = client_config(ServerTrust::Key(key(1)), CLIENT_ALPN, None).expect("client");
        assert_eq!(
            refusal(client, Arc::new(server)),
            PeerIncompatible::NoKxGroupsInCommon.into()
        );
    }

    #[test]
    fn both_sides_of_a_link_know_each_other_by_key() {
        let server = || server_config(identity(1), b"link", Some(vec![key(2), key(3)]));
        let client = |own: Option<u8>| {
            client_config(ServerTrust::Key(key(1)), b"link", own.map(identity)).expect("client")
        };
        for own in [2, 3] {
            let (_, server) =
                connect(client(Some(own)), server().expect("server")).expect("a known client");
            let presented = server
                .peer_certificates()
                .and_then(|chain| chain.first())
                .and_then(certificate_key_sha256);
            assert_eq!(presented, Some(key(own)));
        }
        assert_eq!(
            refusal(client(Some(4)), server().expect("server")),
            unknown_key()
        );
        assert_eq!(
            refusal(client(None), server().expect("server")),
            rustls::Error::NoCertificatesPresented
        );
    }

    #[test]
    fn an_authority_vouches_for_the_name_it_issued() {
        let (authority, leaf) = issue(1, 2, "relay.example");
        let (_, other_name) = issue(1, 2, "other.example");
        let mut roots = RootCertStore::empty();
        roots.add(authority).expect("root");
        let trust = ServerTrust::Roots(Arc::new(roots));
        let client = || client_config(trust.clone(), CLIENT_ALPN, None).expect("client");
        let server = |identity| server_config(identity, CLIENT_ALPN, None).expect("server");

        connect(client(), server(leaf)).expect("handshake");
        assert!(matches!(
            refusal(client(), server(other_name)),
            rustls::Error::InvalidCertificate(CertificateError::NotValidForNameContext { .. })
        ));
        assert_eq!(
            refusal(client(), server(identity(3))),
            CertificateError::BadSignature.into()
        );
    }

    /// Each side refuses by itself, whatever the other one offers.
    #[test]
    fn a_session_is_never_resumed() {
        let server = server_config(identity(1), CLIENT_ALPN, None).expect("server");
        let client = client_config(ServerTrust::Key(key(1)), CLIENT_ALPN, None).expect("client");
        let mut eager_server = ServerConfig::clone(&server);
        eager_server.send_tls13_tickets = 1;
        eager_server.session_storage = ServerSessionMemoryCache::new(1);
        let eager_server = Arc::new(eager_server);
        let mut eager_client = ClientConfig::clone(&client);
        eager_client.resumption = Resumption::in_memory_sessions(1);
        let eager_client = Arc::new(eager_client);
        for (client, server, second) in [
            (&eager_client, &eager_server, HandshakeKind::Resumed),
            (&eager_client, &server, HandshakeKind::Full),
            (&client, &eager_server, HandshakeKind::Full),
        ] {
            for expected in [HandshakeKind::Full, second] {
                let (client, _) = connect(Arc::clone(client), Arc::clone(server)).expect("both");
                assert_eq!(client.handshake_kind(), Some(expected));
            }
        }
    }
}
