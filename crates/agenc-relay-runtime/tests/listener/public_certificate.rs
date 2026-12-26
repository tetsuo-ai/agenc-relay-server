//! A listener whose certificate an authority issued, for clients that know the relay by its name.

use std::path::Path;
use std::sync::Arc;

use agenc_relay_runtime::listener::RefusalReason;
use agenc_relay_runtime::purpose::ListenerPurpose;
use agenc_relay_transport::{
    CLIENT_ALPN, CertificateFault, ServerTrust, TlsConfigError, TlsHandshakeError, TlsIdentity,
    client_config, server_config,
};
use rustls::RootCertStore;
use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject as _;
use tokio::io::AsyncWriteExt as _;
use tokio::net::TcpStream;

use crate::support::{Event, Harness, Options, RELAY_NAME, TestResult, handshake, tcp_spec};

/// Reads one of the files that `test-data/tls/README.md` describes.
fn document(name: &str) -> TestResult<Vec<u8>> {
    let directory = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../test-data/tls");
    Ok(std::fs::read(directory.join(name))?)
}

fn trust(authority: Option<&[u8]>) -> TestResult<ServerTrust> {
    let mut roots = RootCertStore::empty();
    if let Some(authority) = authority {
        roots.add(CertificateDer::from_pem_slice(authority)?)?;
    }
    Ok(ServerTrust::Roots(Arc::new(roots)))
}

#[tokio::test]
async fn a_client_accepts_the_certificate_for_its_name_from_an_authority_it_trusts() -> TestResult {
    let identity = TlsIdentity::from_documents(&document("chain.pem")?, &document("key.pem")?)?;
    let tls = server_config(identity, CLIENT_ALPN, None)?;
    let listener = tcp_spec(ListenerPurpose::ClientTls, 4, Some(tls))?;
    let mut harness = Harness::start(vec![listener], Options::default())?;
    let address = harness.address()?;

    let root = document("root.pem")?;
    let public = client_config(trust(Some(&root))?, CLIENT_ALPN, None)?;
    let socket = TcpStream::connect(address).await?;
    let mut client = handshake(socket, Arc::clone(&public), RELAY_NAME).await??;
    let (generation, sink) = harness.accept().await?;
    client.write_all(b"PING :x\r\n").await?;
    assert_eq!(harness.line(generation).await?, "PING x");

    let distrustful = client_config(trust(None)?, CLIENT_ALPN, None)?;
    for (tls, name, fault) in [
        (public, "another.example", CertificateFault::OtherName),
        (distrustful, RELAY_NAME, CertificateFault::UnknownIssuer),
    ] {
        let socket = TcpStream::connect(address).await?;
        let refusal = handshake(socket, tls, name).await?.err();
        assert_eq!(refusal, Some(TlsHandshakeError::Certificate(fault)));
        let reason = RefusalReason::TlsHandshake(TlsHandshakeError::Protocol);
        assert_eq!(
            harness.event().await?,
            Event::Refused(ListenerPurpose::ClientTls, reason)
        );
    }
    drop(sink);
    assert_eq!(harness.finish().await?, (1, 2));
    Ok(())
}

#[test]
fn a_key_that_does_not_belong_to_the_certificate_is_refused() -> TestResult {
    let another = TlsIdentity::from_documents(&document("root.pem")?, &document("key.pem")?)?;
    assert_eq!(
        server_config(another, CLIENT_ALPN, None).err(),
        Some(TlsConfigError::InvalidPrivateKey)
    );
    Ok(())
}
