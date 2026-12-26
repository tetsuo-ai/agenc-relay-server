//! The listeners for administration. No part of the relay takes administrators here, so whoever
//! a listener lets in is refused for want of it. No line of theirs is taken for a client's.

use std::os::unix::fs::MetadataExt as _;
use std::sync::Arc;

use agenc_relay_config::LocalAdminPolicy;
use agenc_relay_runtime::listener::{ListenerSource, ListenerSpec, RefusalReason};
use agenc_relay_runtime::purpose::ListenerPurpose;
use agenc_relay_transport::{
    ADMIN_ALPN, CertificateFault, ServerTrust, TlsHandshakeError, TlsIdentity, client_config,
    server_config,
};
use tokio::io::AsyncWriteExt as _;
use tokio::net::UnixStream;

use crate::support::{
    Event, Harness, Options, SocketDirectory, TestResult, connect, relay_identity, rest, spec,
    tcp_spec,
};

#[tokio::test]
async fn only_a_listed_user_or_group_gets_through_the_local_socket() -> TestResult {
    let directory = SocketDirectory::create()?;
    let own = std::fs::metadata(directory.path())?;
    let (user, group) = (own.uid(), own.gid());
    for (users, groups, reason) in [
        (vec![user], vec![], RefusalReason::AdminOwner),
        (vec![user + 1], vec![group], RefusalReason::AdminOwner),
        (
            vec![user + 1],
            vec![group + 1],
            RefusalReason::PeerCredentials,
        ),
    ] {
        let path = directory.path().join("admin.sock");
        let source = ListenerSource::Unix(path.clone());
        let local = ListenerSpec {
            local_admin: Some(LocalAdminPolicy {
                allowed_uids: users,
                allowed_gids: groups,
            }),
            ..spec(ListenerPurpose::AdminLocal, source, 1, None)?
        };
        let mut harness = Harness::start(vec![local], Options::default())?;
        let mut administrator = UnixStream::connect(&path).await?;
        // The relay may have left already.
        let _ = administrator.write_all(b"PING :x\r\n").await;
        assert_eq!(
            harness.event().await?,
            Event::Refused(ListenerPurpose::AdminLocal, reason)
        );
        assert!(harness.is_quiet());
        assert_eq!(harness.finish().await?, (0, 1));
    }
    Ok(())
}

#[tokio::test]
async fn only_a_known_key_gets_through_the_handshake() -> TestResult {
    let administrator = |seed: u8| TlsIdentity::self_signed(&[seed; 32]);
    let known = vec![*administrator(61)?.key_sha256()];
    let tls = server_config(relay_identity()?, ADMIN_ALPN, Some(known))?;
    let unknown = TlsHandshakeError::Certificate(CertificateFault::OtherKey);
    for (identity, reason) in [
        (Some(administrator(61)?), RefusalReason::AdminOwner),
        (
            Some(administrator(62)?),
            RefusalReason::TlsHandshake(unknown),
        ),
        (
            None,
            RefusalReason::TlsHandshake(TlsHandshakeError::Protocol),
        ),
    ] {
        let remote = tcp_spec(ListenerPurpose::AdminTls, 1, Some(Arc::clone(&tls)))?;
        let mut harness = Harness::start(vec![remote], Options::default())?;
        let relay = ServerTrust::Key(*relay_identity()?.key_sha256());
        let client = client_config(relay, ADMIN_ALPN, identity)?;
        // The client has finished the handshake before the relay looks at its key.
        let mut connected = connect(harness.address()?, client).await?;
        if let Ok(stream) = &mut connected {
            let _ = stream.write_all(b"PING :x\r\n").await;
        }
        assert_eq!(
            harness.event().await?,
            Event::Refused(ListenerPurpose::AdminTls, reason)
        );
        if reason == RefusalReason::AdminOwner {
            assert_eq!(rest(&mut connected?).await?, "");
        }
        assert!(harness.is_quiet());
        assert_eq!(harness.finish().await?, (0, 1));
    }
    Ok(())
}
