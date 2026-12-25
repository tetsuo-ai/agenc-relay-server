//! The limits that hold a socket back: what is refused, in which order, and what comes back.

use std::sync::Arc;
use std::time::Duration;

use agenc_relay_runtime::budget::CLIENT_CONNECTION_BASE_BYTES;
use agenc_relay_runtime::listener::{AcceptAdmission, AdmissionVerdict, RefusalReason};
use agenc_relay_runtime::purpose::ListenerPurpose;
use agenc_relay_runtime::state_core::inbox::{CloseReason, SourceAddressKey};
use agenc_relay_runtime::tls::TlsHandshakeError;
use agenc_relay_transport::{ADMIN_ALPN, CLIENT_ALPN};
use tokio::io::AsyncWriteExt as _;
use tokio::net::TcpStream;

use crate::support::{
    CountingAdmission, Event, Harness, Options, TestResult, client_tls, connect, rest,
};

struct RefuseAll;

impl AcceptAdmission for RefuseAll {
    fn admit(&self, _: ListenerPurpose, _: SourceAddressKey) -> AdmissionVerdict {
        AdmissionVerdict::Refuse
    }
}

const fn refused(reason: RefusalReason) -> Event {
    Event::Refused(ListenerPurpose::ClientTls, reason)
}

#[tokio::test]
async fn a_socket_above_a_limit_is_closed_before_tls() -> TestResult {
    let no_memory = Options {
        budget_bytes: 1_000,
        ..Options::default()
    };
    let no_slots = Options {
        client_slots: 0,
        ..Options::default()
    };
    let not_admitted = Options {
        admission: Arc::new(RefuseAll),
        ..Options::default()
    };
    for (options, reason) in [
        (no_memory, RefusalReason::MemoryExhausted),
        (no_slots, RefusalReason::GlobalCeiling),
        (not_admitted, RefusalReason::Admission),
    ] {
        let mut harness = Harness::for_clients(1, options)?;
        let handshake = connect(harness.address()?, client_tls(CLIENT_ALPN)?).await?;
        assert!(handshake.is_err());
        assert_eq!(harness.event().await?, refused(reason));
        assert!(harness.is_quiet());
        assert_eq!(harness.finish().await?, (0, 1));
    }
    Ok(())
}

#[tokio::test]
async fn a_source_does_not_pay_for_a_connection_that_the_relay_cannot_take() -> TestResult {
    let admission = Arc::new(CountingAdmission::default());
    let options = Options {
        budget_bytes: 1_000,
        admission: admission.clone(),
        ..Options::default()
    };
    let mut harness = Harness::for_clients(1, options)?;
    let handshake = connect(harness.address()?, client_tls(CLIENT_ALPN)?).await?;
    assert!(handshake.is_err());
    assert_eq!(
        harness.event().await?,
        refused(RefusalReason::MemoryExhausted)
    );
    assert_eq!(admission.counts(), (0, 0), "nobody asked for it");
    assert_eq!(harness.finish().await?, (0, 1));
    Ok(())
}

#[tokio::test]
async fn a_failed_handshake_gives_the_admission_back() -> TestResult {
    let admission = Arc::new(CountingAdmission::default());
    let options = Options {
        admission: admission.clone(),
        ..Options::default()
    };
    let mut harness = Harness::for_clients(1, options)?;
    let handshake = connect(harness.address()?, client_tls(ADMIN_ALPN)?).await?;
    assert!(handshake.is_err());
    let reason = RefusalReason::TlsHandshake(TlsHandshakeError::AlpnMismatch);
    assert_eq!(harness.event().await?, refused(reason));
    assert_eq!(admission.counts(), (1, 1));
    assert_eq!(harness.finish().await?, (0, 1));
    Ok(())
}

#[tokio::test]
async fn a_client_waits_until_a_connection_or_a_handshake_has_ended() -> TestResult {
    for (max_connections, handshakes) in [(1, 16), (16, 1)] {
        let options = Options {
            handshakes,
            ..Options::default()
        };
        let mut harness = Harness::for_clients(max_connections, options)?;
        let silent = TcpStream::connect(harness.address()?).await?;
        {
            let next = harness.connect();
            tokio::pin!(next);
            let early = tokio::time::timeout(Duration::from_millis(200), &mut next);
            assert!(
                early.await.is_err(),
                "the silent socket holds the only slot"
            );
            drop(silent);
            next.await?;
        }
        let reason = RefusalReason::TlsHandshake(TlsHandshakeError::PeerClosed);
        assert_eq!(harness.event().await?, refused(reason));
        harness.accept().await?;
        assert_eq!(harness.finish().await?, (1, 1));
    }
    Ok(())
}

#[tokio::test]
async fn many_connections_one_after_another_leave_nothing_behind() -> TestResult {
    const CONNECTIONS: u64 = 20;
    let mut harness = Harness::for_clients(1, Options::default())?;
    for number in 0..CONNECTIONS {
        let mut client = harness.connect().await?;
        let (generation, sink) = harness.accept().await?;
        client
            .write_all(format!("PING :{number}\r\n").as_bytes())
            .await?;
        assert_eq!(harness.line(generation).await?, format!("PING {number}"));
        let _ = sink.close_after_flush(CloseReason::SessionEnded);
        assert_eq!(rest(&mut client).await?, "");
        assert_eq!(
            harness.event().await?,
            Event::Closed(generation, CloseReason::SessionEnded)
        );
    }
    assert_eq!(
        harness.budget.charged(),
        CONNECTIONS * CLIENT_CONNECTION_BASE_BYTES,
        "the relay has not yet taken note that they closed"
    );
    assert_eq!(
        harness.root.live_children(),
        2,
        "one token for the accepts and one for the connections"
    );
    assert_eq!(harness.finish().await?, (CONNECTIONS, 0));
    Ok(())
}
