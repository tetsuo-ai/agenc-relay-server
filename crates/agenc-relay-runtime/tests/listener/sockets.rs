//! The listening sockets themselves: when they open, when they close and what stays on the disk.

use std::net::TcpStream;
use std::sync::atomic::Ordering;

use agenc_relay_runtime::cancel::CancellationToken;
use agenc_relay_runtime::listener::{ListenerError, ListenerSource};
use agenc_relay_runtime::purpose::ListenerPurpose;
use agenc_relay_runtime::state_core::inbox::CloseReason;
use agenc_relay_transport::CLIENT_ALPN;
use tokio::io::AsyncWriteExt as _;

use crate::support::{
    Event, Harness, Options, SocketDirectory, TestResult, relay_tls, rest, spec, tcp_spec,
};

#[tokio::test]
async fn a_relay_stops_listening_before_it_ends_its_connections() -> TestResult {
    let mut harness = Harness::for_clients(2, Options::default())?;
    let address = harness.address()?;
    let mut client = harness.connect().await?;
    let (generation, sink) = harness.accept().await?;
    assert_eq!(harness.observer.listeners.load(Ordering::SeqCst), 1);

    let control = harness.set.control();
    control.stop_accepting();
    control.wait_accept_stopped().await;
    // This gives the listener no time to stop only now.
    assert!(TcpStream::connect(address).is_err());
    assert_eq!(harness.observer.listeners.load(Ordering::SeqCst), 0);
    client.write_all(b"PING :x\r\n").await?;
    assert_eq!(harness.line(generation).await?, "PING x");

    sink.close_after_flush(CloseReason::Shutdown);
    assert_eq!(
        harness.event().await?,
        Event::Closed(generation, CloseReason::Shutdown)
    );
    assert_eq!(rest(&mut client).await?, "");
    drop(sink);
    assert_eq!(harness.finish().await?, (1, 0));
    Ok(())
}

#[tokio::test]
async fn a_unix_socket_goes_with_its_listener() -> TestResult {
    let directory = SocketDirectory::create()?;
    let path = directory.path().join("onion.sock");
    let onion = || {
        let source = ListenerSource::Unix(path.clone());
        let tls = relay_tls(CLIENT_ALPN)?;
        spec(ListenerPurpose::ClientOnion, source, 1, Some(tls))
    };
    let harness = Harness::start(vec![onion()?], Options::default())?;
    assert!(path.exists());
    harness.finish().await?;
    assert!(!path.exists());

    let without_tls = tcp_spec(ListenerPurpose::ClientTls, 1, None)?;
    let started = Harness::start(vec![onion()?, without_tls], Options::default());
    assert_eq!(started.err(), Some(ListenerError::MissingTls));
    assert!(!path.exists(), "the first listener had its socket already");
    Ok(())
}

#[tokio::test]
async fn a_listener_that_does_not_fit_its_purpose_does_not_start() -> TestResult {
    let directory = SocketDirectory::create()?;
    let unix = || ListenerSource::Unix(directory.path().join("test.sock"));
    let tls = || relay_tls(CLIENT_ALPN).map(Some);
    let specs = [
        (
            tcp_spec(ListenerPurpose::ClientOnion, 1, tls()?)?,
            ListenerError::SourceMismatch,
        ),
        (
            spec(ListenerPurpose::ClientTls, unix(), 1, tls()?)?,
            ListenerError::SourceMismatch,
        ),
        (
            spec(ListenerPurpose::AdminLocal, unix(), 1, tls()?)?,
            ListenerError::UnexpectedTls,
        ),
        (
            spec(ListenerPurpose::AdminLocal, unix(), 1, None)?,
            ListenerError::AdminPolicy,
        ),
    ];
    for (spec, reason) in specs {
        let started = Harness::start(vec![spec], Options::default());
        assert_eq!(started.err(), Some(reason));
    }
    Ok(())
}

#[tokio::test]
async fn nothing_starts_in_a_relay_that_has_been_stopped() -> TestResult {
    let root = CancellationToken::root();
    root.cancel();
    let started = Harness::start_below(root, Vec::new(), Options::default());
    assert_eq!(started.err(), Some(ListenerError::Cancelled));
    Ok(())
}
