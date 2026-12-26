//! A connection that has completed TLS waits until the relay takes it. These are the ways in
//! which it is not taken. Each tells the client that the stream has ended, and gives back
//! everything that the connection held.

use std::sync::Arc;
use std::sync::atomic::Ordering;

use agenc_relay_runtime::listener::RefusalReason;
use agenc_relay_runtime::purpose::{ListenerPurpose, alpn};
use agenc_relay_runtime::state_core::inbox::{CloseReason, ConnectionOpenOutcome};
use tokio::io::AsyncWriteExt as _;
use tokio::net::TcpStream;

use crate::support::{
    CountingAdmission, Event, Harness, Options, TestResult, client_tls, connect, relay_tls, rest,
    tcp_spec,
};

#[tokio::test]
async fn a_refused_connection_makes_room_for_the_next_one() -> TestResult {
    let mut harness = Harness::for_clients(1, Options::default())?;
    let mut client = harness.connect().await?;
    client.write_all(b"CAP LS 302\r\n").await?;
    let opened = harness.opened().await?;
    assert!(opened.answer.send(ConnectionOpenOutcome::Refused).is_ok());
    assert_eq!(
        harness.event().await?,
        Event::Closed(opened.generation, CloseReason::Overload)
    );
    assert_eq!(rest(&mut client).await?, "");
    drop(opened.sink);
    harness.assert_idle();

    let _next = harness.connect().await?;
    let (generation, sink) = harness.accept().await?;
    assert_ne!(generation, opened.generation);
    drop(sink);
    assert_eq!(harness.finish().await?, (2, 0));
    Ok(())
}

#[tokio::test]
async fn a_relay_that_goes_without_an_answer_ends_the_connection() -> TestResult {
    let mut harness = Harness::for_clients(1, Options::default())?;
    let mut client = harness.connect().await?;
    let opened = harness.opened().await?;
    drop(opened.answer);
    assert_eq!(
        harness.event().await?,
        Event::Closed(opened.generation, CloseReason::Shutdown)
    );
    assert_eq!(rest(&mut client).await?, "");
    drop(opened.sink);
    harness.assert_idle();
    assert_eq!(harness.finish().await?, (1, 0));
    Ok(())
}

#[tokio::test]
async fn a_relay_that_stops_does_not_wait_for_the_answer() -> TestResult {
    let mut harness = Harness::for_clients(1, Options::default())?;
    let mut client = harness.connect().await?;
    let opened = harness.opened().await?;
    harness.set.control().cancel_connections();
    assert_eq!(
        harness.event().await?,
        Event::Closed(opened.generation, CloseReason::Shutdown)
    );
    let late = opened.answer.send(ConnectionOpenOutcome::Accepted);
    assert!(late.is_err(), "nobody waits for it any more");
    assert_eq!(rest(&mut client).await?, "");
    drop(opened.sink);
    harness.assert_idle();
    assert_eq!(harness.finish().await?, (1, 0));
    Ok(())
}

#[tokio::test]
async fn a_relay_that_stops_does_not_wait_for_a_handshake() -> TestResult {
    let admission = Arc::new(CountingAdmission::default());
    let options = Options {
        admission: admission.clone(),
        ..Options::default()
    };
    let mut harness = Harness::for_clients(1, options)?;
    let _silent = TcpStream::connect(harness.address()?).await?;
    while admission.counts() == (0, 0) {
        tokio::task::yield_now().await;
    }
    harness.set.control().stop_accepting();
    assert_eq!(
        harness.event().await?,
        Event::Refused(ListenerPurpose::ClientTls, RefusalReason::Admission)
    );
    harness.assert_idle();
    assert_eq!(harness.finish().await?, (0, 1));
    Ok(())
}

#[tokio::test]
async fn a_relay_that_stops_does_not_wait_for_the_request_of_a_websocket() -> TestResult {
    let alpn = alpn(ListenerPurpose::ClientWss).ok_or("no TLS")?;
    let websocket = tcp_spec(ListenerPurpose::ClientWss, 1, Some(relay_tls(alpn)?))?;
    let mut harness = Harness::start(vec![websocket], Options::default())?;
    let mut client = connect(harness.address()?, client_tls(alpn)?).await??;
    while harness.observer.handshakes.load(Ordering::SeqCst) == 0 {
        tokio::task::yield_now().await;
    }
    harness.set.control().stop_accepting();
    assert_eq!(
        harness.event().await?,
        Event::Refused(ListenerPurpose::ClientWss, RefusalReason::Admission)
    );
    assert_eq!(rest(&mut client).await?, "");
    harness.assert_idle();
    assert_eq!(harness.finish().await?, (0, 1));
    Ok(())
}
