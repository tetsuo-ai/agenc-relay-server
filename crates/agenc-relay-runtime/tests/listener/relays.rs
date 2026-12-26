//! Connections of other relays, which a listener hands to the owner of the links before TLS.

use std::net::SocketAddr;

use agenc_relay_runtime::federation::AcceptedFederationSocket;
use agenc_relay_runtime::listener::RefusalReason;
use agenc_relay_runtime::purpose::ListenerPurpose;
use agenc_relay_transport::{FEDERATION_ALPN, server_config};
use tokio::net::{TcpSocket, TcpStream};
use tokio::sync::mpsc;

use crate::support::{Event, Harness, Options, TestResult, relay_identity, tcp_spec, within};

/// A listener for relays that hands them to `links`.
fn listen(links: Option<mpsc::Sender<AcceptedFederationSocket>>) -> TestResult<Harness> {
    let known = vec![*relay_identity()?.key_sha256()];
    let tls = server_config(relay_identity()?, FEDERATION_ALPN, Some(known))?;
    let spec = tcp_spec(ListenerPurpose::Federation, 16, Some(tls))?;
    let options = Options {
        links,
        ..Options::default()
    };
    Ok(Harness::start(vec![spec], options)?)
}

const fn refused(reason: RefusalReason) -> Event {
    Event::Refused(ListenerPurpose::Federation, reason)
}

#[tokio::test]
async fn a_relay_is_refused_when_nobody_owns_the_links() -> TestResult {
    let (ended, owner) = mpsc::channel(1);
    drop(owner);
    for links in [None, Some(ended)] {
        let mut harness = listen(links)?;
        let _relay = TcpStream::connect(harness.address()?).await?;
        assert_eq!(harness.event().await?, refused(RefusalReason::LinkOwner));
        assert_eq!(harness.finish().await?, (0, 1));
    }
    Ok(())
}

#[tokio::test]
async fn a_relay_is_refused_when_too_many_others_wait() -> TestResult {
    let (links, waiting) = mpsc::channel(1);
    let mut harness = listen(Some(links))?;
    let _first = TcpStream::connect(harness.address()?).await?;
    let _second = TcpStream::connect(harness.address()?).await?;
    assert_eq!(
        harness.event().await?,
        refused(RefusalReason::GlobalCeiling)
    );
    // The one that waits holds its place among the handshakes until it is let go.
    drop(waiting);
    assert_eq!(harness.finish().await?, (0, 1));
    Ok(())
}

/// Connects from an address of this machine that ends in `last`.
async fn connect_from(last: u8, harness: &Harness) -> TestResult<TcpStream> {
    let socket = TcpSocket::new_v4()?;
    socket.bind(SocketAddr::from(([127, 0, 0, last], 0)))?;
    Ok(socket.connect(harness.address()?).await?)
}

#[tokio::test]
async fn nobody_takes_every_place_for_relays_by_saying_nothing() -> TestResult {
    let (links, mut waiting) = mpsc::channel(16);
    let mut harness = listen(Some(links))?;
    let mut strangers = Vec::new();
    for _ in 0..8 {
        let connection = connect_from(1, &harness).await?;
        let (_, _, places) = within(waiting.recv()).await?.into_parts();
        strangers.push((connection, places));
    }
    let _one_too_many = connect_from(1, &harness).await?;
    assert_eq!(harness.event().await?, refused(RefusalReason::Admission));
    let _elsewhere = connect_from(2, &harness).await?;
    drop(within(waiting.recv()).await?);

    // Whoever has shown the key of a relay is no stranger any more.
    for (_, places) in &mut strangers {
        places.handshake_finished();
    }
    let _next = connect_from(1, &harness).await?;
    drop(within(waiting.recv()).await?);
    drop(strangers);
    assert_eq!(harness.finish().await?, (0, 1));
    Ok(())
}
