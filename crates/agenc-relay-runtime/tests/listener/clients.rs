//! What the relay and an admitted client see of each other.

use std::path::PathBuf;
use std::time::Duration;

use agenc_relay_conversations::login::CHANNEL_BINDING_LABEL;
use agenc_relay_runtime::connection::{CONTROL_ITEM_SLOTS, DEFAULT_QUEUE_ITEMS};
use agenc_relay_runtime::listener::{BoundAddress, ListenerSource};
use agenc_relay_runtime::purpose::ListenerPurpose;
use agenc_relay_runtime::state_core::inbox::{CloseReason, SourceAddressKey};
use agenc_relay_transport::{CLIENT_ALPN, TlsStream};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt as _};
use tokio::net::UnixStream;

use crate::support::{
    Event, Harness, Options, RELAY_NAME, SocketDirectory, TestResult, client_tls, connect, frame,
    handshake, relay_tls, rest, send, spec, tcp_spec,
};

#[tokio::test]
async fn lines_reach_the_relay_and_its_answers_the_client() -> TestResult {
    let mut harness = Harness::for_clients(1, Options::default())?;
    let mut client = harness.connect().await?;
    let (generation, sink) = harness.accept().await?;
    client
        .write_all(b"NICK alice\r\nPRIVMSG #a :one two\r\n")
        .await?;
    assert_eq!(harness.line(generation).await?, "NICK alice");
    assert_eq!(harness.line(generation).await?, "PRIVMSG #a :one two");

    let hello = frame(&harness.budget, "NOTICE", "hello")?;
    assert!(send(&harness.budget, &sink, &hello)?);
    sink.close_after_flush(CloseReason::SessionEnded);
    assert_eq!(rest(&mut client).await?, ":server.test NOTICE :hello\r\n");
    assert_eq!(
        harness.event().await?,
        Event::Closed(generation, CloseReason::SessionEnded)
    );
    drop((sink, hello));
    assert_eq!(harness.finish().await?, (1, 0));
    Ok(())
}

/// A relay that is busy may take the connection much later than its TLS handshake has ended.
#[tokio::test]
async fn the_time_to_register_runs_from_the_end_of_the_tls_handshake() -> TestResult {
    let mut harness = Harness::for_clients(1, Options::default())?;
    let _client = harness.connect().await?;
    let opened = harness.opened().await?;
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert!(opened.sink.registration_elapsed_millis() >= 20);
    Ok(())
}

/// The name of a TLS connection, as a device signs it when it logs in.
fn name_of<S>(client: &TlsStream<S>) -> TestResult<[u8; 32]>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut name = [0; 32];
    client.export_keying_material(&mut name, CHANNEL_BINDING_LABEL.as_bytes(), &[])?;
    Ok(name)
}

#[tokio::test]
async fn both_ends_give_a_connection_the_same_name() -> TestResult {
    let mut harness = Harness::for_clients(2, Options::default())?;
    let one = harness.connect().await?;
    let (_, sink_of_one) = harness.accept().await?;
    let other = harness.connect().await?;
    let (_, sink_of_other) = harness.accept().await?;
    assert_eq!(sink_of_one.channel_binding(), Some(name_of(&one)?));
    assert_eq!(sink_of_other.channel_binding(), Some(name_of(&other)?));
    assert_ne!(name_of(&one)?, name_of(&other)?);
    Ok(())
}

/// Listeners for clients that come over TCP and for those behind Tor, whose socket has this path.
fn direct_and_hidden(directory: &SocketDirectory) -> TestResult<(Harness, PathBuf)> {
    let path = directory.path().join("onion.sock");
    let tls = relay_tls(CLIENT_ALPN)?;
    let onion = ListenerSource::Unix(path.clone());
    let specs = vec![
        tcp_spec(ListenerPurpose::ClientTls, 1, Some(tls.clone()))?,
        spec(ListenerPurpose::ClientOnion, onion, 1, Some(tls))?,
    ];
    Ok((Harness::start(specs, Options::default())?, path))
}

#[tokio::test]
async fn the_relay_learns_the_network_of_a_client_and_nothing_of_one_behind_tor() -> TestResult {
    let directory = SocketDirectory::create()?;
    let (mut harness, path) = direct_and_hidden(&directory)?;
    let Some((_, BoundAddress::Tcp(address))) = harness.set.addresses().first() else {
        return Err("the first listener has no TCP address".into());
    };
    let _direct = connect(*address, client_tls(CLIENT_ALPN)?).await??;
    let opened = harness.opened().await?;
    assert_eq!(opened.purpose, ListenerPurpose::ClientTls);
    assert!(opened.source == SourceAddressKey::ipv4([127, 0, 0, 0]));

    let socket = UnixStream::connect(&path).await?;
    let mut hidden = handshake(socket, client_tls(CLIENT_ALPN)?, RELAY_NAME).await??;
    hidden.write_all(b"PING :x\r\n").await?;
    let opened = harness.opened().await?;
    assert_eq!(opened.purpose, ListenerPurpose::ClientOnion);
    assert!(opened.source == SourceAddressKey::onion_listener());
    Ok(())
}

/// A device can log in through Tor.
#[tokio::test]
async fn a_connection_behind_tor_has_a_name_as_well() -> TestResult {
    let directory = SocketDirectory::create()?;
    let (mut harness, path) = direct_and_hidden(&directory)?;
    let socket = UnixStream::connect(&path).await?;
    let hidden = handshake(socket, client_tls(CLIENT_ALPN)?, RELAY_NAME).await??;
    let opened = harness.opened().await?;
    assert_eq!(opened.sink.channel_binding(), Some(name_of(&hidden)?));
    Ok(())
}

#[tokio::test]
async fn a_busy_relay_gets_every_line_in_order() -> TestResult {
    let options = Options {
        inbox_capacity: 1,
        ..Options::default()
    };
    let mut harness = Harness::for_clients(1, options)?;
    let mut client = harness.connect().await?;
    let (generation, sink) = harness.accept().await?;
    let line = |number: u8| format!("PRIVMSG #a {number}");
    for number in 0..24 {
        client.write_all(line(number).as_bytes()).await?;
        client.write_all(b"\r\n").await?;
    }
    harness.until_busy().await?;
    for number in 0..24 {
        assert_eq!(harness.line(generation).await?, line(number));
    }
    drop(sink);
    assert_eq!(harness.finish().await?, (1, 0));
    Ok(())
}

#[tokio::test]
async fn a_client_that_does_not_read_is_told_why_it_is_cut_off() -> TestResult {
    let mut harness = Harness::for_clients(1, Options::default())?;
    let mut client = harness.connect().await?;
    let (generation, sink) = harness.accept().await?;
    let reason = frame(&harness.budget, "ERROR", "Your output queue is full")?;
    sink.arm_slow_consumer_notice(reason);

    // Nothing goes out meanwhile, as the writer runs on the thread of this test.
    let line = frame(&harness.budget, "NOTICE", "waiting")?;
    let mut queued = 0;
    while send(&harness.budget, &sink, &line)? {
        queued += 1;
    }
    assert_eq!(queued, DEFAULT_QUEUE_ITEMS - CONTROL_ITEM_SLOTS);
    sink.close_at_once(CloseReason::SlowConsumer);
    assert_eq!(
        harness.event().await?,
        Event::Closed(generation, CloseReason::SlowConsumer)
    );
    assert_eq!(
        rest(&mut client).await?,
        ":server.test ERROR :Your output queue is full\r\n",
        "the lines that waited are gone"
    );
    drop((sink, line));
    assert_eq!(harness.finish().await?, (1, 0));
    Ok(())
}
