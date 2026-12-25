//! How a connection ends: the reason that the relay records and what the client sees of it.

use std::sync::Arc;
use std::sync::atomic::Ordering;

use agenc_relay_runtime::listener::RefusalReason;
use agenc_relay_runtime::purpose::ListenerPurpose;
use agenc_relay_runtime::state_core::inbox::CloseReason;
use tokio::io::AsyncWriteExt as _;

use crate::support::{CountingAdmission, Event, Harness, Options, TestResult, frame, rest, send};

/// What the relay's state gets instead of a line when a client sends nothing more.
const END: &str = "*";

#[tokio::test]
async fn a_client_whose_lines_have_no_end_any_more_is_told_so_before_its_connection_ends()
-> TestResult {
    let mut harness = Harness::for_clients(1, Options::default())?;
    let mut client = harness.connect().await?;
    let (generation, sink) = harness.accept().await?;
    client
        .write_all(b"PING :x\r\nNICK a\0b\r\nPING :y\r\n")
        .await?;
    assert_eq!(harness.line(generation).await?, "PING x");
    assert_eq!(harness.line(generation).await?, "*");
    assert!(harness.is_quiet(), "no line after the wrong one counts");

    let reason = frame(&harness.budget, "ERROR", "A line contains NUL")?;
    assert!(send(&harness.budget, &sink, &reason)?);
    drop(reason);
    let _ = sink.close_after_flush(CloseReason::ProtocolError);
    assert_eq!(
        rest(&mut client).await?,
        ":server.test ERROR :A line contains NUL\r\n"
    );
    assert_eq!(
        harness.event().await?,
        Event::Closed(generation, CloseReason::ProtocolError)
    );
    drop(sink);
    assert_eq!(harness.finish().await?, (1, 0));
    Ok(())
}

/// The TLS library of a client may end the stream without a word.
#[tokio::test]
async fn a_client_that_leaves_without_quit_is_recorded_as_lost() -> TestResult {
    let mut harness = Harness::for_clients(1, Options::default())?;
    for ends_its_stream in [true, false] {
        let mut client = harness.connect().await?;
        let (generation, sink) = harness.accept().await?;
        if ends_its_stream {
            client.shutdown().await?;
        }
        drop(client);
        assert_eq!(harness.line(generation).await?, END);
        let _ = sink.close_after_flush(CloseReason::TransportLoss);
        assert_eq!(
            harness.event().await?,
            Event::Closed(generation, CloseReason::TransportLoss)
        );
    }
    assert_eq!(harness.finish().await?, (2, 0));
    Ok(())
}

/// The relay notices that the client has gone when it writes the next line.
#[tokio::test]
async fn a_client_that_has_quit_and_does_not_wait_is_not_recorded_as_lost() -> TestResult {
    let mut harness = Harness::for_clients(1, Options::default())?;
    for ends_its_stream in [true, false] {
        let mut client = harness.connect().await?;
        let (generation, sink) = harness.accept().await?;
        client.write_all(b"QUIT :Bye\r\n").await?;
        if ends_its_stream {
            client.shutdown().await?;
        }
        drop(client);
        assert_eq!(harness.line(generation).await?, "QUIT Bye");

        let line = frame(&harness.budget, "NOTICE", "too late")?;
        while send(&harness.budget, &sink, &line)? {
            tokio::task::yield_now().await;
        }
        drop(line);
        assert_eq!(
            harness.event().await?,
            Event::Closed(generation, CloseReason::SessionEnded)
        );
        assert!(harness.is_quiet(), "the end of the stream is no news");
    }
    assert_eq!(harness.finish().await?, (2, 0));
    Ok(())
}

/// Only the loss of its connection is no news any more.
#[tokio::test]
async fn a_client_that_has_quit_can_still_be_too_slow() -> TestResult {
    let mut harness = Harness::for_clients(1, Options::default())?;
    let mut client = harness.connect().await?;
    let (generation, sink) = harness.accept().await?;
    client.write_all(b"QUIT :Bye\r\n").await?;
    assert_eq!(harness.line(generation).await?, "QUIT Bye");
    sink.close_at_once(CloseReason::SlowConsumer);
    assert_eq!(
        harness.event().await?,
        Event::Closed(generation, CloseReason::SlowConsumer)
    );
    drop(sink);
    assert_eq!(harness.finish().await?, (1, 0));
    Ok(())
}

#[tokio::test]
async fn a_client_that_has_closed_only_its_side_gets_the_last_lines() -> TestResult {
    let mut harness = Harness::for_clients(1, Options::default())?;
    let mut client = harness.connect().await?;
    let (generation, sink) = harness.accept().await?;
    client.write_all(b"PING :x\r\n").await?;
    client.shutdown().await?;
    assert_eq!(harness.line(generation).await?, "PING x");
    assert_eq!(harness.line(generation).await?, END);

    let line = frame(&harness.budget, "NOTICE", "here you are")?;
    assert!(send(&harness.budget, &sink, &line)?);
    drop(line);
    let _ = sink.close_after_flush(CloseReason::TransportLoss);
    assert_eq!(
        rest(&mut client).await?,
        ":server.test NOTICE :here you are\r\n"
    );
    drop(sink);
    assert_eq!(harness.finish().await?, (1, 0));
    Ok(())
}

#[tokio::test]
async fn every_connection_ends_when_the_listeners_or_the_whole_relay_stop() -> TestResult {
    for is_whole_relay in [true, false] {
        let mut harness = Harness::for_clients(1, Options::default())?;
        let mut client = harness.connect().await?;
        let (generation, sink) = harness.accept().await?;
        client.write_all(b"PING :x\r\n").await?;
        assert_eq!(harness.line(generation).await?, "PING x");
        if is_whole_relay {
            harness.root.cancel();
        } else {
            harness.set.cancel_connections();
        }
        assert_eq!(
            harness.event().await?,
            Event::Closed(generation, CloseReason::Shutdown)
        );
        assert_eq!(rest(&mut client).await?, "");
        drop(sink);
        assert_eq!(harness.finish().await?, (1, 0));
    }
    Ok(())
}

#[tokio::test]
async fn a_busy_relay_does_not_delay_the_end_of_a_connection() -> TestResult {
    let admission = Arc::new(CountingAdmission::default());
    let options = Options {
        inbox_capacity: 1,
        admission: admission.clone(),
        ..Options::default()
    };
    let mut harness = Harness::for_clients(1, options)?;
    let mut client = harness.connect().await?;
    let (generation, sink) = harness.accept().await?;
    client.write_all(b"PING :x\r\nPING :y\r\n").await?;
    harness.until_busy().await?;
    assert_eq!(admission.counts(), (1, 0));

    sink.close_at_once(CloseReason::SlowConsumer);
    assert_eq!(
        harness.event().await?,
        Event::Closed(generation, CloseReason::SlowConsumer)
    );
    assert_eq!(admission.counts(), (1, 1));
    assert_eq!(harness.line(generation).await?, "PING x");
    drop(sink);
    assert_eq!(harness.finish().await?, (1, 0));
    Ok(())
}

#[tokio::test]
async fn a_connection_whose_task_fails_leaves_the_others_alone() -> TestResult {
    let mut harness = Harness::for_clients(3, Options::default())?;
    let mut before = harness.connect().await?;
    let (_, sink_before) = harness.accept().await?;

    harness.observer.fails_next.store(true, Ordering::SeqCst);
    let _failed = harness.connect().await?;
    assert_eq!(
        harness.event().await?,
        Event::Refused(ListenerPurpose::ClientTls, RefusalReason::TaskTree)
    );
    assert!(!harness.root.is_cancelled());

    let mut after = harness.connect().await?;
    let (_, sink_after) = harness.accept().await?;
    let line = frame(&harness.budget, "NOTICE", "still here")?;
    for (client, sink) in [(&mut before, sink_before), (&mut after, sink_after)] {
        assert!(send(&harness.budget, &sink, &line)?);
        let _ = sink.close_after_flush(CloseReason::SessionEnded);
        assert_eq!(rest(client).await?, ":server.test NOTICE :still here\r\n");
    }
    drop(line);
    assert_eq!(harness.finish().await?, (2, 1));
    Ok(())
}
