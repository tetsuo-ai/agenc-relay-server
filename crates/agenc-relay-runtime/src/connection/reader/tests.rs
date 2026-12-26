//! The bounds of the lines that one connection may have under way, and lines that are no
//! messages.

use agenc_relay_client_wire::{FramingError, MessageParseError, TagError};
use tokio::io::AsyncWriteExt as _;
use tokio::sync::mpsc;

use super::*;
use crate::runtime_config::RuntimeConfigSnapshot;
use crate::test_support::{golden_config, golden_parts, golden_snapshot};

fn limits(requests: usize, arena_bytes: usize) -> ReaderLimits {
    ReaderLimits {
        requests,
        arena_bytes,
    }
}

async fn read<R: AsyncRead + Unpin>(
    transport: R,
    limits: ReaderLimits,
    inbox: mpsc::Sender<StateCoreMessage>,
    token: CancellationToken,
) -> CloseReason {
    let generation = ConnectionGeneration::new(7);
    let accepted_lines = Arc::new(AtomicU64::new(0));
    run_reader(
        transport,
        generation,
        limits,
        None,
        inbox,
        token,
        accepted_lines,
    )
    .await
}

#[tokio::test(start_paused = true)]
async fn a_line_that_nobody_takes_ends_the_connection_after_a_while()
-> Result<(), Box<dyn std::error::Error>> {
    let (sender, mut receiver) = mpsc::channel(1);
    let accepted = Arc::new(AtomicU64::new(0));
    let observed = Arc::clone(&accepted);
    let start = tokio::time::Instant::now();
    let task = tokio::spawn(run_reader(
        &b"PING :one\r\nPING :two\r\nPING :three\r\n"[..],
        ConnectionGeneration::new(7),
        ReaderLimits::DEFAULT,
        None,
        sender,
        CancellationToken::root(),
        accepted,
    ));
    assert_eq!(task.await?, CloseReason::ReadStall);
    assert_eq!(tokio::time::Instant::now() - start, READ_STALL_BUDGET);
    assert_eq!(observed.load(Ordering::Relaxed), 1);
    assert_eq!(
        line(receiver.try_recv()?),
        Some((1, "one".to_owned(), None))
    );
    assert!(receiver.try_recv().is_err());
    Ok(())
}

/// How long the state owner needs for a line is not up to the client, so its next lines may wait
/// for any time.
#[tokio::test(start_paused = true)]
async fn a_line_beyond_a_limit_waits_until_an_earlier_one_is_answered()
-> Result<(), Box<dyn std::error::Error>> {
    let long = "a".repeat(MAX_PHYSICAL_LINE_BYTES - 8);
    for (limits, first) in [
        (limits(1, 131_072), "one"),
        (limits(128, MAX_PHYSICAL_LINE_BYTES), &long),
    ] {
        let (sender, mut receiver) = mpsc::channel(128);
        let stream = format!("PING :{first}\r\nPING :two\r\n");
        let stream = std::io::Cursor::new(stream.into_bytes());
        let token = CancellationToken::root();
        let reader = tokio::spawn(read(stream, limits, sender, token.child()?));

        let unanswered = receiver.recv().await.ok_or("no first line")?;
        tokio::time::sleep(100 * READ_STALL_BUDGET).await;
        assert!(receiver.try_recv().is_err());
        assert!(!reader.is_finished());

        assert_eq!(line(unanswered), Some((1, first.to_owned(), None)));
        let next = receiver.recv().await.and_then(line);
        assert_eq!(next, Some((2, "two".to_owned(), None)));
        token.cancel();
        reader.await?;
    }
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn a_reader_that_waits_goes_on_after_an_answer_and_stops_without_a_state_owner()
-> Result<(), Box<dyn std::error::Error>> {
    let (sender, mut receiver) = mpsc::channel(128);
    let task = tokio::spawn(read(
        &b"PING :one\r\nPING :two\r\nPING :three\r\n"[..],
        limits(1, MAX_PHYSICAL_LINE_BYTES),
        sender,
        CancellationToken::root(),
    ));
    let first = receiver.recv().await.ok_or("no first line")?;
    tokio::time::advance(Duration::from_secs(29)).await;
    assert!(receiver.try_recv().is_err());
    assert!(!task.is_finished());
    drop(first);
    let second = receiver.recv().await.ok_or("no second line")?;
    assert!(matches!(second, StateCoreMessage::Line { sequence: 2, .. }));
    drop(receiver);
    assert_eq!(task.await?, CloseReason::Shutdown);
    Ok(())
}

/// What is under way stays, even if it is more than the new limit.
#[tokio::test(start_paused = true)]
async fn a_reload_changes_how_much_a_client_can_have_under_way()
-> Result<(), Box<dyn std::error::Error>> {
    let handle = RuntimeConfigHandle::new(golden_snapshot("AgenC", None)?);
    let allow = |requests| -> Result<(), Box<dyn std::error::Error>> {
        let mut parts = golden_parts("AgenC", None)?;
        parts.connection_limits.reader = limits(requests, MAX_PHYSICAL_LINE_BYTES);
        let next = RuntimeConfigSnapshot::from_parts(golden_config()?, parts);
        handle.publish(Arc::new(next));
        Ok(())
    };
    let (sender, mut receiver) = mpsc::channel(128);
    let (mut client, transport) = tokio::io::duplex(1_024);
    let token = CancellationToken::root();
    let reader = tokio::spawn(run_reader(
        transport,
        ConnectionGeneration::new(7),
        ReaderLimits::DEFAULT,
        Some(handle.clone()),
        sender,
        token.child()?,
        Arc::default(),
    ));
    client.write_all(b"PING :one\r\nPING :two\r\n").await?;
    let one = receiver.recv().await.ok_or("no first line")?;
    let two = receiver.recv().await.ok_or("no second line")?;

    allow(1)?;
    client.write_all(b"PING :three\r\n").await?;
    drop(one);
    tokio::time::sleep(READ_STALL_BUDGET).await;
    assert!(receiver.try_recv().is_err());
    drop(two);
    let three = receiver.recv().await.ok_or("no third line")?;

    allow(2)?;
    client.write_all(b"PING :four\r\n").await?;
    let four = tokio::time::timeout(READ_STALL_BUDGET, receiver.recv()).await?;
    let expected = Some((4, "four".to_owned(), None));
    assert_eq!(four.and_then(line), expected);
    drop(three);
    token.cancel();
    reader.await?;
    Ok(())
}

/// A line as StateCore gets it: its number, what it says, and its fault.
type Line = (u64, String, Option<MessageParseError>);

fn line(message: StateCoreMessage) -> Option<Line> {
    let StateCoreMessage::Line {
        sequence, message, ..
    } = message
    else {
        return None;
    };
    let text = message.parameters().concat();
    Some((sequence, text, message.fault()))
}

#[tokio::test]
async fn a_line_that_is_no_message_is_passed_on_in_its_place()
-> Result<(), Box<dyn std::error::Error>> {
    let (sender, mut receiver) = mpsc::channel(8);
    let too_long = format!("PING :{}\r\n", "a".repeat(3 * MAX_PHYSICAL_LINE_BYTES));
    let stream = [
        b"PING :one\r\n   \r\n\r\n@a;a PING :two\r\n",
        too_long.as_bytes(),
        b"PING :\xff\r\nPING :three\r\nPING :cut",
    ]
    .concat();
    let token = CancellationToken::root();
    let reader = tokio::spawn(read(
        std::io::Cursor::new(stream),
        limits(8, 131_072),
        sender,
        token.child()?,
    ));
    let duplicate = MessageParseError::Tags(TagError::DuplicateKey);
    let framing = MessageParseError::Framing;
    for (sequence, text, fault) in [
        (1, "one", None),
        (2, "", Some(duplicate)),
        (3, "", Some(framing(FramingError::LineTooLong))),
        (4, "", Some(framing(FramingError::InvalidUtf8))),
        (5, "three", None),
        (6, "", Some(MessageParseError::EndOfStream)),
    ] {
        let received = receiver.recv().await.and_then(line);
        assert_eq!(received, Some((sequence, text.to_owned(), fault)));
    }
    token.cancel();
    reader.await?;
    Ok(())
}

/// StateCore still has something to say, so the reader does not end the connection.
#[tokio::test(start_paused = true)]
async fn the_reader_waits_after_the_last_line_until_the_connection_is_closed()
-> Result<(), Box<dyn std::error::Error>> {
    let framing = MessageParseError::Framing;
    for (rest, text, fault, reason) in [
        (
            "QUIT :two\r\nPING :three\r\n",
            "two",
            None,
            CloseReason::SessionEnded,
        ),
        (
            "",
            "",
            Some(MessageParseError::EndOfStream),
            CloseReason::TransportLoss,
        ),
        (
            "PING :two\nPING :three\r\n",
            "",
            Some(framing(FramingError::BareLineFeed)),
            CloseReason::ProtocolError,
        ),
        (
            "PING\r:two\r\nPING :three\r\n",
            "",
            Some(framing(FramingError::BareCarriageReturn)),
            CloseReason::ProtocolError,
        ),
        (
            "PING :\0",
            "",
            Some(framing(FramingError::EmbeddedNul)),
            CloseReason::ProtocolError,
        ),
    ] {
        let (sender, mut receiver) = mpsc::channel(8);
        let (mut client, transport) = tokio::io::duplex(64);
        let token = CancellationToken::root();
        let reader = tokio::spawn(read(
            transport,
            ReaderLimits::DEFAULT,
            sender,
            token.child()?,
        ));
        client.write_all(b"PING :one\r\n").await?;
        client.write_all(rest.as_bytes()).await?;
        client.write_all(&[b'a'; 1_000]).await?;
        drop(client);
        let first = receiver.recv().await.and_then(line);
        assert_eq!(first, Some((1, "one".to_owned(), None)));
        let last = receiver.recv().await.and_then(line);
        assert_eq!(last, Some((2, text.to_owned(), fault)));
        tokio::time::sleep(READ_STALL_BUDGET).await;
        assert!(!reader.is_finished());
        token.cancel();
        assert_eq!(reader.await?, reason);
        assert!(receiver.recv().await.is_none());
    }
    Ok(())
}

#[tokio::test]
async fn a_line_in_pieces_that_fills_the_arena_lets_the_next_ones_follow()
-> Result<(), Box<dyn std::error::Error>> {
    let (sender, mut receiver) = mpsc::channel(128);
    let text = "c".repeat(MAX_PHYSICAL_LINE_BYTES - 8);
    let stream = format!("PING :{text}\r\n{}", "PING :next\r\n".repeat(31));
    let (mut client, transport) = tokio::io::duplex(16);
    let token = CancellationToken::root();
    let reader = tokio::spawn(read(
        transport,
        limits(128, MAX_PHYSICAL_LINE_BYTES),
        sender,
        token.child()?,
    ));
    let send = async {
        client.write_all(stream.as_bytes()).await?;
        drop(client);
        Ok::<_, std::io::Error>(())
    };
    let receive = async {
        let mut lengths = Vec::new();
        while let Some((_, text, None)) = receiver.recv().await.and_then(line) {
            lengths.push(text.len());
        }
        lengths
    };
    let (sent, lengths) = tokio::join!(send, receive);
    sent?;
    let mut expected = vec![4; 32];
    expected[0] = text.len();
    assert_eq!(lengths, expected);
    token.cancel();
    reader.await?;
    Ok(())
}
