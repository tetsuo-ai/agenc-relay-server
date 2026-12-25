//! The bounds of the lines that one connection may have under way, and lines that are no
//! messages.

use agenc_relay_client_wire::{FramingError, MessageParseError, TagError};
use tokio::io::AsyncWriteExt as _;

use super::*;

#[tokio::test(start_paused = true)]
async fn a_line_that_nobody_takes_ends_the_connection_after_a_while()
-> Result<(), Box<dyn std::error::Error>> {
    let (sender, mut receiver) = mpsc::channel(1);
    let accepted = Arc::new(AtomicU64::new(0));
    let observed = Arc::clone(&accepted);
    let start = tokio::time::Instant::now();
    let task = tokio::spawn(run_reader_sequenced(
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
        (ReaderLimits::new(1, MAX_PARSED_ARENA_BYTES)?, "one"),
        (ReaderLimits::new(128, MAX_PHYSICAL_LINE_BYTES)?, &long),
    ] {
        let (sender, mut receiver) = mpsc::channel(128);
        let stream = format!("PING :{first}\r\nPING :two\r\n");
        let stream = std::io::Cursor::new(stream.into_bytes());
        let token = CancellationToken::root();
        let generation = ConnectionGeneration::new(7);
        let reader = run_reader(stream, generation, limits, sender, token.child()?);
        let reader = tokio::spawn(reader);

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
async fn consuming_a_line_releases_capacity_and_closed_inbox_wakes_paused_reader()
-> Result<(), Box<dyn std::error::Error>> {
    let (sender, mut receiver) = mpsc::channel(128);
    let task = tokio::spawn(run_reader(
        &b"PING :one\r\nPING :two\r\nPING :three\r\n"[..],
        ConnectionGeneration::new(7),
        ReaderLimits::new(1, MAX_PHYSICAL_LINE_BYTES)?,
        sender,
        CancellationToken::root(),
    ));
    let first = receiver.recv().await.ok_or("missing first line")?;
    tokio::time::advance(Duration::from_secs(29)).await;
    assert!(receiver.try_recv().is_err());
    assert!(!task.is_finished());
    drop(first);
    let second = receiver.recv().await.ok_or("missing second line")?;
    assert!(matches!(second, StateCoreMessage::Line { sequence: 2, .. }));
    drop(receiver);
    assert_eq!(task.await?, CloseReason::Shutdown);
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
    let reader = tokio::spawn(run_reader(
        std::io::Cursor::new(stream),
        ConnectionGeneration::new(7),
        ReaderLimits::new(8, MAX_PARSED_ARENA_BYTES)?,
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
        let reader = tokio::spawn(run_reader(
            transport,
            ConnectionGeneration::new(7),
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
    let reader = tokio::spawn(run_reader(
        transport,
        ConnectionGeneration::new(7),
        ReaderLimits::new(128, MAX_PHYSICAL_LINE_BYTES)?,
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

#[test]
fn reader_limits_follow_the_hard_maxima() {
    assert_eq!(ReaderLimits::DEFAULT.requests(), 32);
    assert_eq!(ReaderLimits::DEFAULT.arena_bytes(), 32_768);
    assert_eq!(
        ReaderLimits::new(0, 32_768).err(),
        Some(RuntimeError::InvalidValue)
    );
    assert_eq!(
        ReaderLimits::new(MAX_REQUESTS_PER_CONNECTION + 1, 32_768).err(),
        Some(RuntimeError::InvalidValue)
    );
    assert_eq!(
        ReaderLimits::new(1, MAX_PHYSICAL_LINE_BYTES - 1).err(),
        Some(RuntimeError::InvalidValue)
    );
    assert_eq!(
        ReaderLimits::new(1, MAX_PARSED_ARENA_BYTES + 1).err(),
        Some(RuntimeError::InvalidValue)
    );
    assert!(ReaderLimits::new(MAX_REQUESTS_PER_CONNECTION, MAX_PARSED_ARENA_BYTES).is_ok());
    assert_eq!(READ_STALL_BUDGET, Duration::from_secs(30));
    assert_eq!(READ_CHUNK_BYTES, 8_703);
}
