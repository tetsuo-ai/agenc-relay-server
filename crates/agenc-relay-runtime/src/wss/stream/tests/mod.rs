#![forbid(unsafe_code)]
//! What a client and the relay see of each other through the frames of a WebSocket.

use super::*;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn frame(fin: bool, opcode: u8, payload: &[u8]) -> Vec<u8> {
    let mut result = vec![if fin { 0x80 | opcode } else { opcode }];
    if payload.len() < 126 {
        result.push(0x80 | payload.len() as u8);
    } else {
        result.push(0xfe);
        result.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    }
    let mask = [11, 22, 33, 44];
    result.extend_from_slice(&mask);
    result.extend(
        payload
            .iter()
            .zip(mask.iter().cycle())
            .map(|(byte, mask)| byte ^ mask),
    );
    result
}

#[tokio::test]
async fn a_message_is_a_line_in_both_directions_and_the_memory_is_given_back() -> TestResult {
    for (protocol, opcode) in [
        (WebSocketSubprotocol::TextIrcv3, 1),
        (WebSocketSubprotocol::BinaryIrcv3, 2),
    ] {
        let budget = MemoryBudget::new(1_048_576);
        let (mut peer, transport) = tokio::io::duplex(32_768);
        let mut stream = WssStream::new(transport, WssBuffers::reserve(protocol, &budget)?);
        let charge = budget.charged();
        assert_eq!(charge, 57_344);
        for line in [b"CAP LS 302".as_slice(), b"NICK name", b"USER u 0 * :Name"] {
            peer.write_all(&frame(true, opcode, line)).await?;
        }
        // A reader can also have less room than a line needs.
        for byte in b"CAP LS 302\r\nNICK name\r\n" {
            assert_eq!(stream.read_u8().await?, *byte);
        }
        let mut received = [0; 32];
        let length = stream.read(&mut received).await?;
        assert_eq!(&received[..length], b"USER u 0 * :Name\r\n");
        stream.write_all(b":server NOTICE * :hello\r\n").await?;
        stream.flush().await?;
        let mut output = [0_u8; 25];
        peer.read_exact(&mut output).await?;
        assert_eq!(&output[..2], &[0x80 | opcode, 23]);
        assert_eq!(&output[2..], b":server NOTICE * :hello");
        drop(stream);
        assert_eq!(budget.charged(), 0);
    }
    Ok(())
}

#[tokio::test]
async fn a_ping_between_the_parts_of_a_message_is_answered() -> TestResult {
    let budget = MemoryBudget::new(1_048_576);
    let (mut peer, transport) = tokio::io::duplex(32_768);
    let mut stream = WssStream::new(
        transport,
        WssBuffers::reserve(WebSocketSubprotocol::TextIrcv3, &budget)?,
    );
    peer.write_all(&frame(false, 1, b"PRIVMSG #c :\xe2"))
        .await?;
    peer.write_all(&frame(true, 9, b"ping")).await?;
    peer.write_all(&frame(true, 0, b"\x82\xac")).await?;
    let mut output = [0_u8; 17];
    stream.read_exact(&mut output).await?;
    assert_eq!(&output, b"PRIVMSG #c :\xe2\x82\xac\r\n");
    let mut pong = [0_u8; 6];
    peer.read_exact(&mut pong).await?;
    assert_eq!(&pong, b"\x8a\x04ping");
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn the_time_for_a_control_frame_ends_when_the_client_has_it() -> TestResult {
    let budget = MemoryBudget::new(1_048_576);
    let (mut peer, transport) = tokio::io::duplex(32_768);
    let mut stream = WssStream::new(
        transport,
        WssBuffers::reserve(WebSocketSubprotocol::TextIrcv3, &budget)?,
    );
    for _ in 0..2 {
        peer.write_all(&frame(true, 9, b"")).await?;
        peer.write_all(&frame(true, 1, b"PING x")).await?;
        assert_eq!(stream.read(&mut [0; 8]).await?, 8);
        tokio::time::advance(2 * WRITE_STALL_BUDGET).await;
        stream.write_all(b"PONG x\r\n").await?;
    }
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn a_line_arrives_behind_any_number_of_other_frames() -> TestResult {
    let budget = MemoryBudget::new(1_048_576);
    let (mut peer, transport) = tokio::io::duplex(32_768);
    let mut stream = WssStream::new(
        transport,
        WssBuffers::reserve(WebSocketSubprotocol::TextIrcv3, &budget)?,
    );
    peer.write_all(&frame(true, 10, b"").repeat(1_000)).await?;
    peer.write_all(&frame(true, 1, b"PING x")).await?;
    let mut line = [0; 8];
    tokio::time::timeout(WRITE_STALL_BUDGET, stream.read(&mut line)).await??;
    assert_eq!(&line, b"PING x\r\n");
    Ok(())
}

#[tokio::test]
async fn a_client_that_breaks_the_rules_gets_a_close_code() -> TestResult {
    for (bytes, fault, code) in [
        (vec![0x81, 0], WebSocketClose::Protocol, 1002_u16),
        (frame(true, 1, b"\xff"), WebSocketClose::InvalidUtf8, 1007),
        (
            vec![0x81, 0xfe, 0x21, 0xfe, 0, 0, 0, 0],
            WebSocketClose::TooLarge,
            1009,
        ),
    ] {
        let budget = MemoryBudget::new(1_048_576);
        let (mut peer, transport) = tokio::io::duplex(32_768);
        let mut stream = WssStream::new(
            transport,
            WssBuffers::reserve(WebSocketSubprotocol::TextIrcv3, &budget)?,
        );
        peer.write_all(&bytes).await?;
        let ends = [
            stream.read(&mut [0]).await.err(),
            stream.write_all(b"PING x\r\n").await.err(),
        ];
        for end in ends {
            let end = end.and_then(io::Error::into_inner).ok_or("no fault")?;
            assert_eq!(end.downcast_ref(), Some(&fault));
        }
        let mut close = [0_u8; 4];
        peer.read_exact(&mut close).await?;
        assert_eq!(&close[..2], &[0x88, 2]);
        assert_eq!(&close[2..], &code.to_be_bytes());
    }
    Ok(())
}

#[tokio::test]
async fn a_close_of_the_client_gets_the_same_close_before_the_stream_ends() -> TestResult {
    let budget = MemoryBudget::new(1_048_576);
    let (mut peer, transport) = tokio::io::duplex(32_768);
    let mut stream = WssStream::new(
        transport,
        WssBuffers::reserve(WebSocketSubprotocol::TextIrcv3, &budget)?,
    );
    peer.write_all(&frame(true, 8, b"\x03\xe8bye")).await?;
    assert_eq!(stream.read(&mut [0]).await?, 0);
    let mut reply = [0_u8; 7];
    peer.read_exact(&mut reply).await?;
    assert_eq!(&reply, b"\x88\x05\x03\xe8bye");
    Ok(())
}

#[tokio::test]
async fn a_client_can_also_leave_without_a_close() -> TestResult {
    let budget = MemoryBudget::new(1_048_576);
    for sent in [&b""[..], b"\x81", b"\x81\x86\0\0\0\0PING"] {
        let (mut peer, transport) = tokio::io::duplex(32_768);
        let mut stream = WssStream::new(
            transport,
            WssBuffers::reserve(WebSocketSubprotocol::TextIrcv3, &budget)?,
        );
        peer.write_all(sent).await?;
        drop(peer);
        let read = tokio::time::timeout(WRITE_STALL_BUDGET, stream.read(&mut [0; 8])).await?;
        assert_eq!(read?, 0);
    }
    Ok(())
}

#[tokio::test]
async fn a_stream_without_memory_or_with_a_cancelled_reader_keeps_none() -> TestResult {
    let insufficient = MemoryBudget::new(1);
    assert!(matches!(
        WssBuffers::reserve(WebSocketSubprotocol::TextIrcv3, &insufficient),
        Err(RuntimeError::MemoryExhausted)
    ));
    assert_eq!(insufficient.charged(), 0);
    let budget = MemoryBudget::new(1_048_576);
    let (_peer, transport) = tokio::io::duplex(1);
    let mut stream = WssStream::new(
        transport,
        WssBuffers::reserve(WebSocketSubprotocol::TextIrcv3, &budget)?,
    );
    let task = tokio::spawn(async move { stream.read(&mut [0]).await });
    task.abort();
    assert!(task.await.is_err());
    assert_eq!(budget.charged(), 0);
    Ok(())
}

struct FlushStall;
impl AsyncRead for FlushStall {
    fn poll_read(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        _: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Poll::Pending
    }
}
impl AsyncWrite for FlushStall {
    fn poll_write(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        Poll::Ready(Ok(bytes.len()))
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Pending
    }
    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Pending
    }
}

#[tokio::test]
async fn a_client_has_to_take_a_control_frame_in_time() -> TestResult {
    let budget = MemoryBudget::new(1_048_576);
    let mut stream = WssStream::new(
        FlushStall,
        WssBuffers::reserve(WebSocketSubprotocol::TextIrcv3, &budget)?,
    );
    stream.close(1002)?;
    stream
        .control_timer
        .as_mut()
        .reset(Instant::now() + std::time::Duration::from_millis(1));
    let result =
        tokio::time::timeout(std::time::Duration::from_secs(1), stream.read(&mut [0])).await?;
    assert_eq!(
        result.err().map(|error| error.kind()),
        Some(io::ErrorKind::TimedOut)
    );
    Ok(())
}

/// Otherwise the client reads the close as a part of the frame before it.
#[tokio::test(start_paused = true)]
async fn a_frame_that_has_begun_is_finished_before_the_stream_closes() -> TestResult {
    let budget = MemoryBudget::new(1_048_576);
    let (mut peer, transport) = tokio::io::duplex(3);
    let mut stream = WssStream::new(
        transport,
        WssBuffers::reserve(WebSocketSubprotocol::TextIrcv3, &budget)?,
    );
    let ping = frame(true, 9, b"ping");
    let mut byte = [0];
    let answer = async { tokio::join!(peer.write_all(&ping), stream.read(&mut byte)) };
    let answered = tokio::time::timeout(std::time::Duration::from_secs(1), answer).await;
    assert!(answered.is_err(), "only a part of the answer fits");
    let mut received = Vec::new();
    let (read, closed) = tokio::join!(peer.read_to_end(&mut received), stream.shutdown());
    read?;
    closed?;
    assert_eq!(received, b"\x8a\x04ping\x88\x02\x03\xe8");
    Ok(())
}

/// Otherwise the socket is closed with something unread, and the client can lose the last lines.
#[tokio::test(start_paused = true)]
async fn what_a_client_sends_after_the_close_is_read_up_to_its_end() -> TestResult {
    let budget = MemoryBudget::new(1_048_576);
    let patience = std::time::Duration::from_secs(1);
    let begins = b"\x81\x86";
    let breaks_the_rules = b"\x81\x06";
    for frame in [begins, breaks_the_rules] {
        let (mut peer, transport) = tokio::io::duplex(4);
        let mut stream = WssStream::new(
            transport,
            WssBuffers::reserve(WebSocketSubprotocol::TextIrcv3, &budget)?,
        );
        peer.write_all(frame).await?;
        let read = tokio::time::timeout(patience, stream.read(&mut [0; 8])).await;
        assert!(!matches!(read, Ok(Ok(_))), "it is no line");
        stream.shutdown().await?;
        let send = async {
            peer.write_all(&[0; 1_000]).await?;
            peer.shutdown().await
        };
        let mut rest = [0; 8];
        let both = async { tokio::join!(send, stream.read(&mut rest)) };
        let (sent, read) = tokio::time::timeout(patience, both).await?;
        sent?;
        assert_eq!(read?, 0);
    }
    Ok(())
}
