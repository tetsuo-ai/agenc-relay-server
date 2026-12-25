//! The same over a WebSocket, whose messages are whole lines.

use agenc_relay_client_wire::WebSocketSubprotocol;

use super::support::browse;
use super::*;
use crate::budget::MemoryBudget;
use crate::wss::{WssBuffers, WssStream};

#[tokio::test(start_paused = true)]
async fn a_browser_sends_requests_and_gets_answers_beside_the_chat() -> TestResult {
    let options = Options {
        pipe: 1_024,
        ..Options::default()
    };
    let (client, page) = tokio::io::duplex(options.pipe);
    let (browser, socket) = tokio::io::duplex(options.pipe);
    let browser = tokio::spawn(async { browse(page, browser).await.is_ok() });
    let buffers =
        WssBuffers::reserve(WebSocketSubprotocol::TextIrcv3, &MemoryBudget::new(1 << 20))?;
    let relay = WssStream::new(socket, buffers);
    let mut connection = Connection::over(relay, client, options).await?;

    let bytes = object(655_360);
    for (index, line) in object_lines(1, &bytes)?.iter().enumerate() {
        connection.send(line).await?;
        if index % 10 == 0 {
            connection.send(&format!("PING :{index}")).await?;
            assert_eq!(connection.chat().await?, format!("PING {index}"));
        }
    }
    assert_eq!(*connection.request().await?.bytes, *bytes);

    connection.answer(1, &bytes)?;
    connection.settle().await;
    connection.say("in between")?;
    let mut lines = Vec::new();
    for _ in 0..8 {
        lines.push(connection.read().await?.ok_or("end")?);
    }
    let of_chat = lines.iter().filter(|line| line.contains(" NOTICE "));
    assert_eq!(of_chat.count(), 1, "{lines:.60?}");
    connection.sink.close_at_once(CloseReason::SessionEnded);
    let rest = connection.read_to_end().await?;
    assert!(rest.len() < 5, "the rest of the answer is dropped");
    assert!(browser.await?, "the relay closes the WebSocket");
    assert_eq!(connection.end().await?, CloseReason::SessionEnded);
    Ok(())
}
