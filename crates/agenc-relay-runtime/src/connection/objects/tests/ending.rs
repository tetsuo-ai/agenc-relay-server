//! How connections end while objects are on their way.

use super::support::Asked;
use super::*;
use crate::budget::MemoryBudget;

/// Where the objects of a connection are when it ends.
#[derive(Clone, Copy, Debug)]
enum Stage {
    /// Lines of a request are missing.
    Unfinished,
    /// The state owner has a request, and others wait for it.
    Waiting,
    /// A request is on its way to the state owner.
    HandedOver,
    /// The answer and notices wait behind an object that the client does not read.
    Queued,
    /// The client has read a part of its answer.
    HalfRead,
}

const STAGES: [Stage; 5] = [
    Stage::Unfinished,
    Stage::Waiting,
    Stage::HandedOver,
    Stage::Queued,
    Stage::HalfRead,
];

/// Opens a connection and brings it so far. The state owner keeps the request that it got.
async fn connection_at(stage: Stage) -> TestResult<(Connection, Option<Asked>)> {
    let mut connection = Connection::with(Options {
        pipe: 100_000,
        ..Options::default()
    })
    .await?;
    if matches!(stage, Stage::Unfinished) {
        let lines = object_lines(1, &object(300_000))?;
        for line in lines.iter().take(30) {
            connection.send(line).await?;
        }
        connection.settle().await;
        return Ok((connection, None));
    }
    let length = if matches!(stage, Stage::HandedOver) {
        1
    } else {
        100_000
    };
    for number in 1..=3 {
        connection.send_object(number, &object(length)).await?;
    }
    connection.settle().await;
    if matches!(stage, Stage::HandedOver) {
        return Ok((connection, None));
    }
    let request = connection.request().await?;
    if matches!(stage, Stage::Queued) {
        connection.sink.notice(object(200_000).into());
    }
    if matches!(stage, Stage::Queued | Stage::HalfRead) {
        connection.answer(1, &object(300_000))?;
        connection.sink.notice(object(1_000).into());
        for _ in 0..10 {
            connection.read().await?;
        }
        connection.settle().await;
    }
    Ok((connection, Some(request)))
}

#[tokio::test(start_paused = true)]
async fn all_memory_comes_back_however_a_connection_ends() -> TestResult {
    type Ending = fn(&mut Connection);
    let endings: [(&str, Ending, CloseReason); 5] = [
        (
            "the client goes",
            |it| it.leave(),
            CloseReason::TransportLoss,
        ),
        (
            "the relay stops",
            |it| it.token.cancel(),
            CloseReason::Shutdown,
        ),
        (
            "an operator ends it",
            |it| it.sink.close_at_once(CloseReason::EndedByOperator),
            CloseReason::EndedByOperator,
        ),
        (
            "memory is short",
            |it| it.sink.close_at_once(CloseReason::Overload),
            CloseReason::Overload,
        ),
        (
            "the client quits",
            |it| drop(it.sink.close_after_flush(CloseReason::SessionEnded)),
            CloseReason::SessionEnded,
        ),
    ];
    for stage in STAGES {
        for (name, ending, reason) in endings {
            let (mut connection, request) = connection_at(stage).await?;
            let handed_over = match &request {
                Some(request) => request.memory.bytes(),
                None if matches!(stage, Stage::HandedOver) => 4_096,
                None => 0,
            };
            let memory = connection.sink.object_bytes();
            assert!(memory > 0, "{stage:?}");
            assert_eq!(connection.memory(), memory + handed_over, "{stage:?}");
            ending(&mut connection);
            let _rest = connection.read_to_end().await;
            let end = connection.end().await?;
            assert_eq!(end, reason, "{name}, {stage:?}");
            assert_eq!(connection.sink.object_bytes(), 0, "{name}, {stage:?}");
            // An answer or a notice that comes too late changes nothing.
            let answer = ServiceObject::new(object(1), None);
            connection.sink.answer(1, answer);
            connection.sink.notice(object(1).into());
            assert_eq!(connection.sink.object_bytes(), 0);
            drop(request);
            assert_eq!(connection.lost_memory(), 0, "{name}, {stage:?}");
        }
    }
    Ok(())
}

/// `QUIT` cuts an answer off after the line that is being written. The chat is written to its end.
#[tokio::test(start_paused = true)]
async fn a_client_that_quits_gets_the_last_lines_of_the_chat_and_no_more_of_its_answer()
-> TestResult {
    let mut connection = Connection::with(Options {
        pipe: 1_024,
        ..Options::default()
    })
    .await?;
    connection.send_object(1, &object(1)).await?;
    connection.request().await?;
    connection.answer(1, &object(655_360))?;
    connection.settle().await;
    for text in ["one", "two", "goodbye"] {
        connection.say(text)?;
    }
    let _flushed = connection.sink.close_after_flush(CloseReason::SessionEnded);
    let lines = connection.read_to_end().await?;
    let (first, chat) = lines.split_first().ok_or("no lines")?;
    assert!(first.starts_with(":relay.test CONV 1 655360 0 :"));
    let expected = ["one", "two", "goodbye"].map(|text| format!(":relay.test NOTICE * :{text}"));
    assert_eq!(chat, expected);
    assert_eq!(connection.end().await?, CloseReason::SessionEnded);
    Ok(())
}

/// A connection whose last lines wait because the client does not read them.
async fn closing_connection() -> TestResult<Connection> {
    let mut connection = Connection::with(Options {
        pipe: 1_024,
        ..Options::default()
    })
    .await?;
    // So many bytes wait behind the first request that the relay does not read any more.
    for (number, length) in [(1, 1), (2, 550_000), (3, 550_000)] {
        connection.send_object(number, &object(length)).await?;
    }
    connection.request().await?;
    connection.settle().await;
    for _ in 0..5 {
        connection.say(&"x".repeat(400))?;
    }
    let _flushed = connection.sink.close_after_flush(CloseReason::SessionEnded);
    Ok(connection)
}

/// The relay reads on until the last lines are written, whatever waited before.
#[tokio::test(start_paused = true)]
async fn a_connection_that_closes_still_reads() -> TestResult {
    let mut connection = closing_connection().await?;
    connection.send("PING :behind").await?;
    assert_eq!(connection.chat().await?, "PING behind");
    assert_eq!(connection.read_to_end().await?.len(), 5);
    Ok(())
}

/// Requests that come then are not carried out. So nobody looks at them, and they cannot cut off
/// the last lines either.
#[tokio::test(start_paused = true)]
async fn requests_on_a_connection_that_closes_are_ignored() -> TestResult {
    let mut connection = closing_connection().await?;
    for line in ["CONV 4 1 0 :AA", "CONV 9 1 0 :AA", "CONV nonsense"] {
        connection.send(line).await?;
    }
    connection.settle().await;
    assert_eq!(connection.memory(), 0);
    assert_eq!(connection.read_to_end().await?.len(), 5);
    assert_eq!(connection.end().await?, CloseReason::SessionEnded);
    assert!(connection.is_quiet());
    Ok(())
}

/// The reader may be in the middle of a line when the state owner ends the connection.
#[test]
fn a_request_that_is_complete_after_the_end_is_dropped() -> TestResult {
    let budget = Arc::new(MemoryBudget::new(1 << 20));
    let memory = BackingReservationPort::new(Arc::clone(&budget)).reserve(1)?;
    let objects = Objects::new();
    objects.end();
    let request = Joined {
        kind: Kind::Client,
        id: 1,
        object: Some(ServiceObject::new([0], Some(memory))),
    };
    objects.line_arrived(1, Some(request));
    assert_eq!((objects.memory_bytes(), budget.charged()), (0, 0));
    assert_eq!(objects.silence(), None);
    Ok(())
}

/// When the relay has no memory for a request, the state owner hears of it in its turn, and the
/// connection goes on.
#[tokio::test(start_paused = true)]
async fn a_request_without_memory_is_the_only_one_that_is_lost() -> TestResult {
    for (memory, length, is_kept) in [
        (8_192, 3_000, true),
        // For the first line, for the second part of the buffer, and to share what is complete.
        (4_095, 3_000, false),
        (70_000, 70_000, false),
        (8_191, 3_000, false),
    ] {
        let mut connection = Connection::with(Options {
            memory,
            ..Options::default()
        })
        .await?;
        connection.send_object(1, &object(length)).await?;
        connection.settle().await;
        let request = connection.next_request().await?;
        assert_eq!((request.number, request.object.is_some()), (1, is_kept));
        drop(request);
        assert_eq!(connection.memory(), 0);
        connection.sink.answer(1, ServiceObject::new([5], None));
        assert_eq!(connection.read_object().await?, (1, vec![5]));
        connection.send_object(2, &object(1)).await?;
        let request = connection.next_request().await?;
        assert_eq!(request.number, 2);
        assert_eq!(request.object.is_some(), memory >= 8_192, "{memory}");
    }
    Ok(())
}

/// The state owner is gone. Then nobody can take the requests of the client.
#[tokio::test(start_paused = true)]
async fn a_connection_ends_when_nobody_takes_its_requests() -> TestResult {
    let mut connection = Connection::open().await?;
    connection.requests.close();
    connection.send_object(1, &object(1)).await?;
    assert_eq!(connection.end().await?, CloseReason::Shutdown);
    Ok(())
}
