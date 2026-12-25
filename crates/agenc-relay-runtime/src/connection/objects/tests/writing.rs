//! What a client gets.

use super::support::RELAY;
use super::*;

/// The longest line of an object, with its line break.
const LONGEST_LINE: usize = 8_260;

/// A connection on which hardly anything is on its way before the client reads.
async fn narrow() -> TestResult<Connection> {
    Connection::with(Options {
        pipe: 1_024,
        ..Options::default()
    })
    .await
}

/// Sends the first request, takes it, and answers it.
async fn ask(connection: &mut Connection, answer: &[u8]) -> TestResult {
    connection.send_object(1, &object(1)).await?;
    let request = connection.request().await?;
    connection.answer(request.number, answer)
}

fn is_object_line(line: &str) -> bool {
    line.starts_with(":relay.test CONV ")
}

#[tokio::test(start_paused = true)]
async fn an_answer_arrives_in_full_lines() -> TestResult {
    let mut connection = Connection::open().await?;
    let answer = object(655_360);
    ask(&mut connection, &answer).await?;
    let expected = object_lines(1, &answer)?;
    for line in expected {
        assert!(line.len() + RELAY.len() + 4 <= LONGEST_LINE);
        assert_eq!(connection.read().await?, Some(format!(":{RELAY} {line}")));
    }
    connection.settle().await;
    assert_eq!(
        (connection.memory(), connection.sink.object_bytes()),
        (0, 0)
    );
    Ok(())
}

/// Even if the client does not read what follows.
#[tokio::test(start_paused = true)]
async fn an_object_takes_no_memory_once_its_last_line_is_in_the_socket() -> TestResult {
    let mut connection = Connection::with(Options {
        pipe: 100,
        ..Options::default()
    })
    .await?;
    ask(&mut connection, &object(200)).await?;
    connection.settle().await;
    connection.say(&"x".repeat(400))?;
    assert_ne!(
        (connection.memory(), connection.sink.object_bytes()),
        (0, 0)
    );
    assert_eq!(connection.read_object().await?, (1, object(200)));
    connection.settle().await;
    assert_eq!(
        (connection.memory(), connection.sink.object_bytes()),
        (0, 0)
    );
    connection.read_chat().await?;
    Ok(())
}

/// Lines of the chat that come during an answer pass it one by one.
#[tokio::test(start_paused = true)]
async fn an_object_and_the_chat_take_turns_line_by_line() -> TestResult {
    let mut connection = narrow().await?;
    ask(&mut connection, &object(600_000)).await?;
    for _ in 0..5 {
        assert!(is_object_line(&connection.read().await?.ok_or("end")?));
    }
    connection.settle().await;
    for number in 0..10 {
        connection.say(&number.to_string())?;
    }
    let mut order = Vec::new();
    for _ in 0..24 {
        order.push(is_object_line(&connection.read().await?.ok_or("end")?));
    }
    // One line was already being written when the first one of the chat came.
    let mut expected = vec![true];
    expected.extend([false, true].repeat(10));
    expected.extend([true; 3]);
    assert_eq!(order, expected);
    Ok(())
}

/// The same for a line that comes alone: at most the one that is being written is before it.
#[tokio::test(start_paused = true)]
async fn a_line_of_the_chat_waits_for_no_more_than_one_line_of_an_object() -> TestResult {
    let mut connection = narrow().await?;
    ask(&mut connection, &object(600_000)).await?;
    for number in 0..30 {
        connection.settle().await;
        connection.say(&number.to_string())?;
        assert!(is_object_line(&connection.read().await?.ok_or("end")?));
        let line = connection.read_chat().await?;
        assert_eq!(line, format!(":{RELAY} NOTICE * :{number}"));
    }
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn one_notice_says_that_something_changed_when_too_many_wait() -> TestResult {
    let changed = changed();
    for (count, length) in [(64, 1), (4, 65_536)] {
        let mut connection = narrow().await?;
        // It fills the pipe. So everything behind it waits.
        connection.sink.notice(object(10_000).into());
        connection.settle().await;
        for _ in 0..count {
            connection.sink.notice(object(length).into());
        }
        assert_eq!(connection.read_object().await?, (0, object(10_000)));
        for _ in 0..count {
            assert_eq!(connection.read_object().await?, (0, object(length)));
        }

        connection.sink.notice(object(10_000).into());
        connection.settle().await;
        for _ in 0..count {
            connection.sink.notice(object(length).into());
        }
        // One byte more is too much.
        connection.sink.notice(object(1).into());
        // The first one is on its way and stays.
        assert_eq!(connection.read_object().await?, (0, object(10_000)));
        assert_eq!(connection.read_object().await?, (0, changed.to_vec()));
        connection.say("end")?;
        assert_eq!(connection.read_chat().await?, ":relay.test NOTICE * :end");
        assert_eq!(connection.memory(), 0);
    }
    Ok(())
}

/// Without memory for a notice a client gets to know that there was one.
#[tokio::test(start_paused = true)]
async fn a_notice_without_memory_becomes_the_one_for_all() -> TestResult {
    let mut connection = Connection::with(Options {
        memory: 20_000,
        ..Options::default()
    })
    .await?;
    connection.sink.notice(object(5_000).into());
    connection.sink.notice(object(5_000).into());
    connection.sink.notice(object(5_000).into());
    assert_eq!(connection.memory(), 0);
    assert_eq!(connection.read_object().await?, (0, changed().to_vec()));
    connection.sink.notice(object(5_000).into());
    assert_eq!(connection.read_object().await?, (0, object(5_000)));
    Ok(())
}

/// The answer is the one that a client asked for. So no notice takes its place.
#[tokio::test(start_paused = true)]
async fn an_answer_stays_when_notices_are_replaced() -> TestResult {
    let mut connection = narrow().await?;
    connection.sink.notice(object(10_000).into());
    ask(&mut connection, &object(7)).await?;
    for _ in 0..65 {
        connection.sink.notice(object(1).into());
    }
    assert_eq!(connection.read_object().await?, (0, object(10_000)));
    assert_eq!(connection.read_object().await?, (1, object(7)));
    assert_eq!(connection.read_object().await?, (0, changed().to_vec()));
    Ok(())
}

/// The chat closes a client that does not read when too much waits for it. Objects do not count.
#[tokio::test(start_paused = true)]
async fn objects_are_not_part_of_the_waiting_output_of_the_chat() -> TestResult {
    let mut connection = narrow().await?;
    ask(&mut connection, &object(655_360)).await?;
    for _ in 0..64 {
        connection.sink.notice(object(4_096).into());
    }
    let snapshot = connection.sink.queue_snapshot();
    assert_eq!(snapshot.queued_bytes(), 0);
    assert!(connection.sink.object_bytes() > 655_360 + 64 * 4_096);
    for _ in 0..2_000 {
        connection.say("text")?;
    }
    connection.settle().await;
    assert!(!connection.running.is_finished());
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn a_client_that_reads_nothing_for_30_seconds_is_closed() -> TestResult {
    let mut connection = narrow().await?;
    ask(&mut connection, &object(655_360)).await?;
    let started = Instant::now();
    // One line each 29 seconds is slow, but it goes on.
    for _ in 0..5 {
        tokio::time::sleep(Duration::from_secs(29)).await;
        assert!(is_object_line(&connection.read().await?.ok_or("end")?));
    }
    assert!(!connection.running.is_finished());
    assert_eq!(connection.end().await?, CloseReason::WriteStall);
    assert_eq!(started.elapsed().as_secs(), 5 * 29 + 30);
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn an_answer_to_nothing_ends_the_connection() -> TestResult {
    for (number, asks, length) in [(1, false, 1), (2, true, 1), (0, true, 1), (1, true, 0)] {
        let mut connection = Connection::open().await?;
        if asks {
            connection.send_object(1, &object(1)).await?;
            connection.request().await?;
        }
        let answer = ServiceObject::new(object(length), None);
        connection.sink.answer(number, answer);
        assert_eq!(connection.end().await?, CloseReason::Internal, "{number}");
    }
    // A second answer is one too many as well.
    let mut connection = Connection::open().await?;
    ask(&mut connection, &object(1)).await?;
    connection.answer(1, &object(1))?;
    assert_eq!(connection.end().await?, CloseReason::Internal);
    Ok(())
}

/// Nobody can send requests before the state owner allows it, but notices do not depend on that.
#[tokio::test(start_paused = true)]
async fn a_client_without_requests_gets_notices() -> TestResult {
    let mut connection = Connection::with(Options {
        allowance: 0,
        ..Options::default()
    })
    .await?;
    connection.sink.notice(object(1).into());
    assert_eq!(connection.read_object().await?, (0, object(1)));
    Ok(())
}
