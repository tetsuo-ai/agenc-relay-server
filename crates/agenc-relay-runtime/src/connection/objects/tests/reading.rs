//! What a client sends.

use super::support::{CONNECTION, LINE};
use super::*;

#[tokio::test(start_paused = true)]
async fn a_request_of_one_line_passes_between_lines_of_the_chat() -> TestResult {
    let mut connection = Connection::open().await?;
    connection.send("PING :before").await?;
    connection.send_object(1, &object(3)).await?;
    connection.send("PING :after").await?;

    assert_eq!(connection.chat().await?, "PING before");
    assert_eq!(connection.chat().await?, "PING after");
    let request = connection.next_request().await?;
    assert_eq!((request.generation, request.number), (CONNECTION, 1));
    let (bytes, memory) = request.object.ok_or("lost")?.into_parts();
    assert_eq!(*bytes, *object(3));
    assert_eq!(memory.map(|memory| memory.bytes()), Some(4_096));
    assert!(connection.is_quiet());
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn lines_of_the_chat_may_stand_between_a_hundred_lines_of_a_request() -> TestResult {
    let mut connection = Connection::open().await?;
    let bytes = object(100 * LINE - 1);
    let lines = object_lines(1, &bytes)?;
    assert_eq!(lines.len(), 100);
    for (index, line) in lines.iter().enumerate() {
        connection.send(line).await?;
        connection.send(&format!("PING :{index}")).await?;
        assert_eq!(connection.chat().await?, format!("PING {index}"));
    }
    let request = connection.request().await?;
    assert_eq!((request.number, &*request.bytes), (1, &*bytes));
    Ok(())
}

/// Lines of the chat that the state owner has not taken yet do not hold a request back.
#[tokio::test(start_paused = true)]
async fn a_request_needs_no_room_among_the_lines_of_the_chat() -> TestResult {
    const LINES: usize = crate::connection::ReaderLimits::DEFAULT.requests;
    let mut connection = Connection::open().await?;
    for number in 1..=LINES {
        connection.send(&format!("PING :{number}")).await?;
    }
    connection.send_object(1, &object(LINE)).await?;
    assert_eq!(connection.request().await?.number, 1);
    connection.send("PING :one too many").await?;
    for number in 1..=LINES {
        assert_eq!(connection.chat().await?, format!("PING {number}"));
    }
    assert_eq!(connection.chat().await?, "PING one too many");
    Ok(())
}

/// As every other line it may begin with spaces and be written in small letters.
#[tokio::test(start_paused = true)]
async fn the_command_is_recognised_as_in_every_line() -> TestResult {
    let mut connection = Connection::open().await?;
    for (number, line) in ["CONV 1 1 0 :AA", "  CONV 2 1 0 :AA", "conv 3 1 0 :AA"]
        .iter()
        .enumerate()
    {
        connection.send(line).await?;
        let request = connection.request().await?;
        assert_eq!(usize::try_from(request.number)?, number + 1);
        connection.answer(request.number, &[0])?;
    }
    for line in ["CONVOY 4 1 0 :AA", "CON 4 1 0 :AA"] {
        connection.send(line).await?;
        assert_eq!(connection.chat().await?, line.replace(':', ""));
    }
    Ok(())
}

/// Each of these comes after a complete request and after the first line of the next one.
#[tokio::test(start_paused = true)]
async fn a_wrong_line_ends_the_connection() -> TestResult {
    let next = object_lines(2, &object(3 * LINE))?;
    let [first, second, third] = next.as_slice() else {
        return Err("three lines".into());
    };
    let short = object_lines(2, &object(2 * LINE - 1))?;
    let short = short.last().ok_or("no line")?;
    let another_total = second.replace("18432", "18431");
    let not_base64url = format!("{}+", second.get(..second.len() - 1).ok_or("line")?);
    for (name, line) in [
        ("a line again", first.as_str()),
        ("a line left out", third),
        ("another total", &another_total),
        ("another object", "CONV 3 1 0 :AA"),
        ("a notice", "CONV 0 1 0 :AA"),
        ("too few bytes", "CONV 2 18432 6144 :AA"),
        ("the line of a shorter object", short),
        ("not base64url", &not_base64url),
        ("padding", "CONV 2 18432 6144 :AA=="),
        ("nothing", "CONV"),
        ("no data", "CONV 2 18432 6144"),
        ("one number less", "CONV 18432 6144 :AA"),
        ("one number more", "CONV 2 18432 6144 1 :AA"),
        ("a leading zero", &second.replace("CONV 2", "CONV 02")),
        ("a sign", &second.replace("CONV 2", "CONV +2")),
        ("the word of a relay", &second.replace("CONV", "CONV CALL")),
        ("a tag", &format!("@label=1 {second}")),
        ("a tag and spaces", &format!("  @label=1  {second}")),
    ] {
        let mut connection = Connection::open().await?;
        connection.send_object(1, &object(1)).await?;
        connection.send(first).await?;
        connection.settle().await;
        assert!(!connection.running.is_finished(), "{name}");
        connection.send(line).await?;
        let refused = connection.refuse_broken_object().await;
        refused.map_err(|error| format!("{name}: {error}"))?;
        assert_eq!(connection.request().await?.number, 1);
        assert!(connection.is_quiet(), "{name}");
    }
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn requests_count_from_one_without_gaps() -> TestResult {
    for (numbers, is_right) in [
        ([1, 2, 3], true),
        ([0, 1, 2], false),
        ([2, 3, 4], false),
        ([1, 1, 2], false),
        ([1, 3, 4], false),
        ([1, 2, 1], false),
    ] {
        let mut connection = Connection::open().await?;
        for number in numbers {
            connection.send(&format!("CONV {number} 1 0 :AA")).await?;
        }
        if is_right {
            connection.settle().await;
            assert!(!connection.running.is_finished(), "{numbers:?}");
        } else {
            connection.refuse_broken_object().await?;
        }
    }
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn a_request_may_be_as_long_as_the_session_allows() -> TestResult {
    for (allowance, length, is_allowed) in [
        (16_384, 16_384, true),
        (16_384, 16_385, false),
        (655_360, 655_360, true),
        (655_360, 655_361, false),
        (usize::MAX, 655_361, false),
    ] {
        let mut connection = Connection::with(Options {
            allowance,
            ..Options::default()
        })
        .await?;
        if is_allowed {
            connection.send_object(1, &object(length)).await?;
            assert_eq!(connection.request().await?.bytes.len(), length);
        } else {
            let data = object_lines(1, &object(LINE))?;
            let line = data.first().ok_or("no line")?;
            let line = line.replace(" 6144 ", &format!(" {length} "));
            connection.send(&line).await?;
            connection.refuse_broken_object().await?;
        }
    }
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn an_allowance_counts_from_the_next_request_on() -> TestResult {
    let mut connection = Connection::with(Options {
        allowance: 0,
        ..Options::default()
    })
    .await?;
    let [small, large] = [object(16_384), object(16_385)];

    // Nobody may send requests yet. So this is the line of an unknown command.
    connection.send("CONV 1 1 0 :AA").await?;
    assert_eq!(connection.chat().await?, "CONV 1 1 0 AA");

    connection.sink.allow_requests(16_384);
    connection.send_object(1, &small).await?;
    assert_eq!(*connection.request().await?.bytes, *small);
    connection.sink.allow_requests(655_360);
    connection.answer(1, &[0])?;

    // What has begun may be finished, and what is complete is carried out.
    let lines = object_lines(2, &large)?;
    let (first, rest) = lines.split_first().ok_or("no lines")?;
    connection.send(first).await?;
    connection.settle().await;
    connection.sink.allow_requests(0);
    for line in rest {
        connection.send(line).await?;
    }
    assert_eq!(*connection.request().await?.bytes, *large);
    connection.send("CONV 3 1 0 :AA").await?;
    assert_eq!(connection.chat().await?, "CONV 3 1 0 AA");

    // The numbers go on. A line that was no request does not count.
    connection.answer(2, &[0])?;
    connection.sink.allow_requests(16_384);
    connection.send_object(3, &small).await?;
    assert_eq!(connection.request().await?.number, 3);
    let refused = object_lines(4, &large)?;
    connection.send(refused.first().ok_or("no line")?).await?;
    connection.refuse_broken_object().await?;
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn the_next_request_comes_when_the_answer_before_it_is_written() -> TestResult {
    let mut connection = Connection::with(Options {
        pipe: 1_024,
        ..Options::default()
    })
    .await?;
    for number in 1..=3 {
        connection.send_object(number, &object(10)).await?;
    }
    assert_eq!(connection.request().await?.number, 1);
    // Not even one line fits into the pipe before the client reads.
    for (number, length) in [(1, 5 * LINE), (2, LINE)] {
        connection.settle().await;
        assert!(connection.is_quiet());
        let answer = object(length);
        connection.answer(number, &answer)?;
        connection.settle().await;
        assert!(connection.is_quiet(), "the client has not read its answer");
        assert_eq!(connection.read_object().await?, (number, answer));
        assert_eq!(connection.request().await?.number, number + 1);
    }
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn eight_requests_may_be_unanswered() -> TestResult {
    let mut connection = Connection::open().await?;
    for number in 1..=8 {
        connection.send_object(number, &object(1)).await?;
    }
    // Whoever has read an answer may send one more. Its lines and the notices do not count.
    for number in 1..=20 {
        assert_eq!(connection.request().await?.number, number);
        connection.sink.notice(object(1).into());
        assert_eq!(connection.read_object().await?.0, 0);
        connection.answer(number, &object(3 * LINE))?;
        assert_eq!(connection.read_object().await?.0, number);
        connection.send_object(number + 8, &object(1)).await?;
    }
    connection.settle().await;
    assert!(!connection.running.is_finished());
    connection.send_object(29, &object(1)).await?;
    connection.refuse_broken_object().await?;
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn an_unfinished_request_waits_60_seconds_for_its_next_line() -> TestResult {
    let mut connection = Connection::open().await?;
    let lines = object_lines(1, &object(4 * LINE))?;
    let started = Instant::now();
    for line in lines.iter().take(3) {
        connection.send(line).await?;
        tokio::time::sleep(Duration::from_secs(59)).await;
    }
    assert!(!connection.running.is_finished());
    assert_eq!(connection.end().await?, CloseReason::Deadline);
    let elapsed = started.elapsed();
    let expected = Duration::from_secs(2 * 59 + 60);
    assert!(elapsed >= expected && elapsed < expected + Duration::from_secs(1));
    Ok(())
}

/// A client that keeps sending something else does not get more time either.
#[tokio::test(start_paused = true)]
async fn lines_of_the_chat_do_not_keep_an_unfinished_request_alive() -> TestResult {
    let mut connection = Connection::open().await?;
    let lines = object_lines(1, &object(2 * LINE))?;
    connection.send(lines.first().ok_or("no line")?).await?;
    for _ in 0..59 {
        connection.send("PING :here").await?;
        assert_eq!(connection.chat().await?, "PING here");
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    assert!(!connection.running.is_finished());
    connection.send("PING :here").await?;
    let end = tokio::time::timeout(Duration::from_millis(1_010), connection.end());
    assert_eq!(end.await??, CloseReason::Deadline);
    Ok(())
}

/// The relay always finds something to read. The time still counts.
#[tokio::test(start_paused = true)]
async fn a_flood_of_other_lines_does_not_keep_an_unfinished_request_alive() -> TestResult {
    let mut connection = Connection::with(Options {
        pipe: 1 << 25,
        ..Options::default()
    })
    .await?;
    let lines = object_lines(1, &object(2 * LINE))?;
    connection.send(lines.first().ok_or("no line")?).await?;
    let line = format!("PING :{}", "x".repeat(500));
    for _ in 0..(2 * 1_048_576 + 70 * 262_144) / line.len() {
        connection.send(&line).await?;
    }
    let started = Instant::now();
    assert_eq!(connection.end().await?, CloseReason::Deadline);
    assert_eq!(started.elapsed().as_secs_f64().round(), 60.0);
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn a_complete_request_and_a_silent_client_have_no_deadline() -> TestResult {
    let mut connection = Connection::open().await?;
    connection.send_object(1, &object(2 * LINE)).await?;
    connection.send_object(2, &object(2 * LINE)).await?;
    tokio::time::sleep(Duration::from_secs(3_600)).await;
    assert!(!connection.running.is_finished());
    assert_eq!(connection.request().await?.number, 1);
    connection.answer(1, &[0])?;
    assert_eq!(connection.request().await?.number, 2);
    Ok(())
}

/// Two requests of the largest size may wait beside the one that the state owner has. Then the
/// relay reads no more until the first of them is taken.
#[tokio::test(start_paused = true)]
async fn a_client_that_waits_for_its_answer_holds_a_bounded_memory() -> TestResult {
    const LARGEST: usize = 655_360;
    let mut connection = Connection::open().await?;
    for number in 1..=8 {
        connection.send_object(number, &object(LARGEST)).await?;
    }
    let first = connection.request().await?;
    // Longer than an unfinished request may be without a new line.
    tokio::time::sleep(Duration::from_secs(3_600)).await;
    let charge = first.memory.bytes();
    assert_eq!(connection.sink.object_bytes(), 2 * charge);
    assert_eq!(connection.memory(), 3 * charge);
    assert_eq!(connection.sink.request_silence(), Some(Duration::ZERO));
    connection.send("PING :behind").await?;
    connection.settle().await;
    assert!(connection.is_quiet(), "nothing is read behind the requests");
    drop(first);

    for number in 2..=8 {
        connection.answer(number - 1, &[0])?;
        let request = connection.request().await?;
        assert_eq!((request.number, request.bytes.len()), (number, LARGEST));
        assert!(connection.memory() <= 3 * charge + 65_536 + 8_192);
    }
    assert_eq!(connection.chat().await?, "PING behind");
    assert!(!connection.running.is_finished());
    Ok(())
}

/// While too many requests wait, the relay does not read. The client can do nothing about that.
#[tokio::test(start_paused = true)]
async fn the_time_until_there_is_room_does_not_count_for_the_deadline() -> TestResult {
    let mut connection = Connection::open().await?;
    let lines = object_lines(4, &object(2 * LINE))?;
    let (first, rest) = lines.split_first().ok_or("no lines")?;
    connection.send_object(1, &object(1)).await?;
    connection.send_object(2, &object(600_000)).await?;
    let third = object_lines(3, &object(74 * LINE + 1))?;
    let (last, others) = third.split_last().ok_or("no lines")?;
    for line in others {
        connection.send(line).await?;
    }
    let _request = connection.request().await?;
    connection.settle().await;
    let memory = connection.memory();
    // The end of the third request and the start of the fourth arrive with one read.
    connection.send(&format!("{last}\r\n{first}")).await?;
    tokio::time::sleep(Duration::from_secs(600)).await;
    assert!(connection.memory() > memory, "the fourth has begun");
    assert!(!connection.running.is_finished());

    connection.answer(1, &[0])?;
    assert_eq!(connection.request().await?.number, 2);
    tokio::time::sleep(Duration::from_secs(55)).await;
    assert!(!connection.running.is_finished());
    for line in rest {
        connection.send(line).await?;
    }
    for number in 2..=3 {
        connection.answer(number, &[0])?;
        assert_eq!(connection.request().await?.number, number + 1);
    }
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn a_session_sends_two_mebibytes_at_once_and_then_256_kibibytes_per_second() -> TestResult {
    let mut connection = Connection::open().await?;
    let bytes = object(589_824);
    let on_wire =
        |connection: &[String]| -> usize { connection.iter().map(|line| line.len() + 2).sum() };
    let started = Instant::now();
    let mut sent = 0;
    for number in 1..=12 {
        let lines = object_lines(number, &bytes)?;
        sent += on_wire(&lines);
        for line in &lines {
            connection.send(line).await?;
        }
        assert_eq!(connection.request().await?.number, number);
        connection.answer(number, &[0])?;
        let paced = u32::try_from(sent.saturating_sub(2 * 1_048_576))?;
        let expected = Duration::from_secs(1) * paced / 262_144;
        let elapsed = started.elapsed();
        assert!(
            elapsed <= expected + Duration::from_millis(5),
            "{number}: {elapsed:?}"
        );
        // What was read last is paid for before the next read.
        let one_read = Duration::from_secs(1)
            * u32::try_from(crate::connection::reader::READ_CHUNK_BYTES)?
            / 262_144;
        assert!(elapsed + one_read >= expected, "{number}: {elapsed:?}");
    }
    assert!(started.elapsed() > Duration::from_secs(25));
    Ok(())
}

/// The limit is for whoever may send requests, and then it counts every byte.
#[tokio::test(start_paused = true)]
async fn lines_of_the_chat_count_for_the_pace_of_a_session_with_requests_only() -> TestResult {
    let line = format!("PING :{}", "x".repeat(400));
    let bytes = line.len() + 2;
    let count = 3 * 1_048_576 / bytes;
    for (allowance, seconds) in [(0, 0), (16_384, 4)] {
        let mut connection = Connection::with(Options {
            allowance,
            ..Options::default()
        })
        .await?;
        let started = Instant::now();
        for _ in 0..count {
            connection.send(&line).await?;
        }
        for _ in 0..count {
            connection.chat().await?;
        }
        assert_eq!(started.elapsed().as_secs_f64().round(), f64::from(seconds));
    }
    Ok(())
}

/// From this the state owner sees that lines wait for it. Requests come to it on another way.
#[tokio::test(start_paused = true)]
async fn the_connection_counts_the_lines_of_the_chat() -> TestResult {
    let mut connection = Connection::open().await?;
    assert_eq!(connection.sink.accepted_lines(), 0);
    connection.send("PING :before").await?;
    connection.send_object(1, &object(1)).await?;
    connection.send("PING :after").await?;
    connection.settle().await;
    assert_eq!(connection.sink.accepted_lines(), 2);
    Ok(())
}

/// The keepalive asks for this.
#[tokio::test(start_paused = true)]
async fn the_connection_knows_how_long_ago_the_last_line_of_a_request_came() -> TestResult {
    let mut connection = Connection::open().await?;
    connection.send("PING :here").await?;
    connection.chat().await?;
    assert_eq!(connection.sink.request_silence(), None);
    let lines = object_lines(1, &object(2 * LINE))?;
    for line in &lines {
        connection.send(line).await?;
        tokio::time::sleep(Duration::from_secs(9)).await;
        let silence = connection.sink.request_silence().ok_or("no line")?;
        assert_eq!(silence.as_secs(), 9);
    }
    Ok(())
}
