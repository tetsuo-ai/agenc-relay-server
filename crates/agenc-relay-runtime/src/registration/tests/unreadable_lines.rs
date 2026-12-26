//! Lines that no client may send. Each one is refused in its turn, and only a stream that no longer
//! consists of lines ends the connection.
#![forbid(unsafe_code)]

use agenc_relay_config::RateKey;

use super::support::{Node, TestResult, line_index, saw};
use super::*;
use crate::admission::BucketKey;
use crate::test_support::FrameSink;

/// What the client heard after its first `before` lines, without the name of the relay.
fn news(sink: &FrameSink, before: usize) -> Vec<String> {
    let lines = sink.lines().into_iter().skip(before);
    lines
        .map(|line| line.replace(":server.example ", ""))
        .collect()
}

/// A label that is too long, or that cannot be told, is not on the answer.
#[tokio::test]
async fn a_line_that_no_client_may_send_is_refused_and_the_next_one_is_answered() -> TestResult {
    let mut node = Node::new()?;
    let sink = node.negotiate(1, "batch labeled-response standard-replies")?;
    node.enter(1, "ann").await?;
    let long_label = format!("@label={} TIME", "x".repeat(65));
    let long_line = format!("@label=a PRIVMSG ann :{}", "x".repeat(8_702));
    let long_tags = format!("@label=a;+x={} TIME", "x".repeat(4_096));
    let long_command = "X".repeat(8_000);
    let shown = format!("421 ann {} :Unknown command", "X".repeat(32));
    for (line, refusal) in [
        (
            &b"@label=a;+x=1;+x=2 TIME"[..],
            "@label=a FAIL TIME INVALID_ARGUMENT :A message tag is there twice",
        ),
        (
            b"@label=a;label=b TIME",
            "FAIL TIME INVALID_ARGUMENT :A message tag is there twice",
        ),
        (
            b"@label=a;=1 TIME",
            "@label=a FAIL TIME INVALID_ARGUMENT :Invalid message tags",
        ),
        (
            long_label.as_bytes(),
            "FAIL TIME INVALID_ARGUMENT :The message tags are too long",
        ),
        (
            b"@label=a",
            "@label=a FAIL * INVALID_ARGUMENT :Invalid message tags",
        ),
        (
            b"@label=a :ann TIME",
            "@label=a FAIL TIME INVALID_ARGUMENT :A client does not send a prefix",
        ),
        (
            b"@label=a TOPIC 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16",
            "@label=a FAIL TOPIC INVALID_ARGUMENT :Too many parameters",
        ),
        (
            b"@label=a PRIVMSG ann :\xff",
            "@label=a FAIL PRIVMSG INVALID_ARGUMENT :The line is not UTF-8",
        ),
        (b"@label=a T1ME", "@label=a 421 ann * :Unknown command"),
        (long_command.as_bytes(), shown.as_str()),
        (
            long_line.as_bytes(),
            "@label=a 417 ann :Input line was too long",
        ),
        (
            long_tags.as_bytes(),
            "@label=a 417 ann :Input line was too long",
        ),
    ] {
        let before = sink.lines().len();
        node.bytes(1, line)?;
        node.line(1, "PING :next")?;
        let pong = "PONG :next";
        assert_eq!(news(&sink, before), [refusal, pong]);
    }
    Ok(())
}

#[tokio::test]
async fn a_client_can_still_register_after_lines_that_no_client_may_send() -> TestResult {
    let mut node = Node::new()?;
    let sink = node.open(1)?;
    for line in [
        &b"@a;a CAP LS 302"[..],
        b":ann NICK ann",
        b"NICK ann",
        b"USER ann 0 * :\xff",
        b"P@SS word",
        b"CAP END",
        b"CAP END",
        b"USER ann 0 * :Ann",
    ] {
        node.bytes(1, line)?;
    }
    node.settle().await?;
    let news = news(&sink, 0);
    let refusals = [
        "461 * CAP :A message tag is there twice",
        "461 * NICK :A client does not send a prefix",
        "461 ann USER :The line is not UTF-8",
        "421 ann * :Unknown command",
        "461 ann CAP :Invalid command arguments",
    ];
    assert_eq!(
        news.get(..refusals.len()),
        Some(&refusals.map(str::to_owned)[..])
    );
    assert!(saw(&sink, " 001 ann "), "{news:?}");
    Ok(())
}

#[tokio::test]
async fn a_line_that_no_client_may_send_waits_behind_a_join() -> TestResult {
    let mut node = Node::new()?;
    let sink = node.register(1, "ann").await?;
    node.line(1, "JOIN #room")?;
    node.line(1, "@a;a TIME")?;
    assert!(!saw(&sink, " 461 "), "{:?}", sink.lines());
    node.settle().await?;
    let lines = sink.lines();
    let names = line_index(&lines, " 366 ann #room ").ok_or("no names")?;
    let refusal = line_index(&lines, " 461 ann TIME ").ok_or("no refusal")?;
    assert!(names < refusal, "{lines:?}");
    Ok(())
}

#[tokio::test]
async fn a_broken_stream_ends_when_the_lines_before_it_are_answered() -> TestResult {
    for (rest, reason) in [
        (&b"TIME\nTIME"[..], "A line does not end with CR LF"),
        (b"TIME\rTIME", "A line does not end with CR LF"),
        (b"TIME\0", "A line contains NUL"),
    ] {
        let mut node = Node::new()?;
        let sink = node.register(1, "ann").await?;
        let before = sink.lines().len();
        node.line(1, "JOIN #room")?;
        for _ in 0..32 {
            node.line(1, "TIME")?;
        }
        node.bytes(1, rest)?;
        assert_eq!(sink.closed(), None);
        node.settle().await?;
        let news = news(&sink, before);
        let answers = news.iter().filter(|line| line.starts_with("391 ")).count();
        assert_eq!(answers, 32, "{news:?}");
        assert_eq!(news.last(), Some(&format!("ERROR :{reason}")), "{news:?}");
        assert_eq!(sink.closed(), Some(CloseReason::ProtocolError));
    }
    Ok(())
}

#[tokio::test]
async fn a_broken_stream_ends_with_a_reason_before_the_registration_too() -> TestResult {
    for is_registering in [false, true] {
        let mut node = Node::new()?;
        let sink = node.open(1)?;
        node.line(1, "NICK ann")?;
        if is_registering {
            node.line(1, "USER ann 0 * :Ann")?;
        }
        node.line(1, "TIME\0")?;
        if is_registering {
            assert_eq!(sink.closed(), None);
            node.settle().await?;
        }
        let news = news(&sink, 0);
        assert_eq!(news.last(), Some(&"ERROR :A line contains NUL".to_owned()));
        assert_eq!(saw(&sink, " 001 ann "), is_registering);
        assert_eq!(sink.closed(), Some(CloseReason::ProtocolError));
    }
    Ok(())
}

/// Nobody can send refused lines without end, not even such that want to end the connection.
#[tokio::test]
async fn a_refused_line_counts_as_a_command() -> TestResult {
    let long_reason = format!("QUIT :{}", "x".repeat(300));
    for line in ["@a;a TIME", "FOO", "QUIT right now", long_reason.as_str()] {
        let mut node = Node::new()?;
        let sink = node.negotiate(1, "standard-replies")?;
        node.enter(1, "ann").await?;
        let user = node.session(1)?.user_id;
        let context = node.context()?;
        let now = context.now();
        let (kind, key) = (RateKey::RegisteredCommand, BucketKey::Session(user));
        let left = context.buckets_mut().available(now, kind, key);
        for _ in 0..left {
            node.line(1, line)?;
        }
        let before = sink.lines().len();
        node.line(1, line)?;
        let news = news(&sink, before);
        let [refusal] = news.as_slice() else {
            return Err(format!("{line}: {news:?}").into());
        };
        assert!(
            refusal.ends_with(" SERVER_BUSY :Server is busy"),
            "{refusal}"
        );
        assert!(node.is_open(1)?);
        node.line(1, "QUIT :Bye")?;
        assert!(!node.is_open(1)?);
    }
    Ok(())
}
