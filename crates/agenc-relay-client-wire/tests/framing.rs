//! How the lines of a client and those of a relay are found in a stream, and their limits.

#![forbid(unsafe_code)]

use agenc_relay_client_wire::{
    FramedLine, FramingError, ServerFramedLine, ServerFramingError, ServerStreamFramer,
    StreamFramer,
};

/// The lines of a client in the pieces of a stream. One that is refused shows how far it can be
/// read and why it is refused.
type ClientLines = Vec<Result<String, (String, FramingError)>>;

fn of_client(pieces: &[&[u8]]) -> Result<ClientLines, FramingError> {
    let mut framer = StreamFramer::new()?;
    let mut lines = Vec::new();
    for piece in pieces {
        framer.feed(piece, |line| {
            lines.push(match line {
                Ok(line) => Ok(line.as_str().to_owned()),
                Err(line) => Err((line.beginning().to_owned(), line.error())),
            });
        })?;
    }
    Ok(lines)
}

fn of_relay(pieces: &[&[u8]]) -> Result<Vec<String>, ServerFramingError> {
    let mut framer = ServerStreamFramer::new()?;
    let mut lines = Vec::new();
    for piece in pieces {
        framer.feed(piece, |line| lines.push(line.as_str().to_owned()))?;
    }
    Ok(lines)
}

/// A line whose tags have as many bytes with their `@` and the space as `tags`.
fn line(tags: usize, command: usize) -> String {
    let tags = match tags {
        0 => String::new(),
        tags => format!("@{} ", "t".repeat(tags - 2)),
    };
    tags + &"A".repeat(command)
}

#[test]
fn the_lines_are_the_same_however_the_stream_is_cut() {
    let stream = "@a=1 PING :one\r\nNOTICE x :caf\u{e9}\r\nPONG\r\nhalf".as_bytes();
    let expected = ["@a=1 PING :one", "NOTICE x :caf\u{e9}", "PONG"];
    let taken: ClientLines = expected.iter().map(|line| Ok((*line).to_owned())).collect();
    let bytes: Vec<&[u8]> = stream.chunks(1).collect();
    assert_eq!(of_client(&bytes).as_ref(), Ok(&taken));
    assert_eq!(of_relay(&bytes), Ok(expected.map(str::to_owned).to_vec()));
    for cut in 0..=stream.len() {
        let (one, two) = stream.split_at(cut);
        assert_eq!(of_client(&[one, two]).as_ref(), Ok(&taken), "{cut}");
        assert!(of_relay(&[one, two]).is_ok_and(|lines| lines == expected));
    }
}

#[test]
fn a_client_may_send_empty_lines_and_a_relay_none() {
    let lines = of_client(&[b"\r\n\r\nPING\r\n\r\n"]);
    assert_eq!(lines, Ok(vec![Ok("PING".to_owned())]));
    let failure = Err(ServerFramingError::EmptyLine);
    assert_eq!(of_relay(&[b"PING\r\n\r\n"]), failure);
}

#[test]
fn a_line_has_at_most_8701_bytes_with_its_tags() {
    for tags in [0, 10, 4_096] {
        let longest = line(tags, 8_701 - tags);
        let too_long = longest.clone() + "A";
        assert!(FramedLine::new(&longest).is_ok());
        assert!(ServerFramedLine::new(&longest).is_ok());
        let error = FramedLine::new(&too_long).err();
        assert_eq!(error, Some(FramingError::LineTooLong));
        let error = ServerFramedLine::new(&too_long).err();
        assert_eq!(error, Some(ServerFramingError::LineTooLong));

        // The line after it is taken. Only the beginning of the long one is kept.
        let stream = format!("{longest}\r\n{too_long}{longest}\r\nPING\r\n");
        let refused = Err((longest.clone(), FramingError::LineTooLong));
        let expected = vec![Ok(longest.clone()), refused, Ok("PING".to_owned())];
        assert_eq!(of_client(&[stream.as_bytes()]), Ok(expected), "{tags}");
        let failure = Err(ServerFramingError::LineTooLong);
        assert_eq!(of_relay(&[too_long.as_bytes()]), failure);
        let stream = longest.clone() + "\r\n";
        assert_eq!(of_relay(&[stream.as_bytes()]), Ok(vec![longest]));
    }
}

#[test]
fn the_tags_of_a_client_have_at_most_4094_bytes() {
    let longest = line(4_096, 4);
    let too_long = line(4_097, 4);
    assert!(FramedLine::new(&longest).is_ok());
    let error = FramedLine::new(&too_long).err();
    assert_eq!(error, Some(FramingError::ClientTagsTooLong));

    let stream = format!("{longest}\r\n{too_long}\r\nPING\r\n");
    let beginning = too_long.split_at(4_095).0.to_owned();
    let refused = Err((beginning, FramingError::ClientTagsTooLong));
    let expected = vec![Ok(longest), refused, Ok("PING".to_owned())];
    assert_eq!(of_client(&[stream.as_bytes()]), Ok(expected));
}

#[test]
fn all_tags_of_a_relay_have_at_most_8191_bytes_with_their_ends() {
    let longest = line(8_191, 510);
    let too_long = line(8_192, 4);
    assert!(ServerFramedLine::new(&longest).is_ok());
    let error = ServerFramedLine::new(&too_long).err();
    assert_eq!(error, Some(ServerFramingError::TagSectionTooLong));
    let stream = format!("{longest}\r\n{too_long}");
    let failure = Err(ServerFramingError::TagSectionTooLong);
    assert_eq!(of_relay(&[stream.as_bytes()]), failure);
    let stream = longest.clone() + "\r\n";
    assert_eq!(of_relay(&[stream.as_bytes()]), Ok(vec![longest]));
}

#[test]
fn a_line_of_a_client_that_is_not_utf_8_is_refused_alone() {
    let lines = of_client(&[b"PRIVMSG x :caf\xe9 y\r\n\xff\r\nPING\r\n"]);
    let refused = |beginning: &str| Err((beginning.to_owned(), FramingError::InvalidUtf8));
    let expected = vec![
        refused("PRIVMSG x :caf"),
        refused(""),
        Ok("PING".to_owned()),
    ];
    assert_eq!(lines, Ok(expected));
    let failure = Err(ServerFramingError::InvalidUtf8);
    assert_eq!(of_relay(&[b"PING\r\n\xff\r\n"]), failure);
}

#[test]
fn a_nul_or_half_a_line_end_ends_the_stream() {
    // It does not matter whether the line is already too long.
    for beginning in ["PING".to_owned(), "A".repeat(9_000)] {
        for (end, client, relay) in [
            (
                "\n",
                FramingError::BareLineFeed,
                ServerFramingError::BareLineFeed,
            ),
            (
                "\rA\r\n",
                FramingError::BareCarriageReturn,
                ServerFramingError::BareCarriageReturn,
            ),
            (
                "\r\r\n",
                FramingError::BareCarriageReturn,
                ServerFramingError::BareCarriageReturn,
            ),
            (
                "\0\r\n",
                FramingError::EmbeddedNul,
                ServerFramingError::EmbeddedNul,
            ),
        ] {
            let line = beginning.clone() + end;
            assert_eq!(of_client(&[line.as_bytes()]), Err(client), "{end:?}");
            let is_short = beginning.len() < 8_702;
            let relay = if is_short {
                relay
            } else {
                ServerFramingError::LineTooLong
            };
            assert_eq!(of_relay(&[line.as_bytes()]), Err(relay), "{end:?}");
        }
    }
}

#[test]
fn a_single_line_has_no_line_end_and_no_nul() {
    for (line, client, relay) in [
        (
            "A\0B",
            FramingError::EmbeddedNul,
            ServerFramingError::EmbeddedNul,
        ),
        (
            "A\rB",
            FramingError::BareCarriageReturn,
            ServerFramingError::BareCarriageReturn,
        ),
        (
            "A\nB",
            FramingError::BareLineFeed,
            ServerFramingError::BareLineFeed,
        ),
    ] {
        assert_eq!(FramedLine::new(line).err(), Some(client), "{line:?}");
        assert_eq!(ServerFramedLine::new(line).err(), Some(relay), "{line:?}");
    }
    let empty = ServerFramedLine::new("").err();
    assert_eq!(empty, Some(ServerFramingError::EmptyLine));
}

#[test]
fn the_line_that_has_begun_can_be_seen_until_it_ends() -> Result<(), FramingError> {
    let mut framer = StreamFramer::new()?;
    for (piece, begun) in [
        (&b"PI"[..], &b"PI"[..]),
        (b"NG\r", b"PING"),
        (b"\nPO", b"PO"),
        (b"NG\r\n", b""),
    ] {
        framer.feed(piece, |_| {})?;
        assert_eq!(framer.buffered(), begun);
    }
    Ok(())
}

#[test]
fn the_first_failure_in_the_stream_of_a_relay_is_final() -> Result<(), ServerFramingError> {
    let mut framer = ServerStreamFramer::new()?;
    let mut lines = 0;
    let failure = Err(ServerFramingError::EmbeddedNul);
    assert_eq!(framer.feed(b"PING\r\nx\0PING\r\n", |_| lines += 1), failure);
    assert_eq!(framer.feed(b"PING\r\n", |_| lines += 1), failure);
    assert_eq!(framer.feed(b"", |_| lines += 1), failure);
    assert_eq!((lines, framer.buffered()), (1, &b""[..]));
    Ok(())
}
