//! The limits of a line that arrives in pieces.

#![forbid(unsafe_code)]

use std::error::Error;

use agenc_relay_client_wire::{FramingError, StreamFramer};

/// What becomes of the lines that arrive in some pieces: whether each is taken, or why not.
fn fed(pieces: &[&[u8]]) -> Result<Vec<Result<(), FramingError>>, FramingError> {
    let mut lines = Vec::new();
    let mut framer = StreamFramer::new()?;
    for piece in pieces {
        framer.feed(piece, |line| {
            lines.push(line.map(|_| ()).map_err(|line| line.error()));
        })?;
    }
    Ok(lines)
}

#[test]
fn the_line_after_one_with_too_many_tags_is_taken() -> Result<(), Box<dyn Error>> {
    let tags = vec![b'a'; 4_094];
    let lines = fed(&[b"@", &tags, b"a", b" PING :1\r\nPING\r\n"])?;
    assert_eq!(lines, [Err(FramingError::ClientTagsTooLong), Ok(())]);
    Ok(())
}

#[test]
fn the_line_after_one_that_is_too_long_is_taken() -> Result<(), Box<dyn Error>> {
    let text = vec![b'A'; 8_696];
    let lines = fed(&[b"@a=b ", &text, b"A", &text, &text, b"\r", b"\nPING\r\n"])?;
    assert_eq!(lines, [Err(FramingError::LineTooLong), Ok(())]);
    let lines = fed(&[b"@a=b ", &text, b"\r\n"])?;
    assert_eq!(lines, [Ok(())]);
    Ok(())
}

#[test]
fn a_stream_that_breaks_within_a_line_that_is_too_long_ends() -> Result<(), Box<dyn Error>> {
    let text = vec![b'A'; 9_000];
    for (end, error) in [
        (&b"\n"[..], FramingError::BareLineFeed),
        (&b"\rA"[..], FramingError::BareCarriageReturn),
        (&b"\0"[..], FramingError::EmbeddedNul),
    ] {
        assert_eq!(fed(&[&text, end]), Err(error));
    }
    Ok(())
}

#[test]
fn a_line_with_as_many_tags_and_bytes_as_allowed_is_taken() -> Result<(), Box<dyn Error>> {
    let (tags, command) = (vec![b'a'; 4_094], vec![b'A'; 4_605]);
    let lines = fed(&[b"@", &tags, b" ", &command, b"\r\n"])?;
    assert_eq!(lines, [Ok(())]);
    Ok(())
}
