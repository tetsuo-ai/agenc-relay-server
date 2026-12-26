//! The lines of a client: their limits, and how they are found in a stream.

use std::error::Error;
use std::fmt;

use zeroize::Zeroize as _;

use crate::{MAX_CLIENT_TAG_DATA_BYTES, MAX_COMMAND_BYTES};

/// What is wrong with the lines of a client.
///
/// A line that is too long or not UTF-8 is refused alone. After any other failure nobody can tell
/// where the next line begins, so the stream ends.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FramingError {
    /// A line feed has no carriage return before it.
    BareLineFeed,
    /// A carriage return has no line feed behind it.
    BareCarriageReturn,
    /// A line has a NUL in it.
    EmbeddedNul,
    /// A line is not UTF-8.
    InvalidUtf8,
    /// A line is too long.
    LineTooLong,
    /// The tags of a line are too long.
    ClientTagsTooLong,
    /// The system has no memory for the longest line.
    AllocationFailed,
    /// A `CONV` line is broken or out of turn, so nobody can tell what the rest belongs to.
    BrokenObject,
}

impl fmt::Display for FramingError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::BareLineFeed => "a line feed without a carriage return",
            Self::BareCarriageReturn => "a carriage return without a line feed",
            Self::EmbeddedNul => "a line with a NUL",
            Self::InvalidUtf8 => "a line that is not UTF-8",
            Self::LineTooLong => "a line that is too long",
            Self::ClientTagsTooLong => "tags that are too long",
            Self::AllocationFailed => "no memory for a line",
            Self::BrokenObject => "a line of an object that is broken or out of turn",
        })
    }
}

impl Error for FramingError {}

/// A line without its line end. It is UTF-8 and within the limits.
#[must_use]
pub struct FramedLine<'a> {
    line: &'a str,
}

impl<'a> FramedLine<'a> {
    /// Checks a line that did not come out of a stream, such as the message of a WebSocket.
    pub fn new(line: &'a str) -> Result<Self, FramingError> {
        let bytes = line.as_bytes();
        if bytes.contains(&0) {
            return Err(FramingError::EmbeddedNul);
        }
        if bytes.contains(&b'\r') {
            return Err(FramingError::BareCarriageReturn);
        }
        if bytes.contains(&b'\n') {
            return Err(FramingError::BareLineFeed);
        }
        let tags = bytes.strip_prefix(b"@").unwrap_or_default();
        if tags
            .split(|byte| *byte == b' ')
            .next()
            .map_or(0, <[u8]>::len)
            > MAX_CLIENT_TAG_DATA_BYTES
        {
            return Err(FramingError::ClientTagsTooLong);
        }
        if bytes.len() > MAX_COMMAND_BYTES {
            return Err(FramingError::LineTooLong);
        }
        Ok(Self { line })
    }

    /// The text of the line.
    #[must_use]
    pub const fn as_str(&self) -> &'a str {
        self.line
    }
}

/// A complete line that is no message: it is too long or not UTF-8.
#[must_use]
pub struct RefusedLine<'a> {
    beginning: &'a str,
    error: FramingError,
}

impl<'a> RefusedLine<'a> {
    /// The line up to where it cannot be read any more.
    #[must_use]
    pub const fn beginning(&self) -> &'a str {
        self.beginning
    }

    /// What is wrong with the line.
    #[must_use]
    pub const fn error(&self) -> FramingError {
        self.error
    }
}

/// Finds the lines in the stream of a client. It keeps the line that has begun, in memory that is
/// large enough for the longest one.
pub struct StreamFramer {
    buffer: Vec<u8>,
    is_past_tags: bool,
    pending_carriage_return: bool,
    /// The limit that the line has passed. The rest of the line is dropped.
    passed: Option<FramingError>,
}

impl StreamFramer {
    /// Reserves the memory for the longest line.
    pub fn new() -> Result<Self, FramingError> {
        let mut buffer = Vec::new();
        buffer
            .try_reserve_exact(MAX_COMMAND_BYTES)
            .map_err(|_| FramingError::AllocationFailed)?;
        Ok(Self {
            buffer,
            is_past_tags: false,
            pending_carriage_return: false,
            passed: None,
        })
    }

    /// The line that has begun, as far as it is kept and without a carriage return.
    #[must_use]
    pub fn buffered(&self) -> &[u8] {
        &self.buffer
    }

    /// Takes the next bytes of the stream and calls `emit` for each line that ends in them. Empty
    /// lines are left out.
    ///
    /// # Errors
    ///
    /// Fails if the stream no longer consists of lines.
    pub fn feed(
        &mut self,
        bytes: &[u8],
        mut emit: impl FnMut(Result<FramedLine<'_>, RefusedLine<'_>>),
    ) -> Result<(), FramingError> {
        for byte in bytes {
            if let Err(error) = self.accept_byte(*byte, &mut emit) {
                self.clear();
                return Err(error);
            }
        }
        Ok(())
    }

    fn accept_byte(
        &mut self,
        byte: u8,
        emit: &mut impl FnMut(Result<FramedLine<'_>, RefusedLine<'_>>),
    ) -> Result<(), FramingError> {
        if self.pending_carriage_return && byte != b'\n' {
            return Err(FramingError::BareCarriageReturn);
        }
        match byte {
            0 => return Err(FramingError::EmbeddedNul),
            b'\n' if self.pending_carriage_return => self.end_line(emit),
            b'\n' => return Err(FramingError::BareLineFeed),
            b'\r' => self.pending_carriage_return = true,
            _ => self.push_content(byte),
        }
        Ok(())
    }

    /// Keeps one byte of the line, unless the line is too long.
    fn push_content(&mut self, byte: u8) {
        if self.passed.is_none() {
            self.passed = self.limit_passed_with(byte);
        }
        if self.passed.is_none() {
            self.is_past_tags |= byte == b' ';
            self.buffer.push(byte);
        }
    }

    fn limit_passed_with(&self, byte: u8) -> Option<FramingError> {
        let length = self.buffer.len();
        let is_in_tags = !self.is_past_tags && self.buffer.first() == Some(&b'@');
        if is_in_tags && byte != b' ' && length > MAX_CLIENT_TAG_DATA_BYTES {
            return Some(FramingError::ClientTagsTooLong);
        }
        (length >= MAX_COMMAND_BYTES).then_some(FramingError::LineTooLong)
    }

    fn end_line(&mut self, emit: &mut impl FnMut(Result<FramedLine<'_>, RefusedLine<'_>>)) {
        if !self.buffer.is_empty() {
            let line = readable_beginning(&self.buffer);
            let is_whole = line.len() == self.buffer.len();
            let error = self
                .passed
                .or((!is_whole).then_some(FramingError::InvalidUtf8));
            emit(match error {
                None => Ok(FramedLine { line }),
                Some(error) => Err(RefusedLine {
                    beginning: line,
                    error,
                }),
            });
        }
        self.clear();
    }

    fn clear(&mut self) {
        self.buffer.as_mut_slice().zeroize();
        self.buffer.clear();
        self.is_past_tags = false;
        self.pending_carriage_return = false;
        self.passed = None;
    }
}

/// The part of a line before its first byte that is not UTF-8.
fn readable_beginning(line: &[u8]) -> &str {
    line.utf8_chunks().next().map_or("", |chunk| chunk.valid())
}

impl Drop for StreamFramer {
    fn drop(&mut self) {
        self.clear();
    }
}
