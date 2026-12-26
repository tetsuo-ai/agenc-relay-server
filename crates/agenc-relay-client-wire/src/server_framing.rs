//! The lines of a relay, as a client finds them in the stream. The relay itself does not use this.
//!
//! A line of a relay can have its own tags beside those of a client, so its limits are different
//! from those of a client's line, which are in `framing.rs`. How much each side may take of the
//! tags depends on their keys, so [`parse_server_tags`](crate::parse_server_tags) checks that.

use std::error::Error;
use std::fmt;

use zeroize::Zeroize as _;

use crate::{MAX_COMBINED_TAG_SECTION_BYTES, MAX_COMMAND_BYTES};

/// The longest tags without their `@` and the space behind them.
pub(crate) const SERVER_TAG_SECTION_DATA_BYTES: usize = MAX_COMBINED_TAG_SECTION_BYTES - 2;

/// What is wrong with a stream of lines from a relay.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ServerFramingError {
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
    TagSectionTooLong,
    /// A line is empty. A relay never sends one.
    EmptyLine,
    /// The system has no memory for the longest line.
    AllocationFailed,
}

impl fmt::Display for ServerFramingError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::BareLineFeed => "a line feed without a carriage return",
            Self::BareCarriageReturn => "a carriage return without a line feed",
            Self::EmbeddedNul => "a line with a NUL",
            Self::InvalidUtf8 => "a line that is not UTF-8",
            Self::LineTooLong => "a line that is too long",
            Self::TagSectionTooLong => "tags that are too long",
            Self::EmptyLine => "an empty line",
            Self::AllocationFailed => "no memory for a line",
        })
    }
}

impl Error for ServerFramingError {}

/// A line of a relay without its line end. It is UTF-8 and within the limits.
#[derive(Clone, Copy)]
#[must_use]
pub struct ServerFramedLine<'a> {
    line: &'a str,
}

impl<'a> ServerFramedLine<'a> {
    /// Checks a line that did not come out of a stream.
    pub fn new(line: &'a str) -> Result<Self, ServerFramingError> {
        let bytes = line.as_bytes();
        if bytes.contains(&0) {
            return Err(ServerFramingError::EmbeddedNul);
        }
        if bytes.contains(&b'\r') {
            return Err(ServerFramingError::BareCarriageReturn);
        }
        if bytes.contains(&b'\n') {
            return Err(ServerFramingError::BareLineFeed);
        }
        if bytes.is_empty() {
            return Err(ServerFramingError::EmptyLine);
        }
        let tags = bytes.strip_prefix(b"@").unwrap_or_default();
        if tags
            .split(|byte| *byte == b' ')
            .next()
            .map_or(0, <[u8]>::len)
            > SERVER_TAG_SECTION_DATA_BYTES
        {
            return Err(ServerFramingError::TagSectionTooLong);
        }
        if bytes.len() > MAX_COMMAND_BYTES {
            return Err(ServerFramingError::LineTooLong);
        }
        Ok(Self { line })
    }

    /// The text of the line.
    #[must_use]
    pub const fn as_str(&self) -> &'a str {
        self.line
    }
}

impl fmt::Debug for ServerFramedLine<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ServerFramedLine")
            .field("bytes", &self.line.len())
            .finish()
    }
}

/// Finds the lines in the stream of a relay. The first failure is final, because a client cannot
/// tell what the relay wanted to say. It has the memory for the longest line from the beginning.
pub struct ServerStreamFramer {
    buffer: Vec<u8>,
    is_past_tags: bool,
    pending_carriage_return: bool,
    failure: Option<ServerFramingError>,
}

impl ServerStreamFramer {
    /// Reserves the memory for the longest line.
    pub fn new() -> Result<Self, ServerFramingError> {
        let mut buffer = Vec::new();
        buffer
            .try_reserve_exact(MAX_COMMAND_BYTES)
            .map_err(|_| ServerFramingError::AllocationFailed)?;
        Ok(Self {
            buffer,
            is_past_tags: false,
            pending_carriage_return: false,
            failure: None,
        })
    }

    /// The line that has begun, without a carriage return.
    #[must_use]
    pub fn buffered(&self) -> &[u8] {
        &self.buffer
    }

    /// Takes the next bytes of the stream and calls `emit` for each line that ends in them.
    ///
    /// # Errors
    ///
    /// Fails if the stream does not consist of lines, and from then on always in the same way.
    pub fn feed(
        &mut self,
        bytes: &[u8],
        mut emit: impl FnMut(ServerFramedLine<'_>),
    ) -> Result<(), ServerFramingError> {
        for byte in bytes {
            if self.failure.is_none() {
                self.failure = self.accept_byte(*byte, &mut emit).err();
            }
        }
        match self.failure {
            Some(failure) => {
                self.clear();
                Err(failure)
            }
            None => Ok(()),
        }
    }

    fn accept_byte(
        &mut self,
        byte: u8,
        emit: &mut impl FnMut(ServerFramedLine<'_>),
    ) -> Result<(), ServerFramingError> {
        if self.pending_carriage_return && byte != b'\n' {
            return Err(ServerFramingError::BareCarriageReturn);
        }
        match byte {
            0 => Err(ServerFramingError::EmbeddedNul),
            b'\n' if self.pending_carriage_return => self.end_line(emit),
            b'\n' => Err(ServerFramingError::BareLineFeed),
            b'\r' => {
                self.pending_carriage_return = true;
                Ok(())
            }
            _ => self.push_content(byte),
        }
    }

    fn push_content(&mut self, byte: u8) -> Result<(), ServerFramingError> {
        let length = self.buffer.len();
        let is_in_tags = !self.is_past_tags && self.buffer.first() == Some(&b'@');
        if is_in_tags && byte != b' ' && length > SERVER_TAG_SECTION_DATA_BYTES {
            return Err(ServerFramingError::TagSectionTooLong);
        }
        if length >= MAX_COMMAND_BYTES {
            return Err(ServerFramingError::LineTooLong);
        }
        self.is_past_tags |= byte == b' ';
        self.buffer.push(byte);
        Ok(())
    }

    fn end_line(
        &mut self,
        emit: &mut impl FnMut(ServerFramedLine<'_>),
    ) -> Result<(), ServerFramingError> {
        if self.buffer.is_empty() {
            return Err(ServerFramingError::EmptyLine);
        }
        let Ok(line) = std::str::from_utf8(&self.buffer) else {
            return Err(ServerFramingError::InvalidUtf8);
        };
        emit(ServerFramedLine { line });
        self.clear();
        Ok(())
    }

    fn clear(&mut self) {
        self.buffer.as_mut_slice().zeroize();
        self.buffer.clear();
        self.is_past_tags = false;
        self.pending_carriage_return = false;
    }
}

impl Drop for ServerStreamFramer {
    fn drop(&mut self) {
        self.clear();
    }
}
