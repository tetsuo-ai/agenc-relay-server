//! Total syntax parsing for one already framed client message.

use std::error::Error;
use std::fmt;

use zeroize::{Zeroize as _, Zeroizing};

use crate::{
    Answer, FramedLine, FramingError, MAX_PARAMETERS, MessageTag, ParsedTags, TagError,
    parse_client_tags, render_tags,
};

/// One line of a client, taken apart, without authorization or domain effects.
///
/// A line that is no message has a [fault](Self::fault). Of its parts only the command and the
/// label are left, for the answer that refuses it.
#[derive(Eq, PartialEq)]
pub struct ParsedMessage {
    tags: ParsedTags,
    wire_bytes: usize,
    requested_backing_bytes: usize,
    command: String,
    parameters: Vec<String>,
    answer: Answer,
    fault: Option<MessageParseError>,
}

impl ParsedMessage {
    /// What is left of a line that is no message.
    pub(crate) fn unreadable(fault: MessageParseError, command: String, label: ParsedTags) -> Self {
        let (text, ranges) = label.requested_backing_capacities();
        let answer = Answer::new(0, label_of(&label));
        Self {
            // The label is there twice, as a tag and as the mark of the answer.
            requested_backing_bytes: command.len() + 2 * text + ranges,
            wire_bytes: command.len() + text,
            tags: label,
            command,
            parameters: Vec::new(),
            answer,
            fault: Some(fault),
        }
    }

    /// The last line of a client whose stream no longer consists of lines.
    #[must_use]
    pub fn broken_stream(error: FramingError) -> Self {
        let fault = MessageParseError::Framing(error);
        Self::unreadable(fault, "*".to_owned(), ParsedTags::empty())
    }

    /// Stands behind the last line of a client that sends nothing more, so that its end has its
    /// turn like a line.
    #[must_use]
    pub fn end_of_stream() -> Self {
        let fault = MessageParseError::EndOfStream;
        Self::unreadable(fault, "*".to_owned(), ParsedTags::empty())
    }

    /// Why the line is no message, if it is none.
    #[must_use]
    pub const fn fault(&self) -> Option<MessageParseError> {
        self.fault
    }

    /// Returns parsed tags in their received order.
    #[must_use]
    pub fn tags(&self) -> &ParsedTags {
        &self.tags
    }

    /// Returns how the answer to this message is marked.
    #[must_use]
    pub const fn answer(&self) -> &Answer {
        &self.answer
    }

    /// Returns the marks of an answer that is sent in several parts.
    pub const fn answer_mut(&mut self) -> &mut Answer {
        &mut self.answer
    }

    /// Fixes how this message is answered: as line number `line` of its
    /// connection, and with its label only if the client asked for that.
    pub fn address_answer(&mut self, line: u64, with_label: bool) {
        let label = with_label.then(|| label_of(&self.tags)).flatten();
        self.answer = Answer::new(line, label);
    }

    /// Returns the original framed payload length, excluding any TCP CRLF.
    #[must_use]
    pub const fn wire_bytes(&self) -> usize {
        self.wire_bytes
    }

    /// Returns the exact capacities requested for retained parsed backing.
    ///
    /// This excludes the inline [`ParsedMessage`] value and allocator page
    /// charging. It is the logical byte quantity to reserve against a parsed
    /// command arena before transferring ownership of this message.
    #[must_use]
    pub const fn requested_backing_bytes(&self) -> usize {
        self.requested_backing_bytes
    }

    /// Returns the canonical uppercase command.
    #[must_use]
    pub fn command(&self) -> &str {
        &self.command
    }

    /// Returns the client-only tags sorted by key, an absent value as an
    /// empty one.
    #[must_use]
    pub fn client_only_tags(&self) -> Vec<(String, String)> {
        let client_only = self.tags().iter().filter(|tag| tag.is_client_only());
        let mut tags: Vec<_> = client_only
            .map(|tag| (tag.key().to_owned(), tag.value().unwrap_or("").to_owned()))
            .collect();
        tags.sort_unstable();
        tags
    }

    /// Writes the message as one line again, for whoever carries the command out. Of its tags only
    /// the client-only ones are part of the command.
    pub fn to_line(&self) -> Result<Zeroizing<String>, TagError> {
        let mut tags = Vec::new();
        for tag in self.tags().iter().filter(|tag| tag.is_client_only()) {
            tags.push(MessageTag::new(tag.key(), tag.value())?);
        }
        let mut line = Zeroizing::new(String::new());
        line.try_reserve_exact(self.wire_bytes)
            .map_err(|_| TagError::AllocationFailed)?;
        if !tags.is_empty() {
            line.push('@');
            line.push_str(&Zeroizing::new(render_tags(&tags)?));
            line.push(' ');
        }
        line.push_str(&self.command);
        for parameter in &self.parameters {
            line.push_str(if needs_colon(parameter) { " :" } else { " " });
            line.push_str(parameter);
        }
        Ok(line)
    }

    /// The parameters in their order. The colon in front of the last one is not part of it, and
    /// nothing depends on whether it was there.
    #[must_use]
    pub fn parameters(&self) -> &[String] {
        &self.parameters
    }

    /// Moves one zero-based parameter out for a secret-owning runtime adapter,
    /// leaving an empty value in its place.
    ///
    /// This preserves the parsed command and tag context needed for a later
    /// logical response without retaining a second copy of the secret.
    pub fn take_parameter(&mut self, index: usize) -> Option<String> {
        self.parameters.get_mut(index).map(std::mem::take)
    }
}

/// Whether a parameter can be written only at the end of a line and behind a colon.
pub(crate) fn needs_colon(parameter: &str) -> bool {
    parameter.is_empty() || parameter.starts_with(':') || parameter.contains(' ')
}

impl fmt::Debug for ParsedMessage {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ParsedMessage")
            .field("tag_count", &self.tags.len())
            .field("command", &self.command)
            .field("parameter_count", &self.parameters.len())
            .finish()
    }
}

impl Drop for ParsedMessage {
    fn drop(&mut self) {
        self.command.zeroize();
        for parameter in &mut self.parameters {
            parameter.zeroize();
        }
    }
}

/// Closed syntax parser failures.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MessageParseError {
    /// The line did not pass the framing.
    Framing(FramingError),
    /// There is no line any more.
    EndOfStream,
    /// Client prefixes are forbidden.
    ClientPrefix,
    /// A tag section lacked its required separating space.
    UnterminatedTags,
    /// Message-tag validation failed.
    Tags(TagError),
    /// The command was empty or contained non-ASCII-letter bytes.
    InvalidCommand,
    /// More than 15 parameters were supplied.
    TooManyParameters,
    /// A parsed backing-capacity calculation overflowed.
    Overflow,
    /// A bounded parser allocation failed.
    AllocationFailed,
}

impl fmt::Display for MessageParseError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::Framing(_) => "client line is refused by the framing",
            Self::EndOfStream => "client sends no more lines",
            Self::ClientPrefix => "client messages may not contain a prefix",
            Self::UnterminatedTags => "message tag section lacks a separating space",
            Self::Tags(_) => "message tags are invalid",
            Self::InvalidCommand => "client command must contain only ASCII letters",
            Self::TooManyParameters => "client message has more than 15 parameters",
            Self::Overflow => "client message backing-capacity calculation overflowed",
            Self::AllocationFailed => "client message allocation failed",
        };
        formatter.write_str(message)
    }
}

impl Error for MessageParseError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Framing(error) => Some(error),
            Self::Tags(error) => Some(error),
            _ => None,
        }
    }
}

impl From<TagError> for MessageParseError {
    fn from(error: TagError) -> Self {
        Self::Tags(error)
    }
}

/// Parses one non-empty UTF-8 protocol line; empty lines return `None`.
pub fn parse_message(line: FramedLine<'_>) -> Result<Option<ParsedMessage>, MessageParseError> {
    let wire_bytes = line.as_str().len();
    let mut rest = line.as_str().trim_start_matches(' ');
    if rest.is_empty() {
        return Ok(None);
    }
    let tags = if let Some(tagged) = rest.strip_prefix('@') {
        let Some((raw_tags, remaining)) = tagged.split_once(' ') else {
            return Err(MessageParseError::UnterminatedTags);
        };
        rest = remaining.trim_start_matches(' ');
        parse_client_tags(raw_tags)?
    } else {
        ParsedTags::empty()
    };
    if rest.starts_with(':') {
        return Err(MessageParseError::ClientPrefix);
    }
    let (raw_command, remaining) = rest.split_once(' ').unwrap_or((rest, ""));
    if raw_command.is_empty() || !raw_command.bytes().all(|byte| byte.is_ascii_alphabetic()) {
        return Err(MessageParseError::InvalidCommand);
    }
    let mut command = String::new();
    command
        .try_reserve_exact(raw_command.len())
        .map_err(|_| MessageParseError::AllocationFailed)?;
    command.extend(
        raw_command
            .bytes()
            .map(|byte| char::from(byte.to_ascii_uppercase())),
    );
    rest = remaining.trim_start_matches(' ');
    let parameters = parse_parameters(rest)?;
    let label = label_of(&tags);
    let requested_backing_bytes = calculate_requested_backing_bytes(&tags, &command, &parameters)?
        .checked_add(label.as_ref().map_or(0, String::len))
        .ok_or(MessageParseError::Overflow)?;
    let answer = Answer::new(0, label);
    Ok(Some(ParsedMessage {
        tags,
        wire_bytes,
        requested_backing_bytes,
        command,
        parameters,
        answer,
        fault: None,
    }))
}

fn label_of(tags: &ParsedTags) -> Option<String> {
    let label = tags.iter().find(|tag| tag.key() == "label")?;
    label.value().map(str::to_owned)
}

fn parse_parameters(mut rest: &str) -> Result<Vec<String>, MessageParseError> {
    let mut parameters = Vec::new();
    parameters
        .try_reserve_exact(count_parameters(rest)?)
        .map_err(|_| MessageParseError::AllocationFailed)?;
    while !rest.is_empty() {
        let (parameter, remaining) = split_parameter(rest);
        parameters.push(copy_string(parameter)?);
        rest = remaining;
    }
    Ok(parameters)
}

fn count_parameters(mut rest: &str) -> Result<usize, MessageParseError> {
    let mut count = 0_usize;
    while !rest.is_empty() {
        if count >= MAX_PARAMETERS {
            return Err(MessageParseError::TooManyParameters);
        }
        count = count
            .checked_add(1)
            .ok_or(MessageParseError::TooManyParameters)?;
        (_, rest) = split_parameter(rest);
    }
    Ok(count)
}

/// The first parameter of a text that is not empty, and what follows it. Behind a colon everything
/// is one parameter.
fn split_parameter(text: &str) -> (&str, &str) {
    if let Some(last) = text.strip_prefix(':') {
        return (last, "");
    }
    let (parameter, rest) = text.split_once(' ').unwrap_or((text, ""));
    (parameter, rest.trim_start_matches(' '))
}

fn copy_string(value: &str) -> Result<String, MessageParseError> {
    let mut owned = String::new();
    owned
        .try_reserve_exact(value.len())
        .map_err(|_| MessageParseError::AllocationFailed)?;
    owned.push_str(value);
    Ok(owned)
}

fn calculate_requested_backing_bytes(
    tags: &ParsedTags,
    command: &str,
    parameters: &[String],
) -> Result<usize, MessageParseError> {
    let (tag_text, tag_ranges) = tags.requested_backing_capacities();
    let parameter_table = parameters
        .len()
        .checked_mul(size_of::<String>())
        .ok_or(MessageParseError::Overflow)?;
    let mut total = tag_text
        .checked_add(tag_ranges)
        .and_then(|bytes| bytes.checked_add(command.len()))
        .and_then(|bytes| bytes.checked_add(parameter_table))
        .ok_or(MessageParseError::Overflow)?;
    for parameter in parameters {
        total = total
            .checked_add(parameter.len())
            .ok_or(MessageParseError::Overflow)?;
    }
    Ok(total)
}

#[cfg(test)]
mod tests {
    use std::error::Error;

    use super::{MessageParseError, ParsedMessage, parse_message};
    use crate::tags::PARSED_TAG_DESCRIPTOR_BYTES;
    use crate::{FramedLine, MAX_CLIENT_TAG_DATA_BYTES, MAX_COMMAND_BYTES, MAX_PARAMETERS};

    const KEY_ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    const HARD_PARSED_ARENA_BYTES: usize = 128 * 1_024;
    const ALLOCATION_BOOKKEEPING_BYTES: usize = 256;
    const ALLOCATION_PAGE_BYTES: usize = 4_096;

    #[test]
    fn maximal_message_stays_below_the_hard_parsed_arena() -> Result<(), Box<dyn Error>> {
        let tags = maximal_two_byte_key_section()?;
        let command_bytes = MAX_COMMAND_BYTES
            .checked_sub(tags.len().saturating_add(2))
            .ok_or(MessageParseError::Overflow)?;
        let command = maximal_parameter_section(command_bytes);
        let line = format!("@{tags} {command}");
        let Some(message) = parse_message(FramedLine::new(&line)?)? else {
            return Err(MessageParseError::InvalidCommand.into());
        };
        assert_eq!(message.wire_bytes(), line.len());
        assert_eq!(message.requested_backing_bytes(), 18_599);

        let actual_charge = requested_allocation_charge(&message);
        assert_eq!(actual_charge, 90_112);
        assert!(actual_charge < HARD_PARSED_ARENA_BYTES);

        let maximum_tag_count = MAX_CLIENT_TAG_DATA_BYTES.div_ceil(2);
        let conservative_charge = allocation_charge(MAX_CLIENT_TAG_DATA_BYTES)
            + allocation_charge(maximum_tag_count * PARSED_TAG_DESCRIPTOR_BYTES)
            + allocation_charge(MAX_PARAMETERS * size_of::<String>())
            + allocation_charge(MAX_COMMAND_BYTES);
        assert_eq!(conservative_charge, 45_056);
        assert!(conservative_charge < HARD_PARSED_ARENA_BYTES);
        let conservative_requested_backing = MAX_CLIENT_TAG_DATA_BYTES
            + maximum_tag_count * PARSED_TAG_DESCRIPTOR_BYTES
            + MAX_PARAMETERS * size_of::<String>()
            + MAX_COMMAND_BYTES;
        assert_eq!(conservative_requested_backing, 29_531);
        assert!(conservative_requested_backing < 32 * 1_024);
        Ok(())
    }

    #[test]
    fn sixteenth_parameter_is_rejected_before_growth() -> Result<(), Box<dyn Error>> {
        let fifteen = "A x x x x x x x x x x x x x x x";
        assert!(parse_message(FramedLine::new(fifteen)?)?.is_some());
        for sixteenth in ["x", ":x", ":"] {
            let line = format!("{fifteen} {sixteenth}");
            assert_eq!(
                parse_message(FramedLine::new(&line)?).err(),
                Some(MessageParseError::TooManyParameters)
            );
        }
        Ok(())
    }

    #[test]
    fn parser_covers_empty_prefix_command_and_parameter_shapes() -> Result<(), Box<dyn Error>> {
        assert_eq!(parse_message(FramedLine::new("   ")?)?, None);
        assert_eq!(
            parse_message(FramedLine::new("@label")?).err(),
            Some(MessageParseError::UnterminatedTags)
        );
        assert_eq!(
            parse_message(FramedLine::new(":server PING")?).err(),
            Some(MessageParseError::ClientPrefix)
        );
        for line in ["@label=one    ", "123", "P1NG"] {
            assert_eq!(
                parse_message(FramedLine::new(line)?).err(),
                Some(MessageParseError::InvalidCommand),
                "{line:?}"
            );
        }
        Ok(())
    }

    #[test]
    fn the_last_parameter_is_the_same_with_and_without_a_colon() -> Result<(), Box<dyn Error>> {
        for (line, parameters) in [
            ("A", &[][..]),
            ("A one", &["one"]),
            ("A :one", &["one"]),
            ("A one two", &["one", "two"]),
            ("A one  :two", &["one", "two"]),
            ("A one:two", &["one:two"]),
            ("A :one two", &["one two"]),
            ("A one ::two ", &["one", ":two "]),
            ("A one :", &["one", ""]),
            ("A one ", &["one"]),
        ] {
            let message = parse_message(FramedLine::new(line)?)?;
            let message = message.ok_or(MessageParseError::InvalidCommand)?;
            assert_eq!(message.parameters(), parameters, "{line:?}");
        }
        Ok(())
    }

    #[test]
    fn a_taken_parameter_leaves_the_others_in_their_places() -> Result<(), Box<dyn Error>> {
        let mut message = parse_message(FramedLine::new(
            "@label=crypto MODE #room +kk first :second",
        )?)?
        .ok_or(MessageParseError::InvalidCommand)?;

        assert_eq!(message.take_parameter(2).as_deref(), Some("first"));
        assert_eq!(message.parameters(), ["#room", "+kk", "", "second"]);
        assert_eq!(message.take_parameter(3).as_deref(), Some("second"));
        assert_eq!(message.parameters(), ["#room", "+kk", "", ""]);
        assert_eq!(message.take_parameter(4), None);
        assert_eq!(message.command(), "MODE");
        assert_eq!(message.tags().len(), 1);
        Ok(())
    }

    #[test]
    fn parser_error_reporting_covers_every_closed_variant() {
        let cases = [
            (
                MessageParseError::Framing(crate::FramingError::LineTooLong),
                "client line is refused by the framing",
            ),
            (
                MessageParseError::ClientPrefix,
                "client messages may not contain a prefix",
            ),
            (
                MessageParseError::UnterminatedTags,
                "message tag section lacks a separating space",
            ),
            (
                MessageParseError::Tags(crate::TagError::InvalidKey),
                "message tags are invalid",
            ),
            (
                MessageParseError::InvalidCommand,
                "client command must contain only ASCII letters",
            ),
            (
                MessageParseError::TooManyParameters,
                "client message has more than 15 parameters",
            ),
            (
                MessageParseError::Overflow,
                "client message backing-capacity calculation overflowed",
            ),
            (
                MessageParseError::AllocationFailed,
                "client message allocation failed",
            ),
        ];
        for (error, expected) in cases {
            assert_eq!(error.to_string(), expected);
        }
        assert!(Error::source(&MessageParseError::Tags(crate::TagError::InvalidKey)).is_some());
        assert!(Error::source(&MessageParseError::ClientPrefix).is_none());
    }

    #[test]
    fn parser_exercises_every_input_shape_decision() -> Result<(), Box<dyn Error>> {
        for line in [
            "PING",
            "PING token",
            "PING one two",
            "PING :trailing value",
            "@tag=value PING",
            "@tag=value   PING token",
        ] {
            assert!(parse_message(FramedLine::new(line)?)?.is_some(), "{line:?}");
        }
        for (line, expected) in [
            ("@tag", MessageParseError::UnterminatedTags),
            (
                "@ PING",
                MessageParseError::Tags(crate::TagError::InvalidKey),
            ),
            (":prefix PING", MessageParseError::ClientPrefix),
            ("@tag=value   ", MessageParseError::InvalidCommand),
            ("P1NG", MessageParseError::InvalidCommand),
        ] {
            assert_eq!(parse_message(FramedLine::new(line)?).err(), Some(expected));
        }
        assert_eq!(parse_message(FramedLine::new("   ")?)?, None);
        assert_eq!(allocation_charge(0), 0);
        Ok(())
    }

    fn requested_allocation_charge(message: &ParsedMessage) -> usize {
        let (tag_text, tag_ranges) = message.tags.actual_backing_capacities();
        let parameter_text = message
            .parameters
            .iter()
            .map(|parameter| allocation_charge(parameter.capacity()))
            .sum::<usize>();
        allocation_charge(tag_text)
            + allocation_charge(tag_ranges)
            + allocation_charge(message.command.capacity())
            + allocation_charge(message.parameters.capacity() * size_of::<String>())
            + parameter_text
    }

    fn allocation_charge(capacity: usize) -> usize {
        if capacity == 0 {
            return 0;
        }
        let charged_capacity = capacity + ALLOCATION_BOOKKEEPING_BYTES;
        let pages = charged_capacity.div_ceil(ALLOCATION_PAGE_BYTES);
        pages * ALLOCATION_PAGE_BYTES
    }

    fn maximal_parameter_section(maximum_bytes: usize) -> String {
        let mut command = String::from("A");
        for _ in 0..MAX_PARAMETERS - 1 {
            command.push_str(" x");
        }
        command.push_str(" :");
        command.push_str(&"y".repeat(maximum_bytes.saturating_sub(command.len())));
        command
    }

    fn maximal_two_byte_key_section() -> Result<String, MessageParseError> {
        const TAG_COUNT: usize = 1_365;

        let mut raw = String::new();
        raw.try_reserve_exact(MAX_CLIENT_TAG_DATA_BYTES)
            .map_err(|_| MessageParseError::AllocationFailed)?;
        for index in 0..TAG_COUNT {
            if index != 0 {
                raw.push(';');
            }
            let high = index / KEY_ALPHABET.len();
            let low = index % KEY_ALPHABET.len();
            let first = KEY_ALPHABET
                .get(high)
                .copied()
                .ok_or(MessageParseError::AllocationFailed)?;
            let second = KEY_ALPHABET
                .get(low)
                .copied()
                .ok_or(MessageParseError::AllocationFailed)?;
            raw.push(char::from(first));
            raw.push(char::from(second));
        }
        Ok(raw)
    }
}
