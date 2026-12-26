//! A line of a client, taken apart.

use std::error::Error;
use std::fmt;

use zeroize::{Zeroize as _, Zeroizing};

use crate::{
    Answer, FramedLine, FramingError, MAX_PARAMETERS, ParsedTags, TagError, parse_client_tags,
    render_tags,
};

/// One line of a client, taken apart.
///
/// A line that is no message has a [fault](Self::fault). Of its parts only the command and the
/// label are left, for the answer that refuses it.
#[derive(Eq, PartialEq)]
pub struct ParsedMessage {
    tags: ParsedTags,
    wire_bytes: usize,
    command: String,
    parameters: Vec<String>,
    answer: Answer,
    fault: Option<MessageParseError>,
}

impl ParsedMessage {
    /// What is left of a line that is no message.
    pub(crate) fn unreadable(fault: MessageParseError, command: String, label: ParsedTags) -> Self {
        Self {
            answer: Answer::new(0, label_of(&label)),
            tags: label,
            wire_bytes: command.len(),
            command,
            parameters: Vec::new(),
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

    /// The tags in the order of the line.
    #[must_use]
    pub fn tags(&self) -> &ParsedTags {
        &self.tags
    }

    /// How the answer to the line is marked.
    #[must_use]
    pub const fn answer(&self) -> &Answer {
        &self.answer
    }

    /// The marks of an answer that is sent in several parts.
    pub const fn answer_mut(&mut self) -> &mut Answer {
        &mut self.answer
    }

    /// Fixes how the line is answered: as line number `line` of its connection, and with its label
    /// only if the client asked for that.
    pub fn address_answer(&mut self, line: u64, with_label: bool) {
        let label = with_label.then(|| label_of(&self.tags)).flatten();
        self.answer = Answer::new(line, label);
    }

    /// The memory that the parts of the line take.
    #[must_use]
    pub fn requested_backing_bytes(&self) -> usize {
        let texts: usize = self.parameters.iter().map(String::capacity).sum();
        self.tags.backing_bytes()
            + self.answer.backing_bytes()
            + self.command.capacity()
            + self.parameters.capacity() * size_of::<String>()
            + texts
    }

    /// The command in upper case.
    #[must_use]
    pub fn command(&self) -> &str {
        &self.command
    }

    /// The client-only tags sorted by their keys. One without a value has an empty one.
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
        let tags = self.tags().iter().filter(|tag| tag.is_client_only());
        let tags = Zeroizing::new(render_tags(tags)?);
        // It is never longer than it was, and does not grow, so no copy of it stays behind.
        let mut line = Zeroizing::new(String::with_capacity(self.wire_bytes));
        if !tags.is_empty() {
            line.push('@');
            line.push_str(&tags);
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

    /// Takes the parameter at `index` out, such as a password, so that nobody else has a copy of it.
    /// An empty one stays in its place.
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

/// Why a line is no message.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MessageParseError {
    /// The line did not pass the framing.
    Framing(FramingError),
    /// There is no line any more.
    EndOfStream,
    /// It has a prefix, which only lines of the relay have.
    ClientPrefix,
    /// Nothing follows the tags.
    UnterminatedTags,
    /// The tags are wrong.
    Tags(TagError),
    /// The command is missing or does not consist of letters.
    InvalidCommand,
    /// There are more than 15 parameters.
    TooManyParameters,
}

impl fmt::Display for MessageParseError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::Framing(_) => "the line is refused before it is read",
            Self::EndOfStream => "the client sends no more lines",
            Self::ClientPrefix => "a client does not send a prefix",
            Self::UnterminatedTags => "there is nothing behind the tags",
            Self::Tags(_) => "the tags are wrong",
            Self::InvalidCommand => "the command does not consist of letters",
            Self::TooManyParameters => "there are more than 15 parameters",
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

/// Takes a line apart. One without anything but spaces is `None`.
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
    Ok(Some(ParsedMessage {
        answer: Answer::new(0, label_of(&tags)),
        tags,
        wire_bytes,
        command: raw_command.to_ascii_uppercase(),
        parameters: parse_parameters(remaining.trim_start_matches(' '))?,
        fault: None,
    }))
}

fn label_of(tags: &ParsedTags) -> Option<String> {
    let label = tags.iter().find(|tag| tag.key() == "label")?;
    label.value().map(str::to_owned)
}

fn parse_parameters(mut rest: &str) -> Result<Vec<String>, MessageParseError> {
    let mut parameters = Vec::with_capacity(count_parameters(rest)?);
    while !rest.is_empty() {
        let (parameter, remaining) = split_parameter(rest);
        parameters.push(parameter.to_owned());
        rest = remaining;
    }
    Ok(parameters)
}

fn count_parameters(mut rest: &str) -> Result<usize, MessageParseError> {
    let mut count = 0;
    while !rest.is_empty() {
        if count == MAX_PARAMETERS {
            return Err(MessageParseError::TooManyParameters);
        }
        count += 1;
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

#[cfg(test)]
mod tests {
    use std::error::Error;

    use super::parse_message;
    use crate::FramedLine;

    /// Whoever keeps a line reserves this much for it.
    #[test]
    fn the_memory_of_a_line_counts_all_its_parts() -> Result<(), Box<dyn Error>> {
        for (line, tags, texts, parameters) in [
            ("AWAY", 0, 4, 0),
            ("KICK #room Sam :Bye now", 0, 4 + 5 + 3 + 7, 3),
            // The label is also kept for the answer.
            (
                "@label=abc;+x PRIVMSG Sam :a",
                2,
                5 + 3 + 3 + 2 + 7 + 3 + 1,
                2,
            ),
        ] {
            let message = parse_message(FramedLine::new(line)?)?.ok_or("no message")?;
            let bytes = tags * 6 + texts + parameters * size_of::<String>();
            assert_eq!(message.requested_backing_bytes(), bytes, "{line}");
        }
        Ok(())
    }
}
