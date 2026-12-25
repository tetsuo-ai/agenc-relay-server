//! Lines of clients that are no messages.
//!
//! Such a line is refused in its turn, like a command that cannot be carried out, and the
//! connection goes on. The refusal names the command and has the label, as far as they can be told.

use agenc_relay_types::CLIENT_COMMANDS;

use crate::{
    FramedLine, MessageParseError, ParsedMessage, ParsedTags, RefusedLine, parse_client_tags,
    parse_message,
};

/// Reads one complete line of a client, or `None` if there is nothing in it. A line that is no
/// message becomes one with a [fault](ParsedMessage::fault).
#[must_use]
pub fn read_line(line: Result<FramedLine<'_>, RefusedLine<'_>>) -> Option<ParsedMessage> {
    match line {
        Ok(line) => {
            let text = line.as_str();
            parse_message(line).unwrap_or_else(|fault| Some(unreadable(text, fault)))
        }
        Err(line) => {
            let fault = MessageParseError::Framing(line.error());
            Some(unreadable(without_cut_word(line.beginning()), fault))
        }
    }
}

/// Leaves out the tag or the command at the end, which may have lost a part.
fn without_cut_word(beginning: &str) -> &str {
    beginning
        .rsplit_once([' ', ';'])
        .map_or("", |(whole, _)| whole)
}

fn unreadable(line: &str, fault: MessageParseError) -> ParsedMessage {
    let line = line.trim_start_matches(' ');
    let (tags, rest) = match line.strip_prefix('@') {
        Some(tagged) => tagged.split_once(' ').unwrap_or((tagged, "")),
        None => ("", line),
    };
    ParsedMessage::unreadable(fault, command_of(rest), label_among(tags))
}

/// The label, if there is exactly one.
fn label_among(tags: &str) -> ParsedTags {
    let mut labels = tags
        .split(';')
        .filter(|tag| tag.split('=').next() == Some("label"));
    let label = labels.next().filter(|_| labels.next().is_none());
    label
        .and_then(|label| parse_client_tags(label).ok())
        .unwrap_or_else(ParsedTags::empty)
}

/// The command, which may stand behind a prefix, or `*` if there is none that a client can use.
fn command_of(line: &str) -> String {
    let mut words = line.split(' ').filter(|word| !word.is_empty());
    let first = words.next().unwrap_or_default();
    let word = if first.starts_with(':') {
        words.next().unwrap_or_default()
    } else {
        first
    };
    let known = CLIENT_COMMANDS
        .iter()
        .find(|command| command.eq_ignore_ascii_case(word));
    known.map_or("*", |command| *command).to_owned()
}

#[cfg(test)]
mod tests {
    use std::error::Error;

    use super::read_line;
    use crate::{FramingError, MAX_COMMAND_BYTES, MessageParseError, ParsedMessage, StreamFramer};

    fn read(line: &[u8]) -> Result<ParsedMessage, Box<dyn Error>> {
        let mut read = None;
        let mut framer = StreamFramer::new()?;
        framer.feed(line, |line| read = read_line(line))?;
        framer.feed(b"\r\n", |line| read = read_line(line))?;
        read.ok_or_else(|| "no line".into())
    }

    fn label(message: &ParsedMessage) -> Option<String> {
        let label = message.tags().iter().find(|tag| tag.key() == "label")?;
        label.value().map(str::to_owned)
    }

    #[test]
    fn a_line_with_a_fault_still_has_its_command_and_its_label() -> Result<(), Box<dyn Error>> {
        let long_tag = format!("@label=a;+t={} PRIVMSG #x :hi", "t".repeat(257));
        for (line, command) in [
            ("@label=a;+x=1;+x=2 privmsg #x :hi", "PRIVMSG"),
            ("@label=a;=1 NOTICE #x :hi", "NOTICE"),
            (long_tag.as_str(), "PRIVMSG"),
            ("@label=a :amy!u@h JOIN #x", "JOIN"),
            (
                "@label=a TOPIC 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16",
                "TOPIC",
            ),
            ("@label=a P1NG", "*"),
            ("@label=a", "*"),
        ] {
            let message = read(line.as_bytes())?;
            assert!(message.fault().is_some(), "{line}");
            assert_eq!(message.command(), command, "{line}");
            assert_eq!(label(&message).as_deref(), Some("a"), "{line}");
            assert!(message.parameters().is_empty(), "{line}");
        }
        Ok(())
    }

    #[test]
    fn a_label_that_is_none_is_left_out() -> Result<(), Box<dyn Error>> {
        let long = format!("@label={} PING :1", "a".repeat(65));
        for line in [
            "@label=a;label=b PING :1",
            "@label;=1 PING :1",
            long.as_str(),
        ] {
            let message = read(line.as_bytes())?;
            assert!(message.fault().is_some(), "{line}");
            assert_eq!(message.command(), "PING", "{line}");
            assert_eq!(label(&message), None, "{line}");
        }
        Ok(())
    }

    #[test]
    fn a_line_that_is_too_long_has_no_parts_that_were_cut() -> Result<(), Box<dyn Error>> {
        let text = "x".repeat(MAX_COMMAND_BYTES);
        let too_long = Some(MessageParseError::Framing(FramingError::LineTooLong));
        let message = read(format!("@label=a PRIVMSG #x :{text}").as_bytes())?;
        assert_eq!(message.fault(), too_long);
        assert_eq!(message.command(), "PRIVMSG");
        assert_eq!(label(&message).as_deref(), Some("a"));

        let message = read(format!("PING{text}").as_bytes())?;
        assert_eq!((message.fault(), message.command()), (too_long, "*"));

        let tags = "t".repeat(4_080);
        let message = read(format!("@label=a;{tags};label=bcdefghijklm PING").as_bytes())?;
        let tags_too_long = MessageParseError::Framing(FramingError::ClientTagsTooLong);
        assert_eq!(message.fault(), Some(tags_too_long));
        assert_eq!(label(&message).as_deref(), Some("a"));
        Ok(())
    }

    #[test]
    fn a_line_that_is_not_utf_8_is_read_up_to_there() -> Result<(), Box<dyn Error>> {
        let not_utf_8 = Some(MessageParseError::Framing(FramingError::InvalidUtf8));
        let message = read(b"@label=a PRIVMSG #x :caf\xe9")?;
        assert_eq!((message.fault(), message.command()), (not_utf_8, "PRIVMSG"));
        assert_eq!(label(&message).as_deref(), Some("a"));
        let message = read(b"PRIVMSG\xe9 #x :hi")?;
        assert_eq!((message.fault(), message.command()), (not_utf_8, "*"));
        Ok(())
    }

    #[test]
    fn a_message_is_read_as_it_is_and_nothing_as_nothing() -> Result<(), Box<dyn Error>> {
        let message = read(b"@label=a PRIVMSG #x :hi")?;
        assert_eq!(message.fault(), None);
        assert_eq!(message.parameters(), ["#x", "hi"]);
        assert!(read(b"   ").is_err());
        Ok(())
    }
}
