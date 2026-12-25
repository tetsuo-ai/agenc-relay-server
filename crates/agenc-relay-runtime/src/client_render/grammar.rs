//! Refusals of lines that the client grammar does not accept.

use agenc_relay_client_wire::{
    CapabilityState, FramingError, MessageParseError, RegistrationGrammarError, ReplyKind,
    StandardReplies, TagError, WireMessage, numeric_reply,
};
use agenc_relay_types::{CLIENT_COMMANDS, PublicErrorCode};

use super::{INVALID_ARGUMENTS, description};
use crate::RuntimeError;

const MISSING_CAPABILITY: &str = "A capability that this command needs is not enabled";
/// The most that a refusal repeats of a command that nobody knows.
const MAX_SHOWN_COMMAND_BYTES: usize = 32;

/// How a standard reply names a command. One that no client has is not repeated.
pub(super) fn named(command: &str) -> &str {
    if CLIENT_COMMANDS.contains(&command) {
        command
    } else {
        "*"
    }
}

/// How a numeric names a command.
pub(super) fn shown(command: &str) -> &str {
    command.get(..MAX_SHOWN_COMMAND_BYTES).unwrap_or(command)
}

/// Answers a line that the client grammar refuses.
pub(crate) fn grammar_failure(
    capabilities: &CapabilityState,
    prefix: &str,
    nickname: &str,
    command: &str,
    error: RegistrationGrammarError,
) -> Result<WireMessage, RuntimeError> {
    let refused = RefusedLine {
        capabilities: StandardReplies::negotiated(capabilities),
        prefix,
        nickname,
        command: shown(command),
    };
    match error {
        RegistrationGrammarError::Unreadable(fault) => refused.unreadable(fault),
        RegistrationGrammarError::InvalidArgument => refused.invalid(INVALID_ARGUMENTS),
        RegistrationGrammarError::NeedMoreParameters if command == "NICK" => {
            refused.numeric(431, &[], "No nickname given")
        }
        RegistrationGrammarError::NeedMoreParameters => {
            refused.numeric(461, &[command], "Not enough parameters")
        }
        RegistrationGrammarError::InputTooLong => refused.too_long(),
        RegistrationGrammarError::NoPrivileges => refused.numeric(481, &[], "Permission denied"),
        RegistrationGrammarError::UnknownCommand => refused.unknown(),
        RegistrationGrammarError::MissingCapability => {
            refused.numeric(421, &[command], MISSING_CAPABILITY)
        }
        RegistrationGrammarError::AllocationFailed => refused.later(),
    }
}

struct RefusedLine<'a> {
    capabilities: StandardReplies,
    prefix: &'a str,
    nickname: &'a str,
    command: &'a str,
}

impl RefusedLine<'_> {
    fn unreadable(&self, fault: MessageParseError) -> Result<WireMessage, RuntimeError> {
        match fault {
            MessageParseError::Framing(FramingError::InvalidUtf8) => {
                self.invalid("The line is not UTF-8")
            }
            MessageParseError::Framing(_)
            | MessageParseError::Tags(TagError::RawSectionTooLong) => self.too_long(),
            // With it the connection ends, and nobody is refused anything.
            MessageParseError::EndOfStream => self.invalid(INVALID_ARGUMENTS),
            MessageParseError::ClientPrefix => self.invalid("A client does not send a prefix"),
            MessageParseError::Tags(TagError::DuplicateKey) => {
                self.invalid("A message tag is there twice")
            }
            MessageParseError::Tags(
                TagError::CorrelationValueTooLong
                | TagError::ClientOnlyKeyTooLong
                | TagError::ClientOnlyValueTooLong
                | TagError::ClientOnlyTotalTooLong
                | TagError::TooManyClientOnlyTags,
            ) => self.invalid("The message tags are too long"),
            MessageParseError::Tags(TagError::AllocationFailed | TagError::Overflow)
            | MessageParseError::AllocationFailed
            | MessageParseError::Overflow => self.later(),
            MessageParseError::Tags(_) | MessageParseError::UnterminatedTags => {
                self.invalid("Invalid message tags")
            }
            MessageParseError::InvalidCommand => self.unknown(),
            MessageParseError::TooManyParameters => self.invalid("Too many parameters"),
        }
    }

    fn invalid(&self, reason: &'static str) -> Result<WireMessage, RuntimeError> {
        if self.capabilities.enabled() {
            return self.standard(PublicErrorCode::INVALIDARGUMENT, reason);
        }
        self.numeric(461, &[self.command], reason)
    }

    fn unknown(&self) -> Result<WireMessage, RuntimeError> {
        self.numeric(421, &[self.command], "Unknown command")
    }

    fn too_long(&self) -> Result<WireMessage, RuntimeError> {
        self.numeric(417, &[], "Input line was too long")
    }

    /// The same line may be accepted later.
    fn later(&self) -> Result<WireMessage, RuntimeError> {
        if self.capabilities.enabled() {
            return self.standard(PublicErrorCode::SERVERBUSY, "Server is busy");
        }
        let text = "Please wait a while and try again.";
        self.numeric(263, &[self.command], text)
    }

    fn standard(
        &self,
        code: PublicErrorCode,
        text: &'static str,
    ) -> Result<WireMessage, RuntimeError> {
        let (kind, command) = (ReplyKind::Fail, named(self.command));
        let text = description(text)?;
        self.capabilities
            .render(self.prefix, kind, command, code, &[], text)
            .map_err(|_| RuntimeError::InvalidValue)
    }

    fn numeric(
        &self,
        code: u16,
        parameters: &[&str],
        text: &str,
    ) -> Result<WireMessage, RuntimeError> {
        numeric_reply(self.prefix, code, self.nickname, parameters, Some(text))
            .map_err(|_| RuntimeError::InvalidValue)
    }
}

#[cfg(test)]
mod tests {
    use std::error::Error;

    use super::*;
    use crate::test_support::text_of;

    /// The refusal of a line that "sam" sent, without the server prefix.
    fn refusal(
        capability: &str,
        command: &str,
        error: RegistrationGrammarError,
    ) -> Result<String, Box<dyn Error>> {
        let capabilities = CapabilityState::with_enabled(capability)?;
        let line = grammar_failure(&capabilities, "server", "sam", command, error)?;
        let line = text_of(&line);
        Ok(line.strip_prefix(":server ").ok_or("no prefix")?.to_owned())
    }

    #[test]
    fn a_command_outside_the_grammar_is_refused_with_its_reason() -> Result<(), Box<dyn Error>> {
        use RegistrationGrammarError::{
            AllocationFailed, InputTooLong, InvalidArgument, MissingCapability, NeedMoreParameters,
            NoPrivileges, UnknownCommand,
        };
        for (command, error, line) in [
            (
                "KICK",
                InvalidArgument,
                "461 sam KICK :Invalid command arguments",
            ),
            (
                "KICK",
                NeedMoreParameters,
                "461 sam KICK :Not enough parameters",
            ),
            ("NICK", NeedMoreParameters, "431 sam :No nickname given"),
            ("KICK", InputTooLong, "417 sam :Input line was too long"),
            ("KILL", NoPrivileges, "481 sam :Permission denied"),
            ("BOGUS", UnknownCommand, "421 sam BOGUS :Unknown command"),
            (
                "ACCT",
                MissingCapability,
                "421 sam ACCT :A capability that this command needs is not enabled",
            ),
            (
                "KICK",
                AllocationFailed,
                "263 sam KICK :Please wait a while and try again.",
            ),
        ] {
            assert_eq!(refusal("", command, error)?, line);
        }
        assert_eq!(
            refusal("standard-replies", "KICK", InvalidArgument)?,
            "FAIL KICK INVALID_ARGUMENT :Invalid command arguments"
        );
        assert_eq!(
            refusal("standard-replies", "KICK", AllocationFailed)?,
            "FAIL KICK SERVER_BUSY :Server is busy"
        );
        Ok(())
    }

    #[test]
    fn a_line_that_is_no_message_is_refused_with_its_fault() -> Result<(), Box<dyn Error>> {
        use MessageParseError::{
            ClientPrefix, Framing, InvalidCommand, Overflow, Tags, TooManyParameters,
            UnterminatedTags,
        };
        for (fault, line) in [
            (
                ClientPrefix,
                "INVALID_ARGUMENT :A client does not send a prefix",
            ),
            (
                Tags(TagError::DuplicateKey),
                "INVALID_ARGUMENT :A message tag is there twice",
            ),
            (
                Tags(TagError::CorrelationValueTooLong),
                "INVALID_ARGUMENT :The message tags are too long",
            ),
            (
                Tags(TagError::ClientOnlyKeyTooLong),
                "INVALID_ARGUMENT :The message tags are too long",
            ),
            (
                Tags(TagError::InvalidKey),
                "INVALID_ARGUMENT :Invalid message tags",
            ),
            (UnterminatedTags, "INVALID_ARGUMENT :Invalid message tags"),
            (TooManyParameters, "INVALID_ARGUMENT :Too many parameters"),
            (
                Framing(FramingError::InvalidUtf8),
                "INVALID_ARGUMENT :The line is not UTF-8",
            ),
            (Overflow, "SERVER_BUSY :Server is busy"),
        ] {
            let error = RegistrationGrammarError::Unreadable(fault);
            for command in ["KICK", "*"] {
                let expected = format!("FAIL {command} {line}");
                assert_eq!(refusal("standard-replies", command, error)?, expected);
            }
        }
        for (fault, line) in [
            (
                Tags(TagError::DuplicateKey),
                "461 sam KICK :A message tag is there twice",
            ),
            (InvalidCommand, "421 sam KICK :Unknown command"),
            (
                Framing(FramingError::LineTooLong),
                "417 sam :Input line was too long",
            ),
            (
                Framing(FramingError::ClientTagsTooLong),
                "417 sam :Input line was too long",
            ),
        ] {
            let error = RegistrationGrammarError::Unreadable(fault);
            assert_eq!(refusal("", "KICK", error)?, line);
        }
        Ok(())
    }

    #[test]
    fn a_refusal_does_not_repeat_a_command_without_end() -> Result<(), Box<dyn Error>> {
        use RegistrationGrammarError::{AllocationFailed, UnknownCommand};
        let command = "A".repeat(8_701);
        let shown = "A".repeat(32);
        assert_eq!(
            refusal("standard-replies", &command, UnknownCommand)?,
            format!("421 sam {shown} :Unknown command")
        );
        assert_eq!(
            refusal("standard-replies", &command, AllocationFailed)?,
            "FAIL * SERVER_BUSY :Server is busy"
        );
        Ok(())
    }
}
