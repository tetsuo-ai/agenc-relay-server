#![forbid(unsafe_code)]

//! What a relay passes on to another one that carries a client's command out: the command as a line
//! and the capabilities of the client.

use std::error::Error;

use agenc_relay_client_wire::{
    CapError, CapabilityState, FramedLine, ParsedMessage, PostRegistrationCommandKind,
    RegisteredCommandHandoff, RegisteredCommandKind, RegistrationGrammarError, parse_message,
};

fn parsed(line: &str) -> Result<ParsedMessage, Box<dyn Error>> {
    parse_message(FramedLine::new(line)?)?.ok_or_else(|| "empty line".into())
}

#[test]
fn a_command_is_the_same_after_it_was_written_as_a_line_again() -> Result<(), Box<dyn Error>> {
    for line in [
        "MOTD",
        "JOIN #Room,#Other key-of-room",
        "PRIVMSG #Room,Sam :two words",
        "PRIVMSG Sam word",
        "PRIVMSG Sam :word",
        "KICK #Room Sam :",
        "TOPIC #Room ::-)",
        "@+react=a\\:b\\sc\\\\d\\r\\n;+empty TAGMSG #Room",
        "  @+draft/reply=abc    privmsg   #Room   :  spaces  ",
    ] {
        let first = parsed(line)?;
        let again = parsed(&first.to_line()?)?;
        assert_eq!(again.command(), first.command(), "{line}");
        assert_eq!(again.parameters(), first.parameters(), "{line}");
        assert_eq!(again.client_only_tags(), first.client_only_tags(), "{line}");
        assert!(again.wire_bytes() <= first.wire_bytes(), "{line}");
    }
    Ok(())
}

#[test]
fn a_command_is_passed_on_without_the_tags_that_the_relay_reads_itself()
-> Result<(), Box<dyn Error>> {
    let message = parsed("@label=one;+react=x;unknown=y TAGMSG #Room")?;
    assert_eq!(&**message.to_line()?, "@+react=x TAGMSG #Room");
    let message = parsed("@label=one topic #Room")?;
    assert_eq!(&**message.to_line()?, "TOPIC #Room");
    Ok(())
}

#[test]
fn only_a_command_of_a_registered_client_is_read_from_another_relay() -> Result<(), Box<dyn Error>>
{
    let nick = RegisteredCommandHandoff::read(parsed("NICK Sam")?)?;
    assert_eq!(nick.kind(), RegisteredCommandKind::Nickname);
    let topic = RegisteredCommandHandoff::read(parsed("TOPIC #Room :Hello")?)?;
    let kind = RegisteredCommandKind::Public(PostRegistrationCommandKind::TopicSet);
    assert_eq!(topic.kind(), kind);
    for (line, error) in [
        ("PING token", RegistrationGrammarError::UnknownCommand),
        ("QUIT :bye", RegistrationGrammarError::UnknownCommand),
        ("TOPIC", RegistrationGrammarError::NeedMoreParameters),
    ] {
        let refused = RegisteredCommandHandoff::read(parsed(line)?);
        assert_eq!(refused.err(), Some(error), "{line}");
    }
    Ok(())
}

#[test]
fn a_state_of_named_capabilities_has_exactly_these() -> Result<(), CapError> {
    let state = CapabilityState::with_enabled("batch labeled-response setname")?;
    assert_eq!(
        state.enabled_names(),
        ["batch", "labeled-response", "setname"]
    );
    assert!(!state.enabled("away-notify"));
    assert!(
        CapabilityState::with_enabled("")?
            .enabled_names()
            .is_empty()
    );
    assert_eq!(
        CapabilityState::with_enabled("batch bogus"),
        Err(CapError::UnknownCapability)
    );
    assert_eq!(
        CapabilityState::with_enabled("labeled-response"),
        Err(CapError::MissingDependency)
    );
    Ok(())
}
