//! Seeds of what clients and relays send each other.

use agenc_relay_client_wire::websocket_transport::{decode_client_header, parse_upgrade};
use agenc_relay_client_wire::{
    FramedLine, ParsedMessage, PayloadJoiner, RegistrationGrammarError, ServerFramedLine,
    ServerStreamFramer, StreamFramer, WebSocketSubprotocol, WebSocketWire, parse_message,
    parse_server_message, parse_time, validate_post_registration_command,
};
use agenc_relay_types::{
    AccountId, CLIENT_COMMANDS, ChannelName, DisplayName, Nickname, NormalizedLogin,
    SERVER_COMMANDS, SERVER_NUMERICS, TypedMask,
};

use crate::{check, seeds};

fn text(seed: &[u8]) -> &str {
    std::str::from_utf8(seed).unwrap()
}

fn message(line: &str) -> ParsedMessage {
    let message = parse_message(FramedLine::new(line).unwrap());
    message.unwrap().unwrap()
}

/// A line that a registered client may send.
fn is_command(name: &str, line: &str) -> bool {
    let message = message(line);
    message.command().eq_ignore_ascii_case(name)
        && validate_post_registration_command(&message).is_ok()
}

/// Whether a command needs a registration. `CONV` has a target of its own.
fn needs_registration(command: &str) -> bool {
    !matches!(
        validate_post_registration_command(&message(command)),
        Err(RegistrationGrammarError::UnknownCommand | RegistrationGrammarError::MissingCapability)
    )
}

#[test]
fn every_command_has_a_seed() {
    let seeds = seeds("client_commands");
    let commands = CLIENT_COMMANDS
        .iter()
        .filter(|name| needs_registration(name));
    for command in commands {
        let name = command.to_ascii_lowercase();
        assert!(is_command(&name, text(&seeds[&name])), "{command}");
    }
}

#[test]
fn names_and_values_can_be_read() {
    check("client_commands", &[], |name, seed| {
        let text = text(seed);
        match name {
            "account-id" => AccountId::parse(text).is_ok(),
            "channel-name" => ChannelName::parse(text).is_ok(),
            "display-name" => DisplayName::prepare(text).is_ok_and(|name| name.as_str() != text),
            "login" => NormalizedLogin::prepare(text).is_ok_and(|login| login.as_str() != text),
            "mask" | "mask-cloak" => TypedMask::parse(text).is_ok(),
            "nickname" => Nickname::parse(text).is_ok(),
            "timestamp" => parse_time(text).is_some(),
            command => is_command(command, text),
        }
    });
}

/// Where a line of a script says nothing, time passes.
#[test]
fn registrations_consist_of_messages() {
    check("client_state", &[], |_, seed| {
        let mut lines = text(seed).lines().map(|line| &line[1..]);
        lines.all(|line| {
            line.is_empty()
                || parse_message(FramedLine::new(line).unwrap())
                    .is_ok_and(|message| message.is_some())
        })
    });
}

/// The others are messages of a client.
#[test]
fn lines_in_parts_have_a_command_or_a_numeric_of_the_relay() {
    check("parse_render", &[], |_, seed| {
        match text(seed).split_once('\u{1f}') {
            Some((command, _)) => {
                SERVER_COMMANDS.contains(&command)
                    || SERVER_NUMERICS.contains(&command.parse().unwrap())
            }
            None => {
                let line = FramedLine::new(text(seed)).unwrap();
                parse_message(line).is_ok_and(|message| message.is_some())
            }
        }
    });
}

#[test]
fn login_payloads_can_be_joined() {
    check("login_payload", &["too-long"], |_, seed| {
        let mut joiner = PayloadJoiner::new(usize::from(seed[0]) * 100);
        let mut parameters = text(&seed[1..]).split('\n');
        parameters.all(|parameter| joiner.push(parameter).is_ok())
    });
}

#[test]
fn client_streams_have_lines() {
    let seeds = seeds("tcp_framing");
    for (name, expected) in [("seed-crlf", 1), ("seed-coalesced-lines", 2)] {
        let mut lines = 0;
        let mut framer = StreamFramer::new().unwrap();
        framer.feed(&seeds[name], |_| lines += 1).unwrap();
        assert_eq!(lines, expected, "{name}");
        assert!(framer.buffered().is_empty(), "{name}");
    }
}

/// The number of messages in a stream from a relay, if all of them are valid.
fn server_messages(stream: &[u8]) -> Option<usize> {
    let mut messages = 0;
    let mut is_valid = true;
    let mut framer = ServerStreamFramer::new().unwrap();
    let fed = framer.feed(stream, |line| {
        messages += 1;
        is_valid &= parse_server_message(line).is_ok();
    });
    (is_valid && fed.is_ok() && framer.buffered().is_empty()).then_some(messages)
}

#[test]
fn server_streams_have_messages() {
    let seeds = seeds("server_framing");
    for (name, messages) in [
        ("seed-labeled-batch", 5),
        ("seed-maximal-tag-section", 1),
        ("seed-standard-replies", 4),
        ("seed-tagged-privmsg", 2),
        ("seed-welcome-burst", 14),
    ] {
        assert_eq!(server_messages(&seeds[name]), Some(messages), "{name}");
    }
    let tags = text(&seeds["seed-tag-section"]);
    let tagged = format!("@{tags} TAGMSG #garden\r\n");
    assert_eq!(server_messages(tagged.as_bytes()), Some(1));
    for line in text(&seeds["seed-malformed"]).split_terminator("\r\n") {
        let is_valid =
            ServerFramedLine::new(line).is_ok_and(|line| parse_server_message(line).is_ok());
        assert!(!is_valid, "{line:?}");
    }
}

#[test]
fn websocket_frames_and_upgrades_can_be_read() {
    check("wss_frame", &["oversized-header"], |_, seed| {
        let Ok(Some(header)) = decode_client_header(seed) else {
            return false;
        };
        let frame = header.frame(seed).unwrap();
        let mut wire = WebSocketWire::new(WebSocketSubprotocol::TextIrcv3).unwrap();
        wire.accept(frame).unwrap().is_some()
    });
    check("wss_upgrade", &["bad-fold"], |_, seed| {
        matches!(parse_upgrade(seed), Ok(Some(_)))
    });
}
