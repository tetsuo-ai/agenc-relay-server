#![forbid(unsafe_code)]

//! The lines that the relay sends: their form, their limits, and which replies there are.

use std::error::Error;

use agenc_relay_client_wire::{
    CapabilityState, MAX_CHANNEL_BYTES, MAX_CHANNEL_TARGETS, MAX_CLIENT_ONLY_TAGS,
    MAX_CLIENT_ONLY_TOTAL_BYTES, MAX_CLIENT_ONLY_VALUE_BYTES, MAX_COMMAND_BYTES,
    MAX_MESSAGE_TARGETS, MAX_MODE_CHANGES, MAX_NICKNAME_BYTES, MAX_PARAMETERS,
    MAX_PART_KICK_AWAY_BYTES, MAX_PHYSICAL_LINE_BYTES, MAX_SERVER_TAG_DATA_BYTES, MAX_TOPIC_BYTES,
    OutputBudget, RenderError, ReplyKind, SafeReplyContext, SafeReplyDescription, WireMessage,
    isupport_messages, numeric_reply, standard_reply,
};
use agenc_relay_types::{
    AccountId, AccountRandomId, CLIENT_COMMANDS, ChannelName, NetworkId, Nickname, PublicErrorCode,
};

type TestResult = Result<(), Box<dyn Error>>;

const SERVER: &str = "chat.example";

/// Has room for one line of a known length.
struct Room(usize);

impl OutputBudget for Room {
    type Permit = usize;

    fn try_reserve_exact(&mut self, bytes: usize) -> Result<usize, RenderError> {
        if bytes == self.0 {
            Ok(bytes)
        } else {
            Err(RenderError::ReservationFailed)
        }
    }
}

fn written(message: &WireMessage) -> Result<String, Box<dyn Error>> {
    let measured = message.measure()?;
    let mut room = Room(measured.bytes());
    let line = measured.encode(&mut room)?;
    assert_eq!(line.as_bytes().len(), *line.permit());
    Ok(String::from_utf8(line.as_bytes().to_vec())?)
}

/// A client that has asked for everything that a line can need.
fn client() -> Result<CapabilityState, Box<dyn Error>> {
    Ok(CapabilityState::with_enabled(
        "message-tags standard-replies",
    )?)
}

fn notice(text: &str) -> Result<WireMessage, RenderError> {
    WireMessage::new(SERVER, "NOTICE", &["alice"], Some(text))
}

#[test]
fn a_line_has_the_tags_of_the_relay_before_those_of_the_sender_both_in_order() -> TestResult {
    let client = client()?;
    let mut message = WireMessage::new(SERVER, "PRIVMSG", &["#garden"], Some("Hello, world"))?;
    message.add_client_only_tag(&client, "+vote", Some("a;b c\\d\r\né"))?;
    message.add_server_tag("time", Some("now"))?;
    message.add_client_only_tag(&client, "+draft/empty", None)?;
    message.add_server_tag("msgid", Some("one"))?;
    assert_eq!(
        written(&message)?,
        "@msgid=one;time=now;+draft/empty;+vote=a\\:b\\sc\\\\d\\r\\né \
         :chat.example PRIVMSG #garden :Hello, world\r\n"
    );

    let mut message = WireMessage::new(SERVER, "TAGMSG", &["#garden"], None)?;
    assert_eq!(written(&message)?, ":chat.example TAGMSG #garden\r\n");
    message.add_client_only_tag(&client, "+typing", Some("active"))?;
    let expected = "@+typing=active :chat.example TAGMSG #garden\r\n";
    assert_eq!(written(&message)?, expected);
    Ok(())
}

#[test]
fn a_line_is_written_only_when_its_memory_is_reserved() -> TestResult {
    let message = notice("Hello")?;
    let bytes = message.measure()?.bytes();
    for reserved in [bytes - 1, bytes + 1] {
        let line = message.measure()?.encode(&mut Room(reserved));
        assert_eq!(line.err(), Some(RenderError::ReservationFailed));
    }
    Ok(())
}

#[test]
fn a_line_begins_with_a_name_and_a_command_of_the_protocol() {
    for prefix in ["", "chat example", "chat\n", "chat:example", "chät"] {
        let line = WireMessage::new(prefix, "NOTICE", &[], None);
        assert_eq!(line.err(), Some(RenderError::InvalidSyntax), "{prefix:?}");
    }
    for (command, error) in [
        ("notice", RenderError::UnknownRegistryValue),
        ("NOPE", RenderError::UnknownRegistryValue),
        ("001", RenderError::UnknownRegistryValue),
        ("BATCH", RenderError::InvalidBatch),
    ] {
        let line = WireMessage::new(SERVER, command, &[], Some("text"));
        assert_eq!(line.err(), Some(error), "{command}");
    }
}

#[test]
fn a_line_has_at_most_15_parameters_and_only_the_last_one_can_have_spaces() -> TestResult {
    let most = vec!["x"; MAX_PARAMETERS];
    assert!(WireMessage::new(SERVER, "NOTICE", &most, None).is_ok());
    let line = WireMessage::new(SERVER, "NOTICE", &most, Some("one more"));
    assert_eq!(line.err(), Some(RenderError::InvalidSyntax));

    for parameter in ["", ":x", "a b", "a\0", "a\r", "a\n"] {
        let line = WireMessage::new(SERVER, "NOTICE", &[parameter], None);
        assert_eq!(
            line.err(),
            Some(RenderError::InvalidSyntax),
            "{parameter:?}"
        );
    }
    for text in ["", ":x", "a b"] {
        assert!(notice(text).is_ok(), "{text:?}");
    }
    for text in ["a\0b", "a\rb", "a\nb"] {
        assert_eq!(
            notice(text).err(),
            Some(RenderError::InvalidSyntax),
            "{text:?}"
        );
    }
    Ok(())
}

#[test]
fn a_command_has_at_most_8701_bytes_and_a_line_with_its_tags_no_more() -> TestResult {
    let room = MAX_COMMAND_BYTES - ":chat.example NOTICE alice :".len();
    let mut longest = notice(&"x".repeat(room))?;
    assert_eq!(written(&longest)?.len(), MAX_PHYSICAL_LINE_BYTES);
    let longer = notice(&"x".repeat(room + 1));
    assert_eq!(longer.err(), Some(RenderError::LineBudget));

    longest.add_server_tag("a", None)?;
    assert_eq!(longest.measure().err(), Some(RenderError::LineBudget));
    let mut shorter = notice(&"x".repeat(room - "@a ".len()))?;
    shorter.add_server_tag("a", None)?;
    assert_eq!(written(&shorter)?.len(), MAX_PHYSICAL_LINE_BYTES);
    Ok(())
}

#[test]
fn the_tags_of_the_relay_have_at_most_4094_bytes() -> TestResult {
    let room = MAX_SERVER_TAG_DATA_BYTES - "a=".len();
    assert!(
        notice("")?
            .add_server_tag("a", Some(&"x".repeat(room)))
            .is_ok()
    );
    // Every escaped character counts twice.
    for value in ["x".repeat(room + 1), " ".repeat(room / 2 + 1)] {
        let added = notice("")?.add_server_tag("a", Some(&value));
        assert_eq!(added, Err(RenderError::LineBudget));
    }
    let mut message = notice("")?;
    message.add_server_tag("b", Some(&"x".repeat(room - ";c".len())))?;
    assert!(message.add_server_tag("c", None).is_ok());
    let added = message.add_server_tag("d", None);
    assert_eq!(added, Err(RenderError::LineBudget));
    Ok(())
}

#[test]
fn a_tag_has_a_key_that_clients_can_read_and_comes_once() -> TestResult {
    let mut message = notice("")?;
    for key in [
        "",
        "a b",
        "a;b",
        "a=b",
        "a_b",
        "/a",
        "example.com/",
        "+vote",
    ] {
        let added = message.add_server_tag(key, None);
        assert_eq!(added, Err(RenderError::InvalidSyntax), "{key:?}");
    }
    let added = message.add_server_tag("time", Some("a\0b"));
    assert_eq!(added, Err(RenderError::InvalidSyntax));
    message.add_server_tag("time", None)?;
    let again = message.add_server_tag("time", Some("now"));
    assert_eq!(again, Err(RenderError::InvalidSyntax));
    Ok(())
}

#[test]
fn tags_of_other_clients_come_only_with_messages_and_only_if_the_client_wants_them() -> TestResult {
    let (client, plain) = (client()?, CapabilityState::default());
    let mut message = notice("")?;
    let added = message.add_client_only_tag(&plain, "+vote", None);
    assert_eq!(added, Err(RenderError::CapabilityRequired));
    let added = message.add_client_only_tag(&client, "vote", None);
    assert_eq!(added, Err(RenderError::InvalidSyntax));
    assert!(message.add_client_only_tag(&client, "+vote", None).is_ok());

    let mut ping = WireMessage::new(SERVER, "PING", &[], Some("abc"))?;
    let added = ping.add_client_only_tag(&client, "+vote", None);
    assert_eq!(added, Err(RenderError::InvalidSyntax));
    Ok(())
}

#[test]
fn tags_of_other_clients_have_the_limits_that_they_had_when_they_came() -> TestResult {
    let client = client()?;
    let too_long = Err(RenderError::LineBudget);
    let mut message = notice("")?;
    for index in 0..MAX_CLIENT_ONLY_TAGS {
        message.add_client_only_tag(&client, &format!("+t{index}"), None)?;
    }
    let added = message.add_client_only_tag(&client, "+one-more", None);
    assert_eq!(added, too_long);

    let mut message = notice("")?;
    let longest = "x".repeat(MAX_CLIENT_ONLY_VALUE_BYTES);
    let added = message.add_client_only_tag(&client, "+a", Some(&format!("{longest}x")));
    assert_eq!(added, too_long);
    for key in ["+a", "+b", "+c"] {
        message.add_client_only_tag(&client, key, Some(&longest))?;
    }
    let rest = MAX_CLIENT_ONLY_TOTAL_BYTES - 3 * (longest.len() + "+a".len()) - "+d".len();
    let added = message.add_client_only_tag(&client, "+d", Some(&"x".repeat(rest + 1)));
    assert_eq!(added, too_long);
    message.add_client_only_tag(&client, "+d", Some(&"x".repeat(rest)))?;
    Ok(())
}

#[test]
fn a_numeric_has_the_parameters_that_the_protocol_lists_for_it() {
    let reply = |code, middle: &[&str], text| numeric_reply(SERVER, code, "alice", middle, text);
    for (code, middle, text) in [
        (4, &["chat.example", "arcd", "i", "beI"][..], None),
        (5, &["NETWORK=Example"], Some("are supported")),
        (5, &["TOKEN"; 13], Some("are supported")),
        (221, &["+i"], None),
        (254, &["1"], Some("channels formed")),
        (263, &["PING"], Some("Please try again")),
        (302, &[], Some("")),
        (303, &[], Some("")),
        (311, &["bob", "user", "host", "*"], Some("")),
        (314, &["bob", "user", "host", "*"], Some("*")),
        (322, &["#garden", "5"], Some("")),
        (324, &["#garden", "+im"], None),
        (329, &["#garden", "1700000000"], None),
        (333, &["#garden", "bob", "1700000000"], None),
        (
            352,
            &["#garden", "user", "host", SERVER, "bob", "H"],
            Some("0 Bob"),
        ),
        (367, &["#garden", "*!*@host"], None),
        (367, &["#garden", "*!*@host", "bob", "1700000000"], None),
        (401, &["bob"], Some("No such nick")),
        (
            441,
            &["bob", "#garden"],
            Some("They are not on that channel"),
        ),
        (472, &["x"], Some("Unknown mode")),
        (734, &["100", "alice,bob"], Some("Monitor list is full")),
        (900, &["alice!user@host", "heron"], Some("Logged in")),
        (908, &["AGENC-PASSWORD"], Some("are the mechanisms")),
    ] {
        assert!(
            reply(code, middle, text).is_ok(),
            "{code} {middle:?} {text:?}"
        );
    }

    let wrong = Some(RenderError::InapplicableReply);
    for (code, middle, text) in [
        (1, &[][..], None),
        (1, &[], Some("")),
        (4, &["chat.example", "arcd", "i"], None),
        (4, &["chat.example", "arcd", "i", "beI"], Some("text")),
        (5, &[], Some("are supported")),
        (5, &["TOKEN"; 14], Some("are supported")),
        (5, &["lowercase"], Some("are supported")),
        (5, &["=value"], Some("are supported")),
        (5, &["TOKEN="], Some("are supported")),
        (5, &["TOKEN=a b"], Some("are supported")),
        (221, &["i"], None),
        (254, &[], Some("channels formed")),
        (254, &[""], Some("channels formed")),
        (254, &["1x"], Some("channels formed")),
        (254, &["1", "2"], Some("channels formed")),
        (263, &[], Some("Please try again")),
        (263, &["PING"], None),
        (302, &[], None),
        (302, &["bob"], Some("bob=+user@host")),
        (311, &["bob", "user", "host"], Some("Bob")),
        (314, &["bob", "user", "host"], Some("*")),
        (314, &["bob", "user", "host", "*"], None),
        (314, &["bob", "user", "host", "*"], Some("")),
        (322, &["#garden", "many"], Some("")),
        (324, &["#garden"], None),
        (329, &["#garden", "today"], None),
        (333, &["#garden", "bob", "today"], None),
        (
            352,
            &["#garden", "user", "host", SERVER, "bob"],
            Some("0 Bob"),
        ),
        (367, &["#garden", "*!*@host", "bob", "today"], None),
        (401, &[], Some("No such nick")),
        (401, &["bob", "carol"], Some("No such nick")),
        (441, &["bob"], Some("They are not on that channel")),
        (472, &["xx"], Some("Unknown mode")),
        (482, &["#garden"], None),
        (730, &["bob"], Some("bob")),
        (732, &[], Some("")),
        (734, &["0", "bob"], Some("Monitor list is full")),
        (734, &["many", "bob"], Some("Monitor list is full")),
        (734, &["100"], Some("Monitor list is full")),
        (900, &["alice!user@host"], Some("Logged in")),
        (908, &["PLAIN"], Some("are the mechanisms")),
    ] {
        assert_eq!(
            reply(code, middle, text).err(),
            wrong,
            "{code} {middle:?} {text:?}"
        );
    }
    let unknown = Some(RenderError::UnknownRegistryValue);
    assert_eq!(reply(999, &[], Some("text")).err(), unknown);
}

#[test]
fn isupport_names_the_limits_of_the_commands() -> TestResult {
    let network = NetworkId::from_bytes([7; 32]);
    let lines = isupport_messages(SERVER, "alice", "Example", &network)?;
    let mut tokens = Vec::new();
    for line in &lines {
        tokens.extend(line.middle().iter().skip(1));
    }
    let (channels, people) = (MAX_CHANNEL_TARGETS, MAX_MESSAGE_TARGETS);
    for token in [
        "NETWORK=Example".to_owned(),
        format!("AGENCNET={}", network.to_base64url()),
        format!("AWAYLEN={MAX_PART_KICK_AWAY_BYTES}"),
        format!("CHANNELLEN={MAX_CHANNEL_BYTES}"),
        format!("KICKLEN={MAX_PART_KICK_AWAY_BYTES}"),
        format!("MODES={MAX_MODE_CHANGES}"),
        format!("NICKLEN={MAX_NICKNAME_BYTES}"),
        format!("TOPICLEN={MAX_TOPIC_BYTES}"),
        format!(
            "TARGMAX=PRIVMSG:{people},NOTICE:{people},TAGMSG:1,JOIN:{channels},PART:{channels}"
        ),
    ] {
        assert!(tokens.contains(&&token), "{token}");
    }
    Ok(())
}

#[test]
fn a_network_has_a_name_that_isupport_can_show() {
    let network = NetworkId::from_bytes([7; 32]);
    let long = "n".repeat(MAX_COMMAND_BYTES);
    for name in ["", "two words", "Grüße", &long] {
        assert!(isupport_messages(SERVER, "alice", name, &network).is_err());
    }
}

#[test]
fn a_standard_reply_has_a_code_and_parameters_that_the_protocol_lists_for_its_command() -> TestResult
{
    let client = client()?;
    let channel = ChannelName::parse("#garden")?;
    let nickname = Nickname::parse("Alice")?;
    let account = AccountId::from_random(AccountRandomId::from_bytes([3; 16]));
    let text = SafeReplyDescription::new("What happened")?;
    let reply = |kind, command, code, context: &[SafeReplyContext<'_>]| {
        standard_reply(&client, SERVER, kind, command, code, context, text)
    };
    let (fail, note) = (ReplyKind::Fail, ReplyKind::Note);

    let garden = [SafeReplyContext::Channel(&channel)];
    let line = reply(fail, "JOIN", PublicErrorCode::SERVERBUSY, &garden)?;
    assert_eq!(
        written(&line)?,
        ":chat.example FAIL JOIN SERVER_BUSY #garden :What happened\r\n"
    );
    let line = reply(note, "ACCT", PublicErrorCode::UPDATED, &[])?;
    assert_eq!(
        written(&line)?,
        ":chat.example NOTE ACCT UPDATED :What happened\r\n"
    );

    let alice = [SafeReplyContext::Nickname(&nickname)];
    let contact = [SafeReplyContext::AccountId(account)];
    for (kind, command, code, context) in [
        (fail, "*", PublicErrorCode::BADSTATE, &[][..]),
        (fail, "*", PublicErrorCode::INVALIDARGUMENT, &garden),
        (fail, "JOIN", PublicErrorCode::BADSTATE, &[]),
        (fail, "PRIVMSG", PublicErrorCode::SECRETUNAVAILABLE, &[]),
        (fail, "JOIN", PublicErrorCode::E2EEREQUIRED, &alice),
        (note, "CHANCTL", PublicErrorCode::UPDATED, &[]),
        (note, "ACCT", PublicErrorCode::NICKNAME, &contact),
        (note, "NOTICE", PublicErrorCode::BADSTATE, &[]),
        // Settings have four parameters.
        (note, "ACCT", PublicErrorCode::SETTINGS, &alice),
    ] {
        let line = reply(kind, command, code, context);
        assert_eq!(
            line.err(),
            Some(RenderError::InapplicableReply),
            "{command} {code:?}"
        );
    }
    for command in ["notice", "ACK", "001"] {
        let line = reply(fail, command, PublicErrorCode::UNAVAILABLE, &[]);
        assert_eq!(
            line.err(),
            Some(RenderError::UnknownRegistryValue),
            "{command}"
        );
    }
    Ok(())
}

#[test]
fn every_command_but_notice_can_fail_for_reasons_of_the_relay() -> TestResult {
    let client = client()?;
    let text = SafeReplyDescription::new("What happened")?;
    for command in CLIENT_COMMANDS {
        for code in [
            PublicErrorCode::INVALIDARGUMENT,
            PublicErrorCode::NETWORKUNAVAILABLE,
            PublicErrorCode::QUERYEXPIRED,
            PublicErrorCode::SERVERBUSY,
            PublicErrorCode::UNAVAILABLE,
        ] {
            let kind = ReplyKind::Fail;
            let line = standard_reply(&client, SERVER, kind, command, code, &[], text);
            assert_eq!(line.is_ok(), *command != "NOTICE", "{command} {code:?}");
        }
    }
    Ok(())
}

#[test]
fn a_client_gets_standard_replies_only_if_it_asked_for_them() -> TestResult {
    let (kind, code) = (ReplyKind::Fail, PublicErrorCode::UNAVAILABLE);
    let text = SafeReplyDescription::new("What happened")?;
    for (client, error) in [
        (client()?, None),
        (
            CapabilityState::default(),
            Some(RenderError::CapabilityRequired),
        ),
    ] {
        let line = standard_reply(&client, SERVER, kind, "JOIN", code, &[], text);
        assert_eq!(line.err(), error);
    }
    Ok(())
}

#[test]
fn the_text_of_a_standard_reply_has_1_to_256_bytes_without_control_characters() {
    const LONGEST: &str = match str::from_utf8(&[b'x'; 256]) {
        Ok(text) => text,
        Err(_) => "",
    };
    const TOO_LONG: &str = match str::from_utf8(&[b'x'; 257]) {
        Ok(text) => text,
        Err(_) => "",
    };
    for text in ["x", LONGEST] {
        assert!(SafeReplyDescription::new(text).is_ok());
    }
    for text in ["", TOO_LONG, "a\nb", "a\u{7}"] {
        let error = SafeReplyDescription::new(text).err();
        assert_eq!(error, Some(RenderError::InvalidSyntax), "{text:?}");
    }
}
