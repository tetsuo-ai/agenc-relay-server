#![forbid(unsafe_code)]

//! How a client reads the tags and the parts of a line of the relay.

use std::error::Error;

use agenc_relay_client_wire::{
    MAX_SERVER_NAME_BYTES, MAX_SERVER_TAG_DATA_BYTES, MessageTag, ServerCommand, ServerFramedLine,
    ServerMessage, ServerMessageError, ServerPrefix, ServerTagError, TagError, parse_client_tags,
    parse_server_message,
};
use agenc_relay_types::{Nickname, SERVER_NUMERICS, STANDARD_REPLY_CODES, ServerName};

type TestResult = Result<(), Box<dyn Error>>;

const SERVER: &str = "server.example";
const MASK: &str = "alice!u-abcdefgh23@h-ijklmnopqrstuv67.invalid";

fn decode(line: &str) -> Result<ServerMessage<'_>, Box<dyn Error>> {
    Ok(parse_server_message(ServerFramedLine::new(line)?)?)
}

fn decode_error(line: &str) -> Result<ServerMessageError, Box<dyn Error>> {
    match parse_server_message(ServerFramedLine::new(line)?) {
        Ok(_) => Err(format!("accepted {line:?}").into()),
        Err(error) => Ok(error),
    }
}

/// A message with these tags.
fn tagged(tags: &str) -> String {
    format!("@{tags} :{MASK} PRIVMSG #c :hi")
}

fn tag_count(tags: &str) -> Result<usize, Box<dyn Error>> {
    Ok(decode(&tagged(tags))?.tags().iter().count())
}

fn tag_error(tags: &str) -> Result<ServerTagError, Box<dyn Error>> {
    match decode_error(&tagged(tags))? {
        ServerMessageError::Tags(error) => Ok(error),
        other => Err(format!("{other:?} for {tags:?}").into()),
    }
}

/// `count` tags of a client whose values have `value` in them.
fn client_only(count: usize, value: &str) -> String {
    (0..count)
        .map(|index| format!("+{index}={value}"))
        .collect::<Vec<_>>()
        .join(";")
}

/// One tag of the relay with this many bytes.
fn server_side(bytes: usize) -> String {
    format!("s={}", "v".repeat(bytes - 2))
}

#[test]
fn the_tags_of_the_relay_have_at_most_4094_bytes() -> TestResult {
    let limit = MAX_SERVER_TAG_DATA_BYTES;
    assert_eq!(tag_count(&server_side(limit))?, 1);
    assert_eq!(
        tag_error(&server_side(limit + 1))?,
        ServerTagError::ServerSideTooLong
    );
    // The semicolon between two of them counts, a tag of a client does not.
    let two = |bytes: usize| format!("{};+a;t{}", server_side(2_000), server_side(bytes - 2_002));
    assert_eq!(tag_count(&two(limit))?, 3);
    assert_eq!(
        tag_error(&two(limit + 1))?,
        ServerTagError::ServerSideTooLong
    );
    Ok(())
}

#[test]
fn the_tags_of_a_client_have_the_limits_that_it_has_when_it_sends_them() -> TestResult {
    let refused = |tags: &str| match tag_error(tags)? {
        ServerTagError::ClientOnly(error) => {
            assert_eq!(parse_client_tags(tags).err(), Some(error));
            Ok(error)
        }
        other => Err(Box::<dyn Error>::from(format!("{other:?}"))),
    };
    assert_eq!(tag_count(&client_only(16, "x"))?, 16);
    assert_eq!(
        refused(&client_only(17, "x"))?,
        TagError::TooManyClientOnlyTags
    );
    // An escape counts as the one byte that it stands for.
    for byte in ["x", "\\s"] {
        assert_eq!(tag_count(&client_only(1, &byte.repeat(256)))?, 1);
        assert_eq!(
            refused(&client_only(1, &byte.repeat(257)))?,
            TagError::ClientOnlyValueTooLong
        );
        // Four keys of two bytes and four values of 254.
        let most = client_only(4, &byte.repeat(254));
        assert_eq!(tag_count(&most)?, 4);
        assert_eq!(
            refused(&format!("{most}{byte}"))?,
            TagError::ClientOnlyTotalTooLong
        );
        let with_those_of_the_relay = format!("{};{most}", server_side(MAX_SERVER_TAG_DATA_BYTES));
        assert_eq!(tag_count(&with_those_of_the_relay)?, 5);
    }
    Ok(())
}

/// Whether a client may send a tag with this key. Then others must be able to read it.
fn is_key_in_both_directions(key: &str) -> bool {
    let sent = parse_client_tags(key).map(|_| ());
    assert!(matches!(sent, Ok(()) | Err(TagError::InvalidKey)), "{key}");
    assert_eq!(MessageTag::new(key, None).map(|_| ()), sent, "{key}");
    assert_eq!(decode(&tagged(key)).is_ok(), sent.is_ok(), "{key}");
    sent.is_ok()
}

#[test]
fn both_directions_hold_tag_keys_to_the_ircv3_grammar() {
    for key in [
        "a",
        "msgid",
        "A-9",
        "+typing",
        "+draft/reply",
        "example.com/name",
        "+example.com/x-y",
        "agenc.ag/some-receipt",
        "+a-b.c-d.example/k",
    ] {
        assert!(is_key_in_both_directions(key), "{key}");
    }
    for key in [
        "a_b",
        "+a_b",
        "a.b",
        "+",
        "/name",
        "vendor/",
        "+x/y/z",
        "-vendor.example/n",
        "vendor-.example/n",
        "a..b/n",
        "+draft/re ply",
        "+\u{1}",
        "caf\u{e9}",
    ] {
        assert!(!is_key_in_both_directions(key), "{key}");
    }
    let long_label = format!("{}.example/n", "l".repeat(64));
    assert!(!is_key_in_both_directions(&long_label));
    let longest_label = format!("{}.example/n", "l".repeat(63));
    assert!(is_key_in_both_directions(&longest_label));
    let host = |bytes: usize| {
        let mut host = String::new();
        while host.len() + 64 < bytes {
            host.push_str(&"h".repeat(63));
            host.push('.');
        }
        let rest = bytes - host.len();
        host.push_str(&"h".repeat(rest));
        host
    };
    assert!(is_key_in_both_directions(&format!("{}/n", host(253))));
    assert!(!is_key_in_both_directions(&format!("{}/n", host(254))));
}

#[test]
fn a_value_can_be_read_with_its_escapes_and_without_them() -> TestResult {
    let line = tagged("a=x\\:y\\sz\\\\w\\r\\n;b=;c;+d=caf\u{e9}=1");
    let tags = *decode(&line)?.tags();
    let keys: Vec<_> = tags.iter().map(|tag| tag.key()).collect();
    assert_eq!(keys, ["a", "b", "c", "+d"]);
    let raw: Vec<_> = tags.iter().map(|tag| tag.raw_value()).collect();
    let with_escapes = "x\\:y\\sz\\\\w\\r\\n";
    assert_eq!(raw, [Some(with_escapes), None, None, Some("caf\u{e9}=1")]);
    let values: Vec<_> = tags.iter().map(|tag| tag.unescaped_value()).collect();
    let values: Vec<_> = values.iter().map(Option::as_deref).collect();
    assert_eq!(
        values,
        [Some("x;y z\\w\r\n"), None, None, Some("caf\u{e9}=1")]
    );
    let of_a_client: Vec<_> = tags.iter().map(|tag| tag.is_client_only()).collect();
    assert_eq!(of_a_client, [false, false, false, true]);
    assert!(tags.get("d").is_none());
    assert_eq!(tags.get("+d"), tags.iter().last());
    Ok(())
}

#[test]
fn a_wrong_escape_and_an_empty_tag_are_refused() -> TestResult {
    for value in ["a\\x", "a\\", "\\", "a\\\\\\"] {
        let error = tag_error(&format!("k={value}"))?;
        assert_eq!(error, ServerTagError::InvalidEscape, "{value}");
    }
    for tags in ["", ";", "a;", ";a", "a;;b"] {
        assert_eq!(tag_error(tags)?, ServerTagError::EmptyTag, "{tags:?}");
    }
    Ok(())
}

#[test]
fn a_key_that_is_there_twice_is_refused_among_few_and_many() -> TestResult {
    assert_eq!(tag_error("a=1;a=2")?, ServerTagError::DuplicateKey);
    assert_eq!(tag_count("a;A;+a")?, 3);
    let many: Vec<String> = (0..300).map(|index| format!("k{index}")).collect();
    let many = many.join(";");
    assert_eq!(tag_count(&many)?, 300);
    assert_eq!(
        tag_error(&format!("{many};k7"))?,
        ServerTagError::DuplicateKey
    );
    Ok(())
}

#[test]
fn a_label_is_any_text_of_64_bytes_and_a_batch_has_a_short_name() -> TestResult {
    let longest = "\\s".repeat(64);
    for label in ["req-1_a", "a\\\\b", "a\\:b", "a\\rb\\n", &longest] {
        let line = tagged(&format!("label={label};batch=b-9"));
        let tags = *decode(&line)?.tags();
        assert_eq!(tags.label(), Some(label));
        assert_eq!(tags.batch(), Some("b-9"));
    }
    for label in ["label", "label=", &format!("label={longest}x")] {
        assert_eq!(tag_error(label)?, ServerTagError::InvalidLabel, "{label}");
    }
    let longest = "b".repeat(64);
    assert_eq!(tag_count(&format!("batch={longest}"))?, 1);
    let too_long = format!("batch={longest}b");
    for batch in ["batch", "batch=a_b", "batch=a.b", "batch=a\\\\b", &too_long] {
        let error = tag_error(batch)?;
        assert_eq!(error, ServerTagError::InvalidBatchReference, "{batch}");
    }
    Ok(())
}

#[test]
fn a_line_is_from_a_relay_or_from_a_user_without_a_real_host_name() -> TestResult {
    let server_line = format!(":{SERVER} PING :x");
    let server = decode(&server_line)?;
    assert_eq!(server.prefix(), Some(ServerPrefix::Server(SERVER)));
    let user_line = format!(":{MASK} PRIVMSG #c :hi");
    let user = decode(&user_line)?;
    let Some(ServerPrefix::User(user)) = user.prefix() else {
        return Err("no user prefix".into());
    };
    assert_eq!(ServerPrefix::User(user).as_str(), MASK);
    assert_eq!(user.nickname(), "alice");
    assert_eq!(user.user(), "u-abcdefgh23");
    assert_eq!(user.host(), "h-ijklmnopqrstuv67.invalid");
    assert!(decode("PING :token")?.prefix().is_none());
    for prefix in [
        "Server.Example",
        "server",
        "server..example",
        "alice!alice@host.example",
        "alice!abcdefgh23@ijklmnopqrstuv67",
        "alice!u-abcdefgh23@ijklmnopqrstuv67",
        "alice!abcdefgh23@h-ijklmnopqrstuv67.invalid",
        "alice!u-abcdefgh2@h-ijklmnopqrstuv67.invalid",
        "alice!u-ABCDEFGH23@h-ijklmnopqrstuv67.invalid",
        "alice!u-abcdefgh23@h-ijklmnopqrstuv67.example",
        "1alice!u-abcdefgh23@h-ijklmnopqrstuv67.invalid",
        "alice@h-ijklmnopqrstuv67.invalid",
        "alice!u-abcdefgh23",
    ] {
        assert_eq!(
            decode_error(&format!(":{prefix} PING :x"))?,
            ServerMessageError::InvalidPrefix,
            "{prefix}"
        );
    }
    assert_eq!(
        decode_error(&format!(":{SERVER}"))?,
        ServerMessageError::MissingCommand
    );
    Ok(())
}

#[test]
fn only_the_commands_and_numerics_of_the_protocol_can_be_read() -> TestResult {
    assert_eq!(
        decode(&format!(":{SERVER} PING :x"))?.command(),
        ServerCommand::Named("PING")
    );
    assert_eq!(
        decode(&format!(":{SERVER} 001 alice :Welcome"))?.command(),
        ServerCommand::Numeric(1)
    );
    assert_eq!(ServerCommand::Numeric(5).numeric(), Some(5));
    assert_eq!(ServerCommand::Numeric(5).name(), None);
    assert_eq!(ServerCommand::Named("JOIN").name(), Some("JOIN"));
    assert_eq!(ServerCommand::Named("JOIN").numeric(), None);
    for (command, expected) in [
        ("ping", ServerMessageError::InvalidCommand),
        ("Ping", ServerMessageError::InvalidCommand),
        ("01", ServerMessageError::InvalidCommand),
        ("0001", ServerMessageError::InvalidCommand),
        ("P1NG", ServerMessageError::InvalidCommand),
        ("STATS", ServerMessageError::UnregisteredCommand),
        ("EGROUP", ServerMessageError::UnregisteredCommand),
        ("EOBJECT", ServerMessageError::UnregisteredCommand),
        ("999", ServerMessageError::UnregisteredNumeric),
        ("000", ServerMessageError::UnregisteredNumeric),
        // These would tell the idle time, the address or the real host of a user.
        ("317", ServerMessageError::UnregisteredNumeric),
        ("338", ServerMessageError::UnregisteredNumeric),
        ("378", ServerMessageError::UnregisteredNumeric),
    ] {
        assert_eq!(
            decode_error(&format!(":{SERVER} {command} alice :x"))?,
            expected,
            "{command}"
        );
    }
    for code in SERVER_NUMERICS {
        let line = format!(":{SERVER} {code:03} alice :text");
        assert_eq!(decode(&line)?.command(), ServerCommand::Numeric(*code));
    }
    Ok(())
}

#[test]
fn one_space_stands_between_two_parts_and_there_are_at_most_15_parameters() -> TestResult {
    for line in [
        format!(" :{SERVER} PING :x"),
        format!(":{SERVER}  PING :x"),
        format!("@a  :{SERVER} PING :x"),
    ] {
        assert_eq!(
            decode_error(&line)?,
            ServerMessageError::MissingCommand,
            "{line:?}"
        );
    }
    for line in [
        format!(":{SERVER} JOIN #c "),
        format!(":{SERVER} JOIN  #c"),
        format!(":{SERVER} MODE #c  +t"),
    ] {
        assert_eq!(
            decode_error(&line)?,
            ServerMessageError::EmptyParameter,
            "{line:?}"
        );
    }
    assert_eq!(decode_error("@a=1")?, ServerMessageError::UnterminatedTags);
    let empty_trailing = format!(":{SERVER} 302 alice :");
    let message = decode(&empty_trailing)?;
    assert_eq!(message.params().trailing(), Some(""));
    assert_eq!(message.params().middle(), ["alice"]);
    let bare_line = format!(":{SERVER} ACK");
    let bare = decode(&bare_line)?;
    assert!(bare.params().all().is_empty());
    assert_eq!(bare.params().trailing(), None);

    let middles = |count: usize| {
        (0..count)
            .map(|index| format!("m{index}"))
            .collect::<Vec<_>>()
            .join(" ")
    };
    let fourteen_line = format!(":{SERVER} NOTICE {} :t", middles(14));
    let fourteen = decode(&fourteen_line)?;
    assert_eq!(fourteen.params().all().len(), 15);
    assert_eq!(fourteen.params().middle().len(), 14);
    assert_eq!(
        decode(&format!(":{SERVER} NOTICE {}", middles(15)))?
            .params()
            .all()
            .len(),
        15
    );
    assert_eq!(
        decode_error(&format!(":{SERVER} NOTICE {} :t", middles(15)))?,
        ServerMessageError::TooManyParameters
    );
    assert_eq!(
        decode_error(&format!(":{SERVER} NOTICE {}", middles(16)))?,
        ServerMessageError::TooManyParameters
    );
    Ok(())
}

#[test]
fn a_client_can_read_the_codes_of_a_newer_relay() -> TestResult {
    let code = "MADE_UP_IN_2031";
    assert!(!STANDARD_REPLY_CODES.contains(&code));
    for kind in ["FAIL", "NOTE"] {
        for command in ["*", "PRIVMSG", "FUTURE"] {
            let line = format!(":{SERVER} {kind} {command} {code} a b :New text");
            let message = decode(&line)?;
            assert_eq!(message.command().name(), Some(kind));
            assert_eq!(message.params().middle(), [command, code, "a", "b"]);
            assert_eq!(message.params().trailing(), Some("New text"));
        }
    }
    Ok(())
}

#[test]
fn a_standard_reply_has_a_command_a_code_and_a_text() -> TestResult {
    for line in [
        "FAIL PRIVMSG INVALID_ARGUMENT :Invalid argument",
        "FAIL JOIN NETWORK_UNAVAILABLE #c :Network state is unavailable",
        "NOTE * SESSION_REPLACED :connection replaced",
        "NOTE PRIVMSG SERVER_BUSY :",
    ] {
        assert!(decode(&format!(":{SERVER} {line}")).is_ok(), "{line}");
    }
    for (line, expected) in [
        ("FAIL :text", ServerMessageError::MalformedStandardReply),
        (
            "FAIL PRIVMSG :text",
            ServerMessageError::MalformedStandardReply,
        ),
        (
            "FAIL PRIVMSG INVALID_ARGUMENT",
            ServerMessageError::MalformedStandardReply,
        ),
        (
            "NOTE * SESSION_REPLACED",
            ServerMessageError::MalformedStandardReply,
        ),
        (
            "FAIL privmsg INVALID_ARGUMENT :x",
            ServerMessageError::MalformedStandardReply,
        ),
        (
            "FAIL ** INVALID_ARGUMENT :x",
            ServerMessageError::MalformedStandardReply,
        ),
        (
            "FAIL PRIVMSG invalid_argument :x",
            ServerMessageError::InvalidReplyCode,
        ),
        (
            "FAIL PRIVMSG INVALID-ARGUMENT :x",
            ServerMessageError::InvalidReplyCode,
        ),
    ] {
        assert_eq!(
            decode_error(&format!(":{SERVER} {line}"))?,
            expected,
            "{line}"
        );
    }
    let longest = "C".repeat(64);
    assert!(decode(&format!(":{SERVER} FAIL * {longest} :x")).is_ok());
    assert_eq!(
        decode_error(&format!(":{SERVER} FAIL * {longest}C :x"))?,
        ServerMessageError::InvalidReplyCode
    );
    Ok(())
}

#[test]
fn only_messages_have_client_only_tags() -> TestResult {
    for command in ["PRIVMSG #c :hi", "NOTICE #c :hi", "TAGMSG #c"] {
        let line = format!("@+typing=active;msgid=m :{MASK} {command}");
        assert_eq!(decode(&line)?.tags().iter().count(), 2);
    }
    for line in [
        format!("@+typing=active :{SERVER} 001 alice :Welcome"),
        format!("@+typing=active :{MASK} JOIN #c"),
        format!("@+x :{SERVER} FAIL PRIVMSG INVALID_ARGUMENT :x"),
    ] {
        assert_eq!(
            decode_error(&line)?,
            ServerMessageError::MisplacedClientOnlyTag,
            "{line}"
        );
    }
    assert!(decode(&format!("@msgid=m;time=t :{MASK} JOIN #c")).is_ok());
    Ok(())
}

#[test]
fn the_names_in_a_prefix_have_the_form_of_all_names() -> TestResult {
    let long_label = format!("{}.example", "l".repeat(63));
    let too_long_label = format!("{}.example", "l".repeat(64));
    let longest = format!("{}.b.{}", "a".repeat(63), "c".repeat(61));
    let too_long = format!("{longest}c");
    assert_eq!(longest.len(), MAX_SERVER_NAME_BYTES);
    let server_names = [
        "server.example",
        "a.b",
        "x-1.example",
        "192.0.2.1",
        "server",
        "Server.example",
        "-a.example",
        "a-.example",
        "a..example",
        ".example",
        "example.",
        "s_v.example",
        long_label.as_str(),
        too_long_label.as_str(),
        longest.as_str(),
        too_long.as_str(),
    ];
    for name in server_names {
        let line = format!(":{name} PING :x");
        let decoded = parse_server_message(ServerFramedLine::new(&line)?);
        assert_eq!(decoded.is_ok(), ServerName::parse(name).is_ok(), "{name}");
    }
    let longest_nickname = "n".repeat(32);
    let too_long_nickname = "n".repeat(33);
    let nicknames = [
        "alice",
        "_a",
        "a-b_c9",
        "A",
        "9a",
        "-a",
        "a.b",
        "caf\u{e9}",
        longest_nickname.as_str(),
        too_long_nickname.as_str(),
    ];
    for nickname in nicknames {
        let line = format!(":{nickname}!u-abcdefgh23@h-ijklmnopqrstuv67.invalid PRIVMSG #c :x");
        let decoded = parse_server_message(ServerFramedLine::new(&line)?);
        assert_eq!(
            decoded.is_ok(),
            Nickname::parse(nickname).is_ok(),
            "{nickname}"
        );
    }
    Ok(())
}
