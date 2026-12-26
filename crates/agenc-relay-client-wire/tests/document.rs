#![forbid(unsafe_code)]

//! The document for authors of clients has the names of the registry and the limits of the code.

use std::collections::BTreeSet;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;

use agenc_relay_client_wire::{
    KEEPALIVE_IDLE_MILLIS, KEEPALIVE_PONG_MILLIS, LOGIN_ATTEMPTS, MAX_CHANNEL_BYTES,
    MAX_CHANNEL_KEY_BYTES, MAX_CHANNEL_TARGETS, MAX_CLIENT_ONLY_KEY_BYTES, MAX_CLIENT_ONLY_TAGS,
    MAX_CLIENT_ONLY_TOTAL_BYTES, MAX_CLIENT_ONLY_VALUE_BYTES, MAX_CLIENT_TAG_DATA_BYTES,
    MAX_COMBINED_TAG_SECTION_BYTES, MAX_COMMAND_BYTES, MAX_CORRELATION_TAG_BYTES,
    MAX_HISTORY_LIMIT, MAX_ISON_NICKNAMES, MAX_KICK_TARGETS, MAX_LOGIN_MESSAGE_BYTES,
    MAX_MESSAGE_BODY_BYTES, MAX_MESSAGE_TARGETS, MAX_MODE_CHANGES, MAX_MONITOR_NICKNAMES,
    MAX_NICKNAME_BYTES, MAX_PARAMETERS, MAX_PART_KICK_AWAY_BYTES, MAX_PHYSICAL_LINE_BYTES,
    MAX_PING_PONG_BYTES, MAX_QUIT_REASON_BYTES, MAX_SERVER_NAME_BYTES, MAX_SERVER_TAG_DATA_BYTES,
    MAX_TOPIC_BYTES, MAX_TRADITIONAL_LINE_BYTES, MAX_USERHOST_NICKNAMES, MAX_WHOWAS_COUNT,
    MIN_CHANNEL_KEY_BYTES, PAYLOAD_CHUNK_CHARACTERS, REGISTRATION_TIMEOUT_MILLIS,
};
use agenc_relay_types::{
    CAPABILITIES, CLIENT_COMMANDS, MAX_DISPLAY_NAME_BYTES, SERVER_COMMANDS, SERVER_NUMERICS,
    STANDARD_REPLY_CODES,
};

const DOCUMENT: &str = include_str!("../../../docs/client-protocol.md");

/// The text from this heading to the next one.
fn section(heading: &str) -> &'static str {
    let start = DOCUMENT.split_once(&format!("\n### {heading}\n"));
    let text = start.map_or("", |(_, text)| text);
    assert!(!text.is_empty(), "{heading}");
    text.split("\n##").next().unwrap_or_default()
}

/// What stands between backticks in this text.
fn quoted(text: &'static str) -> BTreeSet<&'static str> {
    text.split('`').skip(1).step_by(2).collect()
}

/// What stands between backticks in the first column of the table in this text.
fn first_column(text: &'static str) -> BTreeSet<&'static str> {
    let rows = text.lines().filter_map(|line| line.strip_prefix("| "));
    let cells = rows.filter_map(|row| row.split(" |").next());
    cells.flat_map(quoted).collect()
}

fn registered(names: &[&'static str]) -> BTreeSet<&'static str> {
    names.iter().copied().collect()
}

#[test]
fn the_document_has_every_name_of_the_registry() {
    for command in CLIENT_COMMANDS {
        let described = quoted(DOCUMENT).iter().any(|text| {
            let mut words = text.split_whitespace();
            words.next() == Some(command)
        });
        assert!(described, "{command}");
    }
    assert_eq!(
        quoted(section("13.2 Lines of the relay")),
        registered(SERVER_COMMANDS)
    );
    assert_eq!(
        first_column(section("13.1 Capabilities")),
        registered(CAPABILITIES)
    );

    let numerics = quoted(section("13.3 Numerics")).into_iter();
    let numerics = numerics.filter(|text| text.len() == 3 && text.parse::<u16>().is_ok());
    let expected = SERVER_NUMERICS.iter().map(|number| format!("{number:03}"));
    assert_eq!(
        numerics.collect::<Vec<_>>(),
        expected.collect::<Vec<_>>(),
        "the registry is in order"
    );

    let answers = section("10.1 Errors and notes");
    let codes = registered(STANDARD_REPLY_CODES);
    assert!(first_column(answers).is_subset(&codes));
    let missing: Vec<_> = codes.difference(&quoted(answers)).copied().collect();
    assert!(missing.is_empty(), "{missing:?}");
}

/// A number as the document writes it: 1,024.
fn grouped(number: u64) -> String {
    let digits = number.to_string();
    let mut text = String::new();
    for (index, digit) in digits.chars().enumerate() {
        if index > 0 && (digits.len() - index).is_multiple_of(3) {
            text.push(',');
        }
        text.push(digit);
    }
    text
}

/// What the document says, with `{}` in the place of each number.
macro_rules! statements {
    ($($text:literal: $($number:expr),*;)*) => {
        [$(($text, vec![$(u64::try_from($number).unwrap_or_default()),*])),*]
    };
}

#[test]
fn the_document_has_the_limits_of_the_code() {
    let statements = statements! {
        "| A line with CR LF | {} |": MAX_PHYSICAL_LINE_BYTES;
        "| A line without CR LF | {} |": MAX_COMMAND_BYTES;
        "| The tags of a client, without `@` and the space | {} |": MAX_CLIENT_TAG_DATA_BYTES;
        "the client-only tags that it passes on | {} each |": MAX_SERVER_TAG_DATA_BYTES;
        "| All tags with `@` and the space | {} |": MAX_COMBINED_TAG_SECTION_BYTES;
        "A line has at most {} parameters.": MAX_PARAMETERS;
        "the name of the relay, which has at most {} characters,": MAX_SERVER_NAME_BYTES;
        "A line can have {} client-only tags.": MAX_CLIENT_ONLY_TAGS;
        "A key can have {} bytes with its `+`, a value {}, and all of them together {}.":
            MAX_CLIENT_ONLY_KEY_BYTES, MAX_CLIENT_ONLY_VALUE_BYTES, MAX_CLIENT_ONLY_TOTAL_BYTES;
        "`@label=<text>` before a command, with a text of up to {} bytes.":
            MAX_CORRELATION_TAG_BYTES;
        "A client has {} seconds for this after the TLS handshake.":
            REGISTRATION_TIMEOUT_MILLIS / 1_000;
        "a list of more than {} bytes.":
            MAX_TRADITIONAL_LINE_BYTES
                - ": CAP  LIST :\r\n".len()
                - MAX_SERVER_NAME_BYTES
                - MAX_NICKNAME_BYTES;
        "an access token of {} characters": URL_SAFE_NO_PAD.encode([0_u8; 32]).len();
        "chunks of {} characters, which are {} bytes":
            PAYLOAD_CHUNK_CHARACTERS, PAYLOAD_CHUNK_CHARACTERS / 4 * 3;
        "A client can send at most {} bytes in a message.": MAX_LOGIN_MESSAGE_BYTES;
        "A connection has {} attempts.": LOGIN_ATTEMPTS;
        "| Nickname | 1 to {} letters": MAX_NICKNAME_BYTES;
        "| Channel | `#`, then 1 to {} letters": MAX_CHANNEL_BYTES - 1;
        "| Real name | any text of up to {} bytes": MAX_DISPLAY_NAME_BYTES;
        "only who knows the key can join; {} to {} bytes":
            MIN_CHANNEL_KEY_BYTES, MAX_CHANNEL_KEY_BYTES;
        "The text has up to {} bytes.": MAX_PART_KICK_AWAY_BYTES;
        "The reason has up to {} bytes.": MAX_QUIT_REASON_BYTES;
        "`PING <token>` with up to {} bytes": MAX_PING_PONG_BYTES;
        "`JOIN <{} channels> [<keys>]`": MAX_CHANNEL_TARGETS;
        "a member sets it, up to {} bytes": MAX_TOPIC_BYTES;
        "`KICK <channel> <{} nicknames> [:<reason>]`": MAX_KICK_TARGETS;
        "makes up to {} changes, all or none.": MAX_MODE_CHANGES;
        "`PRIVMSG <{} targets> :<text>` sends a message of 1 to {} bytes.":
            MAX_MESSAGE_TARGETS, MAX_MESSAGE_BODY_BYTES;
        "With a count of up to {} it shows several": MAX_WHOWAS_COUNT;
        "`ISON <nicknames>` takes up to {} nicknames": MAX_ISON_NICKNAMES;
        "`USERHOST <nicknames>` takes up to {}": MAX_USERHOST_NICKNAMES;
        "`MONITOR + <{} nicknames>`": MAX_MONITOR_NICKNAMES;
        "The count is 1 to {}.": MAX_HISTORY_LIMIT;
        "When {} seconds have passed without a line from the client": KEEPALIVE_IDLE_MILLIS / 1_000;
        "with the same token within {} seconds.": KEEPALIVE_PONG_MILLIS / 1_000;
    };

    let words: Vec<_> = DOCUMENT.split_whitespace().collect();
    let document = words.join(" ");
    for (text, numbers) in statements {
        let statement = numbers.into_iter().fold(text.to_owned(), |text, number| {
            text.replacen("{}", &grouped(number), 1)
        });
        assert!(document.contains(&statement), "{statement}");
    }
}
