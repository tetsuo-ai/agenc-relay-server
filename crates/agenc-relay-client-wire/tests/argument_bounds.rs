//! How long the parameters of a command may be, and how many there may be. A command with the most
//! is accepted, and one with one more is refused.

#![forbid(unsafe_code)]

use std::error::Error;

use agenc_relay_client_wire::{
    AccessTokenPolicy, FramedLine, MAX_CHANNEL_BYTES, MAX_CHANNEL_KEY_BYTES, MAX_CHANNEL_TARGETS,
    MAX_COMPATIBILITY_PASS_BYTES, MAX_HISTORY_LIMIT, MAX_ISON_NICKNAMES, MAX_KICK_TARGETS,
    MAX_MESSAGE_BODY_BYTES, MAX_MESSAGE_TARGETS, MAX_MODE_CHANGES, MAX_MONITOR_NICKNAMES,
    MAX_NICKNAME_BYTES, MAX_PART_KICK_AWAY_BYTES, MAX_PING_PONG_BYTES, MAX_QUIT_REASON_BYTES,
    MAX_SERVER_NAME_BYTES, MAX_TOPIC_BYTES, MAX_USERHOST_NICKNAMES, MAX_WHOWAS_COUNT,
    MIN_CHANNEL_KEY_BYTES, ParsedMessage, parse_message, parse_registration_command,
    validate_post_registration_command,
};
use agenc_relay_types::MAX_DISPLAY_NAME_BYTES;

type TestResult = Result<(), Box<dyn Error>>;

fn parsed(line: &str) -> Result<ParsedMessage, Box<dyn Error>> {
    parse_message(FramedLine::new(line)?)?.ok_or_else(|| "empty line".into())
}

/// Whether a client can send the line to a relay that wants no access token.
fn accepts(line: &str) -> Result<bool, Box<dyn Error>> {
    let policy = AccessTokenPolicy::IgnoreCompatibilityPass;
    Ok(parse_registration_command(&parsed(line)?, policy).is_ok())
}

/// Whether a registered client can send the line.
fn registered_accepts(line: &str) -> Result<bool, Box<dyn Error>> {
    Ok(validate_post_registration_command(&parsed(line)?).is_ok())
}

fn boundary(
    name: &str,
    accepts: impl Fn(&str) -> Result<bool, Box<dyn Error>>,
    at: &str,
    over: &str,
) -> TestResult {
    assert!(accepts(at)?, "{name}: the most is refused");
    assert!(!accepts(over)?, "{name}: one more is accepted");
    Ok(())
}

fn nicknames(count: usize, separator: &str) -> String {
    (0..count)
        .map(|index| format!("n{index}"))
        .collect::<Vec<_>>()
        .join(separator)
}

fn channels(count: usize) -> String {
    (0..count)
        .map(|index| format!("#c{index}"))
        .collect::<Vec<_>>()
        .join(",")
}

#[test]
fn a_command_that_registers_a_client_has_limits() -> TestResult {
    boundary(
        "PASS",
        accepts,
        &format!("PASS {}", "p".repeat(MAX_COMPATIBILITY_PASS_BYTES)),
        &format!("PASS {}", "p".repeat(MAX_COMPATIBILITY_PASS_BYTES + 1)),
    )?;
    boundary(
        "QUIT",
        accepts,
        &format!("QUIT :{}", "q".repeat(MAX_QUIT_REASON_BYTES)),
        &format!("QUIT :{}", "q".repeat(MAX_QUIT_REASON_BYTES + 1)),
    )?;
    boundary(
        "PING",
        accepts,
        &format!("PING {}", "t".repeat(MAX_PING_PONG_BYTES)),
        &format!("PING {}", "t".repeat(MAX_PING_PONG_BYTES + 1)),
    )?;
    boundary(
        "PONG",
        accepts,
        &format!("PONG :{}", "t".repeat(MAX_PING_PONG_BYTES)),
        &format!("PONG :{}", "t".repeat(MAX_PING_PONG_BYTES + 1)),
    )?;
    boundary(
        "USER real name",
        accepts,
        &format!("USER u 0 * :{}", "r".repeat(MAX_DISPLAY_NAME_BYTES)),
        &format!("USER u 0 * :{}", "r".repeat(MAX_DISPLAY_NAME_BYTES + 1)),
    )?;
    boundary(
        "NICK",
        accepts,
        &format!("NICK {}", "n".repeat(MAX_NICKNAME_BYTES)),
        &format!("NICK {}", "n".repeat(MAX_NICKNAME_BYTES + 1)),
    )
}

#[test]
fn the_names_and_keys_in_a_command_have_limits() -> TestResult {
    let channel = format!("#{}", "c".repeat(MAX_CHANNEL_BYTES - 1));
    boundary(
        "channel name",
        registered_accepts,
        &format!("JOIN {channel}"),
        &format!("JOIN {channel}c"),
    )?;
    for command in ["JOIN", "PART", "NAMES", "LIST"] {
        boundary(
            command,
            registered_accepts,
            &format!("{command} {}", channels(MAX_CHANNEL_TARGETS)),
            &format!("{command} {}", channels(MAX_CHANNEL_TARGETS + 1)),
        )?;
    }
    // They differ, because a list has nothing twice.
    let keys = |count: usize| {
        (0..count)
            .map(|index| format!("key{index:05}"))
            .collect::<Vec<_>>()
            .join(",")
    };
    assert_eq!(keys(1).len(), MIN_CHANNEL_KEY_BYTES);
    boundary(
        "JOIN keys",
        registered_accepts,
        &format!(
            "JOIN {} {}",
            channels(MAX_CHANNEL_TARGETS),
            keys(MAX_CHANNEL_TARGETS)
        ),
        &format!(
            "JOIN {} {}",
            channels(MAX_CHANNEL_TARGETS),
            keys(MAX_CHANNEL_TARGETS + 1)
        ),
    )?;
    boundary(
        "shortest key",
        registered_accepts,
        &format!("JOIN #c {}", "k".repeat(MIN_CHANNEL_KEY_BYTES)),
        &format!("JOIN #c {}", "k".repeat(MIN_CHANNEL_KEY_BYTES - 1)),
    )?;
    boundary(
        "longest key",
        registered_accepts,
        &format!("JOIN #c {}", "k".repeat(MAX_CHANNEL_KEY_BYTES)),
        &format!("JOIN #c {}", "k".repeat(MAX_CHANNEL_KEY_BYTES + 1)),
    )?;
    boundary(
        "PRIVMSG targets",
        registered_accepts,
        &format!("PRIVMSG {} :hi", nicknames(MAX_MESSAGE_TARGETS, ",")),
        &format!("PRIVMSG {} :hi", nicknames(MAX_MESSAGE_TARGETS + 1, ",")),
    )?;
    boundary(
        "KICK targets",
        registered_accepts,
        &format!("KICK #c {}", nicknames(MAX_KICK_TARGETS, ",")),
        &format!("KICK #c {}", nicknames(MAX_KICK_TARGETS + 1, ",")),
    )?;
    boundary(
        "MONITOR",
        registered_accepts,
        &format!("MONITOR + {}", nicknames(MAX_MONITOR_NICKNAMES, ",")),
        &format!("MONITOR + {}", nicknames(MAX_MONITOR_NICKNAMES + 1, ",")),
    )?;
    let modes = |count: usize| format!("MODE #c +{}", "t".repeat(count));
    boundary(
        "MODE changes",
        registered_accepts,
        &modes(MAX_MODE_CHANGES),
        &modes(MAX_MODE_CHANGES + 1),
    )
}

#[test]
fn the_texts_and_numbers_in_a_command_have_limits() -> TestResult {
    for (command, bound) in [
        ("PRIVMSG #c", MAX_MESSAGE_BODY_BYTES),
        ("NOTICE #c", MAX_MESSAGE_BODY_BYTES),
        ("TOPIC #c", MAX_TOPIC_BYTES),
        ("PART #c", MAX_PART_KICK_AWAY_BYTES),
        ("KICK #c n", MAX_PART_KICK_AWAY_BYTES),
        ("AWAY", MAX_PART_KICK_AWAY_BYTES),
    ] {
        boundary(
            command,
            registered_accepts,
            &format!("{command} :{}", "x".repeat(bound)),
            &format!("{command} :{}", "x".repeat(bound + 1)),
        )?;
    }
    boundary(
        "WHOWAS count",
        registered_accepts,
        &format!("WHOWAS n {MAX_WHOWAS_COUNT}"),
        &format!("WHOWAS n {}", MAX_WHOWAS_COUNT + 1),
    )?;
    boundary(
        "USERHOST",
        registered_accepts,
        &format!("USERHOST {}", nicknames(MAX_USERHOST_NICKNAMES, " ")),
        &format!("USERHOST {}", nicknames(MAX_USERHOST_NICKNAMES + 1, " ")),
    )?;
    boundary(
        "ISON",
        registered_accepts,
        &format!("ISON :{}", nicknames(MAX_ISON_NICKNAMES, " ")),
        &format!("ISON :{}", nicknames(MAX_ISON_NICKNAMES + 1, " ")),
    )?;
    let parameters = format!("ISON {}", nicknames(MAX_ISON_NICKNAMES, " "));
    assert!(registered_accepts(&parameters)?);
    boundary(
        "server name",
        registered_accepts,
        &format!("MOTD {}", server_name(MAX_SERVER_NAME_BYTES)),
        &format!("MOTD {}", server_name(MAX_SERVER_NAME_BYTES + 1)),
    )?;
    boundary(
        "CHATHISTORY limit",
        registered_accepts,
        &format!("CHATHISTORY LATEST #c * {MAX_HISTORY_LIMIT}"),
        &format!("CHATHISTORY LATEST #c * {}", MAX_HISTORY_LIMIT + 1),
    )
}

/// The name of a server with so many bytes. None of its parts is too long.
fn server_name(bytes: usize) -> String {
    let mut name = String::new();
    while name.len() + 32 < bytes {
        name.push_str(&"a".repeat(31));
        name.push('.');
    }
    let rest = bytes - name.len();
    name.push_str(&"b".repeat(rest));
    name
}
