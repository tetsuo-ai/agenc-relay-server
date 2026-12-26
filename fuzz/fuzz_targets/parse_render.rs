#![forbid(unsafe_code)]
#![no_main]

//! What the relay writes. If the input is a line of a client, its tags are written again.
//!
//! The input is also the parts of a line for a client, with U+001F between them: the command, the
//! last parameter with its colon or nothing, the other parameters, and tags that begin with `@`. If
//! the relay can write this line, a client reads the same parts.

use agenc_relay_client_wire::{
    CapabilityState, FramedLine, OutputBudget, RenderError, ServerCommand, ServerFramedLine,
    ServerStreamFramer, WireMessage, numeric_reply, parse_client_tags, parse_message,
    parse_server_message, render_tags,
};
use libfuzzer_sys::fuzz_target;

const SENDER: &str = "alice!u-abcdefgh23@h-ijklmnopqrstuv67.invalid";

struct AnyBudget;

impl OutputBudget for AnyBudget {
    type Permit = ();

    fn try_reserve_exact(&mut self, _bytes: usize) -> Result<Self::Permit, RenderError> {
        Ok(())
    }
}

fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data) {
        write_tags_again(text);
        write_line(text);
    }
});

fn write_tags_again(text: &str) {
    if let Ok(line) = FramedLine::new(text)
        && let Ok(Some(message)) = parse_message(line)
        && !message.tags().is_empty()
    {
        let written = render_tags(message.tags()).unwrap();
        assert_eq!(parse_client_tags(&written).as_ref(), Ok(message.tags()));
    }
}

fn write_line(text: &str) {
    let mut parts = text.split('\u{1f}');
    let command = parts.next().unwrap_or_default();
    let trailing = parts.next().unwrap_or_default().strip_prefix(':');
    let (tags, middle): (Vec<_>, Vec<_>) = parts.partition(|part| part.starts_with('@'));
    let message = match command.parse() {
        Ok(numeric) => numeric_reply("relay.example", numeric, "alice", &middle, trailing),
        // These come from `standard_reply`, which looks at their parameters as well.
        Err(_) if matches!(command, "FAIL" | "NOTE") => return,
        Err(_) => WireMessage::new(SENDER, command, &middle, trailing),
    };
    let Ok(mut message) = message else {
        return;
    };
    let tags = tags.into_iter().map(|tag| {
        let (key, value) = tag.split_once('=').unwrap_or((tag, ""));
        (&key[1..], value)
    });
    let mut tags: Vec<_> = tags
        .filter(|(key, value)| add_tag(&mut message, key, value).is_ok())
        .collect();
    if let Ok(measured) = message.measure() {
        let length = measured.bytes();
        let line = measured.encode(&mut AnyBudget).unwrap();
        assert_eq!(line.as_bytes().len(), length);
        tags.sort_unstable();
        check_reading(&message, &tags, line.as_bytes());
    }
}

fn add_tag(message: &mut WireMessage, key: &str, value: &str) -> Result<(), RenderError> {
    if key.starts_with('+') {
        let capabilities = CapabilityState::with_enabled("message-tags").unwrap();
        message.add_client_only_tag(&capabilities, key, Some(value))
    } else {
        message.add_server_tag(key, Some(value))
    }
}

/// Lets a client read the line, and compares what it gets.
fn check_reading(message: &WireMessage, tags: &[(&str, &str)], bytes: &[u8]) {
    let mut lines = Vec::new();
    let mut framer = ServerStreamFramer::new().unwrap();
    let read = framer.feed(bytes, |line| lines.push(line.as_str().to_owned()));
    assert_eq!((read, lines.len(), framer.buffered()), (Ok(()), 1, &[][..]));

    let line = ServerFramedLine::new(&lines[0]).unwrap();
    let read = parse_server_message(line).unwrap();
    let command = match read.command() {
        ServerCommand::Named(name) => name.to_owned(),
        ServerCommand::Numeric(numeric) => format!("{numeric:03}"),
    };
    assert_eq!(read.prefix().unwrap().as_str(), message.prefix());
    assert_eq!(command, message.command());
    assert_eq!(read.params().middle(), message.middle());
    assert_eq!(read.params().trailing(), message.trailing());

    let values = read.tags().iter().map(|tag| {
        let value = tag.unescaped_value().unwrap_or_default();
        (tag.key(), value.into_owned())
    });
    let mut values: Vec<_> = values.collect();
    values.sort_unstable();
    let read: Vec<_> = values.iter().map(|(key, value)| (*key, &**value)).collect();
    assert_eq!(read, tags);
}
