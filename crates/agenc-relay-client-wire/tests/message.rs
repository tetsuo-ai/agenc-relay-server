//! How the relay takes a line of a client apart, and which lines and tags it refuses.

#![forbid(unsafe_code)]

use std::error::Error;

use agenc_relay_client_wire::{
    FramedLine, MessageParseError, MessageTag, ParsedMessage, TagError, parse_client_tags,
    parse_message, render_tags,
};

type TestResult = Result<(), Box<dyn Error>>;

fn message(line: &str) -> Result<ParsedMessage, Box<dyn Error>> {
    parse_message(FramedLine::new(line)?)?.ok_or_else(|| "no message".into())
}

fn fault(line: &str) -> Result<Option<MessageParseError>, Box<dyn Error>> {
    Ok(parse_message(FramedLine::new(line)?).err())
}

#[test]
fn a_command_is_the_same_in_upper_and_lower_case() -> TestResult {
    for line in [
        "PRIVMSG Sam :Hi",
        "privmsg Sam :Hi",
        "  @+x=1   PrivMsg   Sam   :Hi",
    ] {
        let message = message(line)?;
        assert_eq!(message.command(), "PRIVMSG", "{line}");
        assert_eq!(message.parameters(), ["Sam", "Hi"], "{line}");
    }
    Ok(())
}

#[test]
fn the_last_parameter_is_the_same_with_and_without_a_colon() -> TestResult {
    for (line, parameters) in [
        ("A", &[][..]),
        ("A one", &["one"]),
        ("A :one", &["one"]),
        ("A one two", &["one", "two"]),
        ("A one  :two", &["one", "two"]),
        ("A one:two", &["one:two"]),
        ("A :one two", &["one two"]),
        ("A one ::two ", &["one", ":two "]),
        ("A one :", &["one", ""]),
        ("A one ", &["one"]),
    ] {
        assert_eq!(message(line)?.parameters(), parameters, "{line:?}");
    }
    Ok(())
}

#[test]
fn a_line_has_at_most_fifteen_parameters() -> TestResult {
    let fifteen = "A 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15";
    assert_eq!(message(fifteen)?.parameters().len(), 15);
    for sixteenth in ["x", ":x", ":"] {
        let line = format!("{fifteen} {sixteenth}");
        assert_eq!(fault(&line)?, Some(MessageParseError::TooManyParameters));
    }
    Ok(())
}

#[test]
fn a_line_of_spaces_is_no_message_and_has_no_fault() -> TestResult {
    assert_eq!(parse_message(FramedLine::new("   ")?), Ok(None));
    Ok(())
}

#[test]
fn a_line_that_is_no_message_has_a_fault() -> TestResult {
    for (line, expected) in [
        (":server PING", MessageParseError::ClientPrefix),
        ("@a=1 :server PING", MessageParseError::ClientPrefix),
        ("@a=1", MessageParseError::UnterminatedTags),
        ("@a=1   ", MessageParseError::InvalidCommand),
        ("123 x", MessageParseError::InvalidCommand),
        ("P1NG", MessageParseError::InvalidCommand),
        ("@ PING", MessageParseError::Tags(TagError::InvalidKey)),
    ] {
        assert_eq!(fault(line)?, Some(expected), "{line}");
    }
    Ok(())
}

#[test]
fn a_parameter_that_was_taken_leaves_the_others_in_their_places() -> TestResult {
    let mut message = message("@label=x MODE #room +kk first :second")?;
    assert_eq!(message.take_parameter(2).as_deref(), Some("first"));
    assert_eq!(message.parameters(), ["#room", "+kk", "", "second"]);
    assert_eq!(message.take_parameter(4), None);
    assert_eq!((message.command(), message.tags().len()), ("MODE", 1));
    Ok(())
}

#[test]
fn what_a_client_says_is_not_in_debug_texts() -> TestResult {
    let tag = MessageTag::new("tag", Some("secret"))?;
    let message = message("@label=secret PASS secret")?;
    for text in [
        format!("{tag:?}"),
        format!("{message:?}"),
        format!("{:?}", message.tags()),
    ] {
        assert!(!text.contains("secret"), "{text}");
    }
    Ok(())
}

#[test]
fn tags_are_read_without_their_escapes_and_written_with_them() -> TestResult {
    let tags = parse_client_tags(r"vendor/key=a\:b\sc\\d\r\n\q;+draft/x=;Key=last\")?;
    let read: Vec<_> = tags.iter().map(|tag| (tag.key(), tag.value())).collect();
    let expected = [
        ("vendor/key", Some("a;b c\\d\r\nq")),
        ("+draft/x", None),
        ("Key", Some("last")),
    ];
    assert_eq!(read, expected);
    let written = render_tags(&tags)?;
    assert_eq!(written, r"vendor/key=a\:b\sc\\d\r\nq;+draft/x;Key=last");
    assert_eq!(parse_client_tags(&written)?, tags);
    assert_ne!(parse_client_tags("Key=last")?, tags);
    Ok(())
}

#[test]
fn an_empty_value_is_none() -> TestResult {
    let tag = MessageTag::new("a", Some(""))?;
    assert_eq!(tag.value(), None);
    assert_eq!(render_tags(&[tag])?, "a");
    assert_eq!(render_tags(&[] as &[MessageTag])?, "");
    Ok(())
}

/// Reads `raw`, and writes the same tags if they can be read. Both ways refuse the same.
fn refusal(raw: &str, tags: &[(&str, &str)]) -> Option<TagError> {
    let read = parse_client_tags(raw).err();
    let made: Result<Vec<_>, _> = tags
        .iter()
        .map(|(key, value)| MessageTag::new(key, Some(value)))
        .collect();
    let written = made.and_then(|tags| render_tags(&tags)).err();
    assert_eq!(read, written, "{raw}");
    read
}

#[test]
fn a_key_is_there_once_and_upper_and_lower_case_are_different() {
    let twice = refusal("a=1;a=2", &[("a", "1"), ("a", "2")]);
    assert_eq!(twice, Some(TagError::DuplicateKey));
    assert_eq!(
        refusal("Case=1;case=2", &[("Case", "1"), ("case", "2")]),
        None
    );
}

#[test]
fn a_tag_with_a_wrong_key_or_value_is_refused() {
    for raw in ["", "a;", ";a", "a;;b", "=1", "bad key", "a_b"] {
        assert_eq!(
            parse_client_tags(raw).err(),
            Some(TagError::InvalidKey),
            "{raw}"
        );
    }
    for value in ["a b", "a\0b", "a\r", "a\n"] {
        let raw = format!("key={value}");
        assert_eq!(parse_client_tags(&raw).err(), Some(TagError::InvalidValue));
    }
    let nul = MessageTag::new("key", Some("a\0b")).err();
    assert_eq!(nul, Some(TagError::InvalidValue));
}

#[test]
fn the_tags_of_a_line_have_at_most_4094_bytes() {
    let half = "a".repeat(2_047);
    let raw = format!("{half};{}", half.to_uppercase());
    let other = half.to_uppercase();
    let too_long = refusal(&raw, &[(half.as_str(), ""), (other.as_str(), "")]);
    assert_eq!(too_long, Some(TagError::RawSectionTooLong));
    let one = "a".repeat(4_095);
    assert_eq!(
        refusal(&one, &[(&one, "")]),
        Some(TagError::RawSectionTooLong)
    );
    assert_eq!(
        MessageTag::new(&one, None).err(),
        Some(TagError::RawSectionTooLong)
    );
    let (longest, _) = one.split_at(4_094);
    assert_eq!(refusal(longest, &[(longest, "")]), None);
}

#[test]
fn a_label_and_the_name_of_a_batch_have_at_most_64_bytes() {
    let value = "x".repeat(64);
    for key in ["label", "batch"] {
        assert_eq!(refusal(&format!("{key}={value}"), &[(key, &value)]), None);
        let too_long = value.clone() + "x";
        let refused = refusal(&format!("{key}={too_long}"), &[(key, &too_long)]);
        assert_eq!(refused, Some(TagError::CorrelationValueTooLong), "{key}");
    }
}

#[test]
fn a_client_only_tag_has_a_key_of_255_and_a_value_of_256_bytes() {
    let key = format!("+{}", "k".repeat(254));
    let long_key = key.clone() + "k";
    let refused = refusal(&format!("{long_key}=v"), &[(&long_key, "v")]);
    assert_eq!(refused, Some(TagError::ClientOnlyKeyTooLong));
    // The backslash of an escape does not count.
    let value = "\\s".repeat(256);
    let raw = format!("{key}={value}");
    assert_eq!(refusal(&raw, &[(&key, &" ".repeat(256))]), None);
    let refused = refusal(&format!("+x={value}v"), &[("+x", &"v".repeat(257))]);
    assert_eq!(refused, Some(TagError::ClientOnlyValueTooLong));
}

#[test]
fn a_line_has_at_most_16_client_only_tags_with_1024_bytes() {
    let keys: Vec<String> = (10..27).map(|number| format!("+{number}")).collect();
    let tags: Vec<_> = keys.iter().map(|key| (key.as_str(), "")).collect();
    let (sixteen, _) = tags.split_at(16);
    let raw = |tags: &[(&str, &str)]| {
        let tags: Vec<_> = tags
            .iter()
            .map(|(key, value)| format!("{key}={value}"))
            .collect();
        tags.join(";")
    };
    assert_eq!(refusal(&raw(sixteen), sixteen), None);
    let refused = refusal(&raw(&tags), &tags);
    assert_eq!(refused, Some(TagError::TooManyClientOnlyTags));

    let value = "v".repeat(254);
    let mut four: Vec<_> = ["+a", "+b", "+c", "+d"]
        .map(|key| (key, value.as_str()))
        .to_vec();
    assert_eq!(refusal(&raw(&four), &four), None);
    four.push(("+e", ""));
    let refused = refusal(&raw(&four), &four);
    assert_eq!(refused, Some(TagError::ClientOnlyTotalTooLong));
}

#[test]
fn the_client_only_tags_of_a_message_are_sorted_and_have_a_value() -> TestResult {
    let message = message(r"@+typing=active;label=1;+reply=a\sb;+a PRIVMSG #room :Hello")?;
    let tags = message.client_only_tags();
    let tags: Vec<_> = tags.iter().map(|(key, value)| (&**key, &**value)).collect();
    assert_eq!(tags, [("+a", ""), ("+reply", "a b"), ("+typing", "active")]);
    Ok(())
}
