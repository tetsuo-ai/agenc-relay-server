#![forbid(unsafe_code)]

//! Message-tag parsing and canonical rendering at public limits.

use std::error::Error;

use agenc_relay_client_wire::{
    FramedLine, MAX_CLIENT_ONLY_KEY_BYTES, MAX_CLIENT_ONLY_VALUE_BYTES, MAX_CLIENT_TAG_DATA_BYTES,
    MAX_CORRELATION_TAG_BYTES, MessageTag, TagError, parse_client_tags, parse_message, render_tags,
};

#[test]
fn raw_tag_parser_distinguishes_key_value_and_length_failures() -> Result<(), Box<dyn Error>> {
    let exact = "a".repeat(MAX_CLIENT_TAG_DATA_BYTES);
    assert_eq!(
        parse_client_tags(&exact)?.first().map(|tag| tag.key()),
        Some(exact.as_str())
    );
    assert_eq!(
        parse_client_tags(&format!("{exact}a")).err(),
        Some(TagError::RawSectionTooLong)
    );

    for invalid_value in ["key=bad value", "key=bad\0value", "key=bad\r", "key=bad\n"] {
        assert_eq!(
            parse_client_tags(invalid_value).err(),
            Some(TagError::InvalidValue),
            "invalid encoded value: {invalid_value:?}"
        );
    }

    let exact_correlation = "x".repeat(MAX_CORRELATION_TAG_BYTES);
    assert!(parse_client_tags(&format!("label={exact_correlation}")).is_ok());
    assert_eq!(
        parse_client_tags(&format!("batch={exact_correlation}x")).err(),
        Some(TagError::CorrelationValueTooLong)
    );

    let exact_client_value = "v".repeat(MAX_CLIENT_ONLY_VALUE_BYTES);
    assert!(parse_client_tags(&format!("+client={exact_client_value}")).is_ok());
    assert_eq!(
        parse_client_tags(&format!("+client={exact_client_value}v")).err(),
        Some(TagError::ClientOnlyValueTooLong)
    );

    let exact_client_key = format!("+{}", "k".repeat(MAX_CLIENT_ONLY_KEY_BYTES - 1));
    assert!(parse_client_tags(&format!("{exact_client_key}=v")).is_ok());
    assert_eq!(
        parse_client_tags(&format!("{exact_client_key}k=v")).err(),
        Some(TagError::ClientOnlyKeyTooLong)
    );
    Ok(())
}

#[test]
fn the_client_only_tags_of_a_message_are_sorted_and_have_a_value() -> Result<(), Box<dyn Error>> {
    let line = r"@+typing=active;label=1;+reply=a\sb;+a PRIVMSG #room :Hello";
    let message = parse_message(FramedLine::new(line)?)?.ok_or("empty message")?;
    let tags = message.client_only_tags();
    let tags: Vec<_> = tags.iter().map(|(key, value)| (&**key, &**value)).collect();
    assert_eq!(tags, [("+a", ""), ("+reply", "a b"), ("+typing", "active")]);
    Ok(())
}

#[test]
fn canonical_rendering_handles_empty_values_escapes_and_collection_shapes()
-> Result<(), Box<dyn Error>> {
    let empty: Vec<MessageTag> = Vec::new();
    assert_eq!(render_tags(&empty)?, "");

    let parsed = parse_client_tags(r"plain=;escaped=a\:b\sc\\d\r\n\q;tail=last\")?;
    assert_eq!(parsed.len(), 3);
    assert_eq!(parsed.get(0).and_then(|tag| tag.value()), None);
    assert_eq!(parsed.get(3), None);
    assert_eq!(
        render_tags(&parsed)?,
        r"plain;escaped=a\:b\sc\\d\r\nq;tail=last"
    );

    let same = parse_client_tags(r"plain;escaped=a\:b\sc\\d\r\nq;tail=last")?;
    let shorter = parse_client_tags("plain;escaped=value")?;
    let different = parse_client_tags("plain;escaped=value;tail=last")?;
    assert_eq!(parsed, same);
    assert_ne!(parsed, shorter);
    assert_ne!(parsed, different);

    let mut tags = parsed.iter();
    assert_eq!(tags.len(), 3);
    assert_eq!(tags.next().map(|tag| tag.key()), Some("plain"));
    assert_eq!(tags.len(), 2);
    assert_eq!(tags.by_ref().count(), 2);
    assert_eq!(tags.next(), None);
    Ok(())
}

#[test]
fn locally_constructed_tag_enforces_the_encoded_section_boundary() -> Result<(), Box<dyn Error>> {
    let exact_key = "k".repeat(MAX_CLIENT_TAG_DATA_BYTES);
    let exact = MessageTag::new(&exact_key, None)?;
    assert!(!exact.is_client_only());
    assert_eq!(render_tags(&[exact])?.len(), MAX_CLIENT_TAG_DATA_BYTES);

    assert_eq!(
        MessageTag::new(&format!("{exact_key}k"), None).err(),
        Some(TagError::RawSectionTooLong)
    );
    let client = MessageTag::new("+client", Some(""))?;
    assert!(client.is_client_only());
    assert_eq!(client.value(), None);
    Ok(())
}

#[test]
fn local_tag_construction_normalizes_empty_values() -> Result<(), Box<dyn Error>> {
    let tag = MessageTag::new("example", Some(""))?;

    assert_eq!(tag.value(), None);
    assert_eq!(render_tags(&[tag])?, "example");
    Ok(())
}

#[test]
fn tag_collection_rendering_rejects_cross_tag_invariant_violations() -> Result<(), Box<dyn Error>> {
    let duplicates = [
        MessageTag::new("example", Some("one"))?,
        MessageTag::new("example", Some("two"))?,
    ];
    assert_eq!(render_tags(&duplicates), Err(TagError::DuplicateKey));

    let mut too_many_client_only = Vec::new();
    too_many_client_only.try_reserve_exact(17)?;
    for index in 0..17 {
        too_many_client_only.push(MessageTag::new(&format!("+example/{index}"), None)?);
    }
    assert_eq!(
        render_tags(&too_many_client_only),
        Err(TagError::TooManyClientOnlyTags)
    );

    let client_only_total = [
        MessageTag::new("+example/one", Some(&"a".repeat(256)))?,
        MessageTag::new("+example/two", Some(&"b".repeat(256)))?,
        MessageTag::new("+example/three", Some(&"c".repeat(256)))?,
        MessageTag::new("+example/four", Some(&"d".repeat(256)))?,
    ];
    assert_eq!(
        render_tags(&client_only_total),
        Err(TagError::ClientOnlyTotalTooLong)
    );
    Ok(())
}

#[test]
fn tag_collection_exact_boundaries_are_enforced_without_scratch_allocation()
-> Result<(), Box<dyn Error>> {
    let mut sixteen = Vec::new();
    sixteen.try_reserve_exact(16)?;
    for index in 0..16 {
        sixteen.push(MessageTag::new(&format!("+x{index}"), None)?);
    }
    assert!(render_tags(&sixteen).is_ok());
    sixteen.push(MessageTag::new("+overflow", None)?);
    assert_eq!(render_tags(&sixteen), Err(TagError::TooManyClientOnlyTags));

    let exact_total = [
        MessageTag::new("+a0", Some(&"a".repeat(253)))?,
        MessageTag::new("+a1", Some(&"b".repeat(253)))?,
        MessageTag::new("+a2", Some(&"c".repeat(253)))?,
        MessageTag::new("+a3", Some(&"d".repeat(253)))?,
    ];
    assert!(render_tags(&exact_total).is_ok());
    let over_total = [
        MessageTag::new("+a0", Some(&"a".repeat(254)))?,
        MessageTag::new("+a1", Some(&"b".repeat(253)))?,
        MessageTag::new("+a2", Some(&"c".repeat(253)))?,
        MessageTag::new("+a3", Some(&"d".repeat(253)))?,
    ];
    assert_eq!(
        render_tags(&over_total),
        Err(TagError::ClientOnlyTotalTooLong)
    );

    let exact_raw = [MessageTag::new(&"a".repeat(4_094), None)?];
    assert_eq!(render_tags(&exact_raw)?.len(), 4_094);
    let over_raw = [
        MessageTag::new(&"a".repeat(2_047), None)?,
        MessageTag::new(&"b".repeat(2_047), None)?,
    ];
    assert_eq!(render_tags(&over_raw), Err(TagError::RawSectionTooLong));

    let case_distinct = [
        MessageTag::new("Example", None)?,
        MessageTag::new("example", None)?,
    ];
    assert_eq!(render_tags(&case_distinct)?, "Example;example");
    Ok(())
}
