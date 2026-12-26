//! The tags of the lines that clients send.

use std::error::Error;
use std::fmt;

use zeroize::{Zeroize as _, Zeroizing};

use crate::{
    MAX_CLIENT_ONLY_KEY_BYTES, MAX_CLIENT_ONLY_TAGS, MAX_CLIENT_ONLY_TOTAL_BYTES,
    MAX_CLIENT_ONLY_VALUE_BYTES, MAX_CLIENT_TAG_DATA_BYTES, MAX_CORRELATION_TAG_BYTES,
};

/// The longest vendor host name of a key, and its longest label.
const MAX_VENDOR_BYTES: usize = 253;
const MAX_VENDOR_LABEL_BYTES: usize = 63;

/// One tag. Its value has no escapes.
#[derive(Eq, PartialEq)]
pub struct MessageTag {
    key: String,
    value: Option<String>,
}

impl MessageTag {
    /// Makes a tag that a line can have. An empty value is the same as none.
    pub fn new(key: &str, value: Option<&str>) -> Result<Self, TagError> {
        let value = value.filter(|value| !value.is_empty());
        check_tag(
            MessageTagRef { key, value },
            &mut ClientOnlyBudget::default(),
        )?;
        if encoded_tag_len(key, value) > MAX_CLIENT_TAG_DATA_BYTES {
            return Err(TagError::RawSectionTooLong);
        }
        Ok(Self {
            key: key.to_owned(),
            value: value.map(str::to_owned),
        })
    }

    /// The key. Upper and lower case are different.
    #[must_use]
    pub fn key(&self) -> &str {
        &self.key
    }

    /// The value without escapes, if there is one that is not empty.
    #[must_use]
    pub fn value(&self) -> Option<&str> {
        self.value.as_deref()
    }

    /// Whether the relay passes the tag on without looking at it.
    #[must_use]
    pub fn is_client_only(&self) -> bool {
        self.key.starts_with('+')
    }
}

impl fmt::Debug for MessageTag {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("MessageTag")
            .field("key", &self.key)
            .field("value", &self.value.as_ref().map(|_| "[REDACTED]"))
            .finish()
    }
}

impl Drop for MessageTag {
    fn drop(&mut self) {
        self.key.zeroize();
        if let Some(value) = &mut self.value {
            value.zeroize();
        }
    }
}

/// One tag that somebody else keeps.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct MessageTagRef<'a> {
    key: &'a str,
    value: Option<&'a str>,
}

impl<'a> MessageTagRef<'a> {
    /// The key. Upper and lower case are different.
    #[must_use]
    pub const fn key(self) -> &'a str {
        self.key
    }

    /// The value without escapes, if there is one that is not empty.
    #[must_use]
    pub const fn value(self) -> Option<&'a str> {
        self.value
    }

    /// Whether the relay passes the tag on without looking at it.
    #[must_use]
    pub fn is_client_only(self) -> bool {
        self.key.starts_with('+')
    }
}

impl<'a> From<&'a MessageTag> for MessageTagRef<'a> {
    fn from(tag: &'a MessageTag) -> Self {
        Self {
            key: &tag.key,
            value: tag.value.as_deref(),
        }
    }
}

impl fmt::Debug for MessageTagRef<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("MessageTagRef")
            .field("key", &self.key)
            .field("value", &self.value.map(|_| "[REDACTED]"))
            .finish()
    }
}

/// Where a tag stands in the text of [`ParsedTags`]. Its value follows its key.
#[derive(Clone, Copy)]
struct ParsedTag {
    start: u16,
    key_end: u16,
    end: u16,
}

const _: () = assert!(MAX_CLIENT_TAG_DATA_BYTES <= u16::MAX as usize);

impl ParsedTag {
    fn read(self, text: &str) -> MessageTagRef<'_> {
        let part = |from, to| text.get(usize::from(from)..usize::from(to));
        MessageTagRef {
            key: part(self.start, self.key_end).unwrap_or_default(),
            value: part(self.key_end, self.end).filter(|value| !value.is_empty()),
        }
    }
}

/// The tags of one line. All keys and values stand in one text, so a line with a thousand tags
/// needs no thousand pieces of memory.
pub struct ParsedTags {
    storage: Zeroizing<String>,
    tags: Vec<ParsedTag>,
}

impl ParsedTags {
    pub(crate) fn empty() -> Self {
        Self {
            storage: Zeroizing::new(String::new()),
            tags: Vec::new(),
        }
    }

    /// The number of tags.
    #[must_use]
    pub fn len(&self) -> usize {
        self.tags.len()
    }

    /// Whether the line has no tags.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.tags.is_empty()
    }

    /// The tags in the order of the line.
    pub fn iter(&self) -> ParsedTagIter<'_> {
        ParsedTagIter {
            text: &self.storage,
            tags: self.tags.iter(),
        }
    }

    /// The memory that the tags take.
    pub(crate) fn backing_bytes(&self) -> usize {
        self.storage.capacity() + self.tags.capacity() * size_of::<ParsedTag>()
    }
}

impl fmt::Debug for ParsedTags {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ParsedTags")
            .field("tag_count", &self.tags.len())
            .field("decoded_bytes", &self.storage.len())
            .finish()
    }
}

impl PartialEq for ParsedTags {
    fn eq(&self, other: &Self) -> bool {
        self.iter().eq(other.iter())
    }
}

impl Eq for ParsedTags {}

/// The tags of one line in their order.
pub struct ParsedTagIter<'a> {
    text: &'a str,
    tags: std::slice::Iter<'a, ParsedTag>,
}

impl<'a> Iterator for ParsedTagIter<'a> {
    type Item = MessageTagRef<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        self.tags.next().map(|tag| tag.read(self.text))
    }
}

impl<'a> IntoIterator for &'a ParsedTags {
    type Item = MessageTagRef<'a>;
    type IntoIter = ParsedTagIter<'a>;

    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

/// Why a line cannot have these tags.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TagError {
    /// The tags of the client have more than 4,094 bytes.
    RawSectionTooLong,
    /// A key has a form that IRCv3 does not know.
    InvalidKey,
    /// A value has a character that must be escaped, or NUL.
    InvalidValue,
    /// A key is there twice.
    DuplicateKey,
    /// There are more than 16 client-only tags.
    TooManyClientOnlyTags,
    /// The key of a client-only tag has more than 255 bytes.
    ClientOnlyKeyTooLong,
    /// The value of a client-only tag has more than 256 bytes.
    ClientOnlyValueTooLong,
    /// The keys and values of the client-only tags have more than 1,024 bytes.
    ClientOnlyTotalTooLong,
    /// A label or the name of a batch has more than 64 bytes.
    CorrelationValueTooLong,
}

impl fmt::Display for TagError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::RawSectionTooLong => "the tags are too long",
            Self::InvalidKey => "the key of a tag has a wrong form",
            Self::InvalidValue => "the value of a tag has a character that it cannot have",
            Self::DuplicateKey => "a tag is there twice",
            Self::TooManyClientOnlyTags => "there are too many client-only tags",
            Self::ClientOnlyKeyTooLong => "the key of a client-only tag is too long",
            Self::ClientOnlyValueTooLong => "the value of a client-only tag is too long",
            Self::ClientOnlyTotalTooLong => "the client-only tags are too long",
            Self::CorrelationValueTooLong => "the label or the name of a batch is too long",
        };
        formatter.write_str(message)
    }
}

impl Error for TagError {}

/// Reads the tags of a client, without the `@` in front of them and the space behind.
pub fn parse_client_tags(raw: &str) -> Result<ParsedTags, TagError> {
    if raw.len() > MAX_CLIENT_TAG_DATA_BYTES {
        return Err(TagError::RawSectionTooLong);
    }
    let shape = check_tags(raw)?;

    // Neither of them grows later: a copy of a value would stay behind in memory that is free
    // again.
    let mut storage = Zeroizing::new(String::with_capacity(shape.decoded_bytes));
    let mut tags = Vec::with_capacity(shape.field_count);
    for field in raw.split(';') {
        let (key, encoded_value) = split_field(field);
        let start = storage.len() as u16;
        storage.push_str(key);
        let key_end = storage.len() as u16;
        unescape_value_into(encoded_value.unwrap_or_default(), &mut storage);
        tags.push(ParsedTag {
            start,
            key_end,
            end: storage.len() as u16,
        });
    }
    Ok(ParsedTags { storage, tags })
}

struct TagSectionShape {
    field_count: usize,
    decoded_bytes: usize,
}

fn check_tags(raw: &str) -> Result<TagSectionShape, TagError> {
    let mut budget = ClientOnlyBudget::default();
    let mut decoded_bytes = 0;
    let mut keys = Vec::new();
    for field in raw.split(';') {
        let (key, encoded_value) = split_field(field);
        check_key(key)?;
        let value_len = encoded_value.map_or(Ok(0), decoded_value_len)?;
        check_correlation(key, value_len)?;
        budget.admit(key, value_len)?;
        decoded_bytes += key.len() + value_len;
        keys.push(key);
    }
    let field_count = keys.len();
    if !are_keys_different(keys) {
        return Err(TagError::DuplicateKey);
    }
    Ok(TagSectionShape {
        field_count,
        decoded_bytes,
    })
}

/// A line can have more than a thousand tags, so the keys are sorted and not compared each with
/// each.
pub(crate) fn are_keys_different(mut keys: Vec<&str>) -> bool {
    keys.sort_unstable();
    keys.is_sorted_by(|left, right| left < right)
}

/// What the client-only tags of one line have together.
#[derive(Default)]
pub(crate) struct ClientOnlyBudget {
    count: usize,
    decoded_bytes: usize,
}

impl ClientOnlyBudget {
    /// Counts one more tag with a value of `value_len` bytes, if it is a client-only one.
    pub(crate) fn admit(&mut self, key: &str, value_len: usize) -> Result<(), TagError> {
        if !key.starts_with('+') {
            return Ok(());
        }
        self.count += 1;
        self.decoded_bytes += key.len() + value_len;
        if self.count > MAX_CLIENT_ONLY_TAGS {
            Err(TagError::TooManyClientOnlyTags)
        } else if key.len() > MAX_CLIENT_ONLY_KEY_BYTES {
            Err(TagError::ClientOnlyKeyTooLong)
        } else if value_len > MAX_CLIENT_ONLY_VALUE_BYTES {
            Err(TagError::ClientOnlyValueTooLong)
        } else if self.decoded_bytes > MAX_CLIENT_ONLY_TOTAL_BYTES {
            Err(TagError::ClientOnlyTotalTooLong)
        } else {
            Ok(())
        }
    }
}

/// The key and the value of a tag. An empty value counts as none.
pub(crate) fn split_field(field: &str) -> (&str, Option<&str>) {
    field.split_once('=').map_or((field, None), |(key, value)| {
        (key, if value.is_empty() { None } else { Some(value) })
    })
}

/// Writes tags in the order in which they come, without the `@` in front of them and the space
/// behind. A line can have the result.
pub fn render_tags<'a, T: Into<MessageTagRef<'a>>>(
    tags: impl IntoIterator<Item = T>,
) -> Result<String, TagError> {
    let mut budget = ClientOnlyBudget::default();
    let mut keys = Vec::new();
    // The text never moves, so no copy of a value stays behind in memory that is free again.
    let mut rendered = String::with_capacity(MAX_CLIENT_TAG_DATA_BYTES);
    for tag in tags {
        let tag = tag.into();
        check_tag(tag, &mut budget)?;
        let separator = if keys.is_empty() { "" } else { ";" };
        let bytes = separator.len() + encoded_tag_len(tag.key, tag.value);
        if rendered.len() + bytes > MAX_CLIENT_TAG_DATA_BYTES {
            return Err(TagError::RawSectionTooLong);
        }
        rendered.push_str(separator);
        write_tag(tag.key, tag.value, &mut rendered);
        keys.push(tag.key);
    }
    if !are_keys_different(keys) {
        return Err(TagError::DuplicateKey);
    }
    Ok(rendered)
}

fn check_tag(tag: MessageTagRef<'_>, budget: &mut ClientOnlyBudget) -> Result<(), TagError> {
    let value = tag.value.unwrap_or_default();
    check_key(tag.key)?;
    if value.contains('\0') {
        return Err(TagError::InvalidValue);
    }
    check_correlation(tag.key, value.len())?;
    budget.admit(tag.key, value.len())
}

fn check_key(key: &str) -> Result<(), TagError> {
    if is_tag_key(key) {
        Ok(())
    } else {
        Err(TagError::InvalidKey)
    }
}

/// The IRCv3 key grammar of both directions: `[+][vendor/]name`, with `name`
/// one or more of `[A-Za-z0-9-]` and `vendor` a DNS host name.
pub(crate) fn is_tag_key(key: &str) -> bool {
    let body = key.strip_prefix('+').unwrap_or(key);
    let (vendor, name) = match body.split_once('/') {
        Some((vendor, name)) => (Some(vendor), name),
        None => (None, body),
    };
    !name.is_empty() && name.bytes().all(is_label_byte) && vendor.is_none_or(is_vendor_host)
}

fn is_vendor_host(vendor: &str) -> bool {
    vendor.len() <= MAX_VENDOR_BYTES && vendor.split('.').all(is_vendor_label)
}

fn is_vendor_label(label: &str) -> bool {
    !label.is_empty()
        && label.len() <= MAX_VENDOR_LABEL_BYTES
        && !label.starts_with('-')
        && !label.ends_with('-')
        && label.bytes().all(is_label_byte)
}

const fn is_label_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'-'
}

fn check_correlation(key: &str, value_len: usize) -> Result<(), TagError> {
    if matches!(key, "label" | "batch") && value_len > MAX_CORRELATION_TAG_BYTES {
        return Err(TagError::CorrelationValueTooLong);
    }
    Ok(())
}

/// The length of a value without its escapes. The backslash of an escape does not count.
fn decoded_value_len(encoded: &str) -> Result<usize, TagError> {
    if encoded.contains(['\0', '\r', '\n', ' ']) {
        return Err(TagError::InvalidValue);
    }
    let mut bytes = 0;
    let mut characters = encoded.chars();
    while let Some(character) = characters.next() {
        let character = if character == '\\' {
            characters.next()
        } else {
            Some(character)
        };
        bytes += character.map_or(0, char::len_utf8);
    }
    Ok(bytes)
}

pub(crate) fn unescape_value_into(encoded: &str, decoded: &mut String) {
    let mut characters = encoded.chars();
    while let Some(character) = characters.next() {
        let character = if character == '\\' {
            characters.next().map(|escaped| match escaped {
                ':' => ';',
                's' => ' ',
                'r' => '\r',
                'n' => '\n',
                other => other,
            })
        } else {
            Some(character)
        };
        decoded.extend(character);
    }
}

/// Writes one tag as it stands in a line.
pub(crate) fn write_tag(key: &str, value: Option<&str>, line: &mut String) {
    line.push_str(key);
    let Some(value) = value else {
        return;
    };
    line.push('=');
    for character in value.chars() {
        match character {
            ';' => line.push_str("\\:"),
            ' ' => line.push_str("\\s"),
            '\\' => line.push_str("\\\\"),
            '\r' => line.push_str("\\r"),
            '\n' => line.push_str("\\n"),
            other => line.push(other),
        }
    }
}

/// The bytes that [`write_tag`] writes.
pub(crate) fn encoded_tag_len(key: &str, value: Option<&str>) -> usize {
    let is_escaped = |byte: &u8| matches!(byte, b';' | b' ' | b'\\' | b'\r' | b'\n');
    let value = value.map_or(0, |value| {
        1 + value.len() + value.bytes().filter(is_escaped).count()
    });
    key.len() + value
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use super::{TagError, parse_client_tags};
    use crate::MAX_CLIENT_TAG_DATA_BYTES;

    /// As many different keys of two letters.
    fn keys(count: usize) -> String {
        let letters = || (b'A'..=b'Z').chain(b'a'..=b'z').map(char::from);
        let keys = letters().flat_map(|one| letters().map(move |two| format!("{one}{two}")));
        keys.take(count).collect::<Vec<_>>().join(";")
    }

    /// A line is read before its rate is looked at, so a client can send as many of these as it
    /// likes. If every key were compared with every other, this would take most of a minute.
    #[test]
    fn a_line_with_the_most_tags_is_read_quickly() -> Result<(), TagError> {
        let raw = keys(1_365);
        assert_eq!(raw.len(), MAX_CLIENT_TAG_DATA_BYTES);
        let started = Instant::now();
        for _ in 0..1_000 {
            assert_eq!(parse_client_tags(&raw)?.len(), 1_365);
        }
        assert!(started.elapsed() < Duration::from_secs(10));
        Ok(())
    }

    #[test]
    fn a_key_that_is_there_twice_is_found_among_many() {
        let raw = keys(1_000) + ";AA";
        assert_eq!(parse_client_tags(&raw).err(), Some(TagError::DuplicateKey));
    }
}
