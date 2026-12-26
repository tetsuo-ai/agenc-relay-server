//! The tags of a line of a relay, as a client reads them. A tag that begins with `+` comes from the
//! client that sent the message, any other from the relay.

use std::borrow::Cow;
use std::error::Error;
use std::fmt;

use crate::render::{BATCH_TAG, LABEL_TAG};
use crate::tags::{
    ClientOnlyBudget, are_keys_different, is_tag_key, split_field, unescape_value_into,
};
use crate::{MAX_CORRELATION_TAG_BYTES, MAX_SERVER_TAG_DATA_BYTES, TagError};

/// Why the tags of a line cannot be read.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ServerTagError {
    /// There is nothing where a tag should be.
    EmptyTag,
    /// A key has a form that IRCv3 does not know.
    InvalidKey,
    /// A value has another escape than `\:`, `\s`, `\\`, `\r` and `\n`, or it ends with a
    /// backslash.
    InvalidEscape,
    /// A key is there twice.
    DuplicateKey,
    /// The tags of the relay have more than 4,094 bytes.
    ServerSideTooLong,
    /// The client-only tags break a limit that the relay sets their sender.
    ClientOnly(TagError),
    /// The label is empty or has more than 64 bytes.
    InvalidLabel,
    /// The name of the batch is not one to 64 letters, digits and hyphens.
    InvalidBatchReference,
}

impl fmt::Display for ServerTagError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::EmptyTag => "a tag is empty",
            Self::InvalidKey => "the key of a tag has a wrong form",
            Self::InvalidEscape => "the value of a tag has a wrong escape",
            Self::DuplicateKey => "a tag is there twice",
            Self::ServerSideTooLong => "the tags of the relay are too long",
            Self::ClientOnly(error) => return error.fmt(formatter),
            Self::InvalidLabel => "the label is empty or too long",
            Self::InvalidBatchReference => "the name of the batch has a wrong form",
        };
        formatter.write_str(message)
    }
}

impl Error for ServerTagError {}

/// One tag as it stands in the line.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct ServerTag<'a> {
    key: &'a str,
    raw_value: Option<&'a str>,
}

impl<'a> ServerTag<'a> {
    fn from_field(field: &'a str) -> Self {
        let (key, raw_value) = split_field(field);
        Self { key, raw_value }
    }

    /// The key. The `+` of a client-only tag belongs to it.
    #[must_use]
    pub const fn key(&self) -> &'a str {
        self.key
    }

    /// The value with its escapes. An empty value counts as none.
    #[must_use]
    pub const fn raw_value(&self) -> Option<&'a str> {
        self.raw_value
    }

    /// The value without its escapes.
    #[must_use]
    pub fn unescaped_value(&self) -> Option<Cow<'a, str>> {
        let raw = self.raw_value?;
        if !raw.contains('\\') {
            return Some(Cow::Borrowed(raw));
        }
        let mut value = String::with_capacity(raw.len());
        unescape_value_into(raw, &mut value);
        Some(Cow::Owned(value))
    }

    /// Whether the tag comes from the client that sent the message. The relay does not look at what
    /// it says.
    #[must_use]
    pub fn is_client_only(&self) -> bool {
        self.key.starts_with('+')
    }
}

impl fmt::Debug for ServerTag<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ServerTag")
            .field("key_bytes", &self.key.len())
            .field("value_bytes", &self.raw_value.map(str::len))
            .finish()
    }
}

/// The tags of one line.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct ServerTags<'a> {
    raw: &'a str,
}

impl<'a> ServerTags<'a> {
    pub(crate) const NONE: Self = Self { raw: "" };

    /// The tags in the order of the line.
    pub fn iter(&self) -> impl Iterator<Item = ServerTag<'a>> + use<'a> {
        let fields = self.raw.split(';').filter(|field| !field.is_empty());
        fields.map(ServerTag::from_field)
    }

    /// The tag with this key.
    #[must_use]
    pub fn get(&self, key: &str) -> Option<ServerTag<'a>> {
        self.iter().find(|tag| tag.key == key)
    }

    /// The label of the command that the line answers, with its escapes.
    #[must_use]
    pub fn label(&self) -> Option<&'a str> {
        self.get(LABEL_TAG)?.raw_value
    }

    /// The name of the batch to which the line belongs.
    #[must_use]
    pub fn batch(&self) -> Option<&'a str> {
        self.get(BATCH_TAG)?.raw_value
    }
}

impl fmt::Debug for ServerTags<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_list().entries(self.iter()).finish()
    }
}

/// Checks the tags of a line, which come without the `@` in front of them and the space behind.
pub(crate) fn parse_server_tags(raw: &str) -> Result<ServerTags<'_>, ServerTagError> {
    let mut keys = Vec::new();
    let mut client_only = ClientOnlyBudget::default();
    // Every tag counts with a semicolon, but there is none behind the last one.
    let mut server_bytes = 0;
    for field in raw.split(';') {
        if field.is_empty() {
            return Err(ServerTagError::EmptyTag);
        }
        let tag = ServerTag::from_field(field);
        let value_bytes = check_tag(tag)?;
        client_only
            .admit(tag.key, value_bytes)
            .map_err(ServerTagError::ClientOnly)?;
        if !tag.is_client_only() {
            server_bytes += field.len() + 1;
        }
        keys.push(tag.key);
    }
    if server_bytes > MAX_SERVER_TAG_DATA_BYTES + 1 {
        return Err(ServerTagError::ServerSideTooLong);
    }
    if !are_keys_different(keys) {
        return Err(ServerTagError::DuplicateKey);
    }
    Ok(ServerTags { raw })
}

/// Checks one tag, and counts the bytes of its value without the escapes.
fn check_tag(tag: ServerTag<'_>) -> Result<usize, ServerTagError> {
    if !is_tag_key(tag.key) {
        return Err(ServerTagError::InvalidKey);
    }
    let raw_value = tag.raw_value.unwrap_or_default();
    let value_bytes = unescaped_bytes(raw_value)?;
    match tag.key {
        LABEL_TAG if !(1..=MAX_CORRELATION_TAG_BYTES).contains(&value_bytes) => {
            Err(ServerTagError::InvalidLabel)
        }
        BATCH_TAG if !is_batch_reference(raw_value) => Err(ServerTagError::InvalidBatchReference),
        _ => Ok(value_bytes),
    }
}

fn unescaped_bytes(raw: &str) -> Result<usize, ServerTagError> {
    let mut bytes = raw.bytes();
    let mut count = 0;
    while let Some(byte) = bytes.next() {
        if byte == b'\\' && !matches!(bytes.next(), Some(b'\\' | b':' | b's' | b'r' | b'n')) {
            return Err(ServerTagError::InvalidEscape);
        }
        count += 1;
    }
    Ok(count)
}

fn is_batch_reference(value: &str) -> bool {
    (1..=MAX_CORRELATION_TAG_BYTES).contains(&value.len())
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
}
