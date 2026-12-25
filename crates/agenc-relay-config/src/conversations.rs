//! The `[conversations]` table: how much of the encrypted conversations the relay keeps.

use toml::Table;

use crate::bounds::{
    CONVERSATION_MAX_BYTES, CONVERSATION_RETENTION_DAYS, CONVERSATIONS_TOTAL_MAX_BYTES,
};
use crate::document::{check_keys, optional_unsigned};
use crate::error::{IssueSink, SchemaKey};
use crate::scalar::Bound;

pub(crate) const CONVERSATIONS_KEYS: &[&str] = &[
    "conversation_max_bytes",
    "retention_days",
    "total_max_bytes",
];

/// The validated `[conversations]` table.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ConversationsConfig {
    /// Days after which a message is deleted even if a device has not fetched it.
    pub retention_days: u64,
    /// Most bytes that the relay keeps of one conversation. The oldest go first.
    pub conversation_max_bytes: u64,
    /// Most bytes that it keeps of all conversations together.
    pub total_max_bytes: u64,
}

const TABLE: &str = "conversations";

pub(crate) fn parse(table: &Table, sink: &mut IssueSink) -> Option<ConversationsConfig> {
    sink.field(
        SchemaKey::new(TABLE, ""),
        check_keys(table, CONVERSATIONS_KEYS),
    )?;
    let mut bounded = |field: &'static str, bound: Bound| {
        sink.field(
            SchemaKey::new(TABLE, field),
            optional_unsigned(table, field).and_then(|value| bound.resolve(value)),
        )
    };
    let retention_days = bounded("retention_days", CONVERSATION_RETENTION_DAYS);
    let conversation_max_bytes = bounded("conversation_max_bytes", CONVERSATION_MAX_BYTES);
    let total_max_bytes = bounded("total_max_bytes", CONVERSATIONS_TOTAL_MAX_BYTES);
    Some(ConversationsConfig {
        retention_days: retention_days?,
        conversation_max_bytes: conversation_max_bytes?,
        total_max_bytes: total_max_bytes?,
    })
}
