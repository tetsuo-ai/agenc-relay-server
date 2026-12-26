//! What a `CHATHISTORY` asks for, in the terms of the domain.

use agenc_relay_client_wire::{ParsedMessage, parse_time};
use agenc_relay_domain::{HistoryQuery, HistoryReference, HistorySelector, HistoryTimestamp};
use agenc_relay_types::MessageId;

use crate::RuntimeError;

pub(super) fn query(message: &ParsedMessage) -> Result<HistoryQuery, RuntimeError> {
    let operation = super::parameter(message, 0)?;
    let first = super::parameter(message, 2)?;
    let selector = match operation {
        "LATEST" => HistorySelector::Latest(if first == "*" {
            None
        } else {
            Some(reference(first)?)
        }),
        "BEFORE" => HistorySelector::Before(reference(first)?),
        "AFTER" => HistorySelector::After(reference(first)?),
        "AROUND" => HistorySelector::Around(reference(first)?),
        "BETWEEN" => {
            HistorySelector::Between(reference(first)?, reference(super::parameter(message, 3)?)?)
        }
        _ => return Err(RuntimeError::InvalidValue),
    };
    let limit = message
        .parameters()
        .last()
        .ok_or(RuntimeError::InvalidValue)?
        .parse()
        .map_err(|_| RuntimeError::InvalidValue)?;
    HistoryQuery::new(selector, limit).map_err(|_| RuntimeError::InvalidValue)
}

fn reference(value: &str) -> Result<HistoryReference, RuntimeError> {
    if let Some(message_id) = value.strip_prefix("msgid=") {
        let message_id = MessageId::parse(message_id).map_err(|_| RuntimeError::InvalidValue)?;
        return Ok(HistoryReference::Message(message_id));
    }
    let time = value.strip_prefix("timestamp=").and_then(parse_time);
    let time = HistoryTimestamp::new(time.ok_or(RuntimeError::InvalidValue)?);
    time.map(HistoryReference::Timestamp)
        .map_err(|_| RuntimeError::InvalidValue)
}
