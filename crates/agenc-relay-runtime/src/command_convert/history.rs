//! What a `CHATHISTORY` asks for, in the terms of the domain.

use agenc_relay_client_wire::{ParsedMessage, parse_time};
use agenc_relay_domain::{HistoryQuery, HistoryReference, HistorySelector};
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
    time.map(HistoryReference::Timestamp)
        .ok_or(RuntimeError::InvalidValue)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{TestResult, received};

    #[test]
    fn a_time_from_1970_on_is_a_reference() -> TestResult {
        for (time, milliseconds) in [
            ("1970-01-01T00:00:00.000Z", 0),
            ("2024-03-09T16:00:00.250Z", 1_710_000_000_250),
        ] {
            let line = format!("CHATHISTORY AFTER #room timestamp={time} 5");
            let query = query(&received(line.as_bytes())?)?;
            let from = HistoryReference::Timestamp(milliseconds);
            assert_eq!(query, HistoryQuery::new(HistorySelector::After(from), 5)?);
        }
        Ok(())
    }
}
