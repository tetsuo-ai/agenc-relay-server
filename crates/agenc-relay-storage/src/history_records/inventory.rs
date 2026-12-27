//! Checks that the messages of each channel are those that its control row counts.
//!
//! The rows come in the order of their keys. So the control row of a channel comes first and its
//! messages follow, and one channel at a time is enough to remember.

use super::{HistoryControlRecord, HistoryMessageRecord};
use crate::{PersistentRecordValue, StorageError, StoredKey, TableId, logical_record_charge};

#[derive(Default)]
pub(crate) struct HistoryInventory {
    /// The control row of the present channel. The rest is what its messages are so far.
    control: Option<HistoryControlRecord>,
    messages: u64,
    bytes: u64,
    last_sequence: u64,
}

impl HistoryInventory {
    /// Takes the next row. Rows of other tables do not matter.
    pub(crate) fn observe(
        &mut self,
        table: TableId,
        key: &StoredKey,
        sealed_bytes: usize,
        plaintext: &[u8],
    ) -> Result<(), StorageError> {
        if table != TableId::History {
            return Ok(());
        }
        let value = PersistentRecordValue::decode(table, plaintext)?;
        super::validate_binding(key, &value)?;
        if value.record_kind() == super::HISTORY_CONTROL_KIND {
            self.finish_channel()?;
            *self = Self {
                control: Some(HistoryControlRecord::decode(value.body())?),
                ..Self::default()
            };
            return Ok(());
        }
        let message = HistoryMessageRecord::decode(value.body())?;
        let control = self.control.as_ref().ok_or(StorageError::StaleState)?;
        let expected = self.last_sequence.saturating_add(1)..=control.high_water_sequence;
        if message.channel_id != control.channel_id || !expected.contains(&message.channel_sequence)
        {
            return Err(StorageError::StaleState);
        }
        let bytes = logical_record_charge(key.as_bytes().len(), sealed_bytes)?;
        self.messages = self.messages.saturating_add(1);
        self.bytes = self.bytes.saturating_add(bytes);
        self.last_sequence = message.channel_sequence;
        Ok(())
    }

    fn finish_channel(&self) -> Result<(), StorageError> {
        let is_right = self.control.as_ref().is_none_or(|control| {
            control.retained_message_count == self.messages
                && control.retained_logical_bytes == self.bytes
        });
        if is_right {
            Ok(())
        } else {
            Err(StorageError::StaleState)
        }
    }

    /// Checks the last channel.
    pub(crate) fn finish(self) -> Result<(), StorageError> {
        self.finish_channel()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use agenc_relay_domain::MessageKind;
    use agenc_relay_domain::federation::SourceView;
    use agenc_relay_types::{
        ChannelInstanceId, ChannelName, MessageId, Nickname, PublicCloak, UserId,
    };

    fn message() -> Result<HistoryMessageRecord, StorageError> {
        Ok(HistoryMessageRecord {
            channel_id: ChannelInstanceId::from_bytes([1; 16]),
            channel_sequence: 7,
            message_id: MessageId::from_bytes([2; 16]),
            received_unix_milliseconds: 1_000,
            expires_unix_milliseconds: 3_601_000,
            retention_seconds: 3_600,
            channel_name: ChannelName::parse("#history")
                .map_err(|_| StorageError::InvalidEncoding)?,
            sender: SourceView {
                user_id: UserId::from_bytes([3; 16]),
                nickname: Nickname::parse("Alice").map_err(|_| StorageError::InvalidEncoding)?,
                public_cloak: PublicCloak::from_components(*b"aaaaaaaaaa", *b"bbbbbbbbbbbbbbbb")
                    .map_err(|_| StorageError::InvalidEncoding)?,
                account_label: None,
            },
            kind: MessageKind::Privmsg,
            tags: Vec::new(),
            body: "kept message".into(),
        })
    }

    fn observe_control(
        inventory: &mut HistoryInventory,
        control: &HistoryControlRecord,
    ) -> Result<(), StorageError> {
        let key = super::super::history_control_key(control.channel_id)?;
        let value = PersistentRecordValue::new(
            TableId::History,
            2,
            7,
            0,
            None,
            Vec::new(),
            control.encode()?,
        )?
        .encode()?;
        inventory.observe(
            TableId::History,
            &key,
            value.len() + crate::MIN_SEALED_RECORD_BYTES,
            &value,
        )
    }

    #[test]
    fn the_messages_of_a_channel_are_those_that_its_control_row_counts() -> Result<(), StorageError>
    {
        let message = message()?;
        let key = super::super::history_message_key(message.channel_id, message.channel_sequence)?;
        let value = PersistentRecordValue::new(
            TableId::History,
            1,
            7,
            0,
            Some(3_601),
            Vec::new(),
            message.encode()?,
        )?
        .encode()?;
        let sealed_bytes = value.len() + crate::MIN_SEALED_RECORD_BYTES;
        let mut control = HistoryControlRecord::empty(message.channel_id, 7)?;
        control.high_water_sequence = 7;
        control.retained_message_count = 1;
        control.retained_logical_bytes = logical_record_charge(24, sealed_bytes)?;
        let mut valid = HistoryInventory::default();
        observe_control(&mut valid, &control)?;
        valid.observe(TableId::History, &key, sealed_bytes, &value)?;
        valid.finish()?;
        let mut orphan = HistoryInventory::default();
        assert!(
            orphan
                .observe(TableId::History, &key, sealed_bytes, &value)
                .is_err()
        );
        let mut missing = HistoryInventory::default();
        observe_control(&mut missing, &control)?;
        assert!(missing.finish().is_err());
        control.retained_logical_bytes += 1;
        let mut wrong_count = HistoryInventory::default();
        observe_control(&mut wrong_count, &control)?;
        wrong_count.observe(TableId::History, &key, sealed_bytes, &value)?;
        assert!(wrong_count.finish().is_err());
        Ok(())
    }
}
