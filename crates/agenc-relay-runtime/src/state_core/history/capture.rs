//! History rows are prepared with a domain mutation and published only after its commit.

#[cfg(test)]
mod tests;

use std::collections::BTreeMap;
use std::collections::btree_map::Entry;

use agenc_relay_domain::federation::{MutationContext, SourceView};
use agenc_relay_domain::{
    DomainState, DurableWrite, HistoryPolicy, MessageCommand, MessageKind, MessageTarget,
    MutationPlan, PersistencePolicy, ResolvedMessageTarget, Visibility,
};
use agenc_relay_storage::history_records::{
    HISTORY_CONTROL_KIND, HISTORY_MESSAGE_KIND, HistoryControlRecord, HistoryMessageRecord,
    history_control_key, history_message_key,
};
use agenc_relay_storage::{
    MIN_SEALED_RECORD_BYTES, PersistentRecordValue, TableId, logical_record_charge,
};
use agenc_relay_types::{ChannelInstanceId, UtcMillisecond};

use crate::RuntimeError;
use crate::budget::MemoryPermit;
use crate::state_core::StateCoreContext;
use crate::state_core::durable::RecordWrite;

use super::index::row_reference;
use super::{
    CHANNEL_CHARGE, CHANNEL_SHARE, CONTROL_WORKING_CHARGE, DECODE_WORKING_CHARGE, HistoryChannel,
    HistoryRow, HistoryState, MAX_CHANNEL_BYTES, MAX_CHANNELS, MAX_TOTAL_BYTES, MESSAGE_CHARGE,
    acquire, corrupt, retention_seconds,
};

pub(crate) struct HistoryMutation {
    pub(super) changes: BTreeMap<ChannelInstanceId, ChannelChange>,
    pub(super) added_rows: u64,
    pub(super) added_bytes: u64,
    pub(super) removed_rows: u64,
    pub(super) removed_bytes: u64,
    pub(super) _working: Vec<MemoryPermit>,
}

pub(super) struct ChannelChange {
    pub(super) control: HistoryControlRecord,
    pub(super) new_control_permit: Option<MemoryPermit>,
    pub(super) rows: Vec<HistoryRow>,
    pub(super) deleted: Vec<u64>,
    pub(super) remove_control: bool,
}

impl HistoryMutation {
    pub(super) fn new() -> Self {
        Self {
            changes: BTreeMap::new(),
            added_rows: 0,
            added_bytes: 0,
            removed_rows: 0,
            removed_bytes: 0,
            _working: Vec::new(),
        }
    }
}

impl StateCoreContext {
    /// The time of the last message in each channel that gets this one and keeps its messages.
    pub(crate) fn last_messages(
        &self,
        message: &MessageCommand,
    ) -> BTreeMap<ChannelInstanceId, UtcMillisecond> {
        let Some(history) = &self.history else {
            return BTreeMap::new();
        };
        let channels = message.targets().iter().filter_map(|target| match target {
            MessageTarget::Channel(name) => self.domain.resolve_channel(name),
            MessageTarget::User(_) => None,
        });
        channels
            .filter_map(|id| Some((id, history.last_message_at(id)?)))
            .collect()
    }
}

impl HistoryState {
    fn last_message_at(&self, id: ChannelInstanceId) -> Option<UtcMillisecond> {
        let channel = self.channels.get(&id)?;
        let (sequence, row) = channel.rows.last_key_value()?;
        let received = row.reference.received_unix_milliseconds;
        (*sequence > channel.control.purged_through)
            .then_some(UtcMillisecond::from_unix_milliseconds(received))
    }

    pub(crate) fn prepare(
        &self,
        domain: &DomainState,
        plan: &MutationPlan,
        intent: &MutationContext,
        accepting_generation: u64,
        database_max_bytes: u64,
    ) -> Result<(Vec<RecordWrite>, Option<HistoryMutation>), RuntimeError> {
        let mut pending = HistoryMutation::new();
        let mut writes = Vec::new();
        if !self.coordinator {
            return Ok((writes, None));
        }
        for write in plan.durable_writes() {
            self.prepare_policy(domain, write, accepting_generation, &mut pending)?;
        }
        let input = CaptureInput {
            domain,
            plan,
            intent,
            accepting_generation,
        };
        if self.enabled
            && let Some(batch) = plan.message_batch()
        {
            for route in batch.routes() {
                if let Some((message, permit)) = self.prepare_message(&input, route)? {
                    pending._working.push(permit);
                    self.admit_message(
                        &mut pending,
                        message,
                        &mut writes,
                        plan.resulting_revision().get(),
                    )?;
                }
            }
        }
        self.require_room(&pending, database_max_bytes)?;
        for (id, change) in &pending.changes {
            let plaintext = encode_row(
                HISTORY_CONTROL_KIND,
                plan.resulting_revision().get(),
                None,
                change.control.encode()?,
            )?;
            writes.push(RecordWrite::put(
                TableId::History,
                history_control_key(*id)?,
                plaintext,
            )?);
        }
        Ok((writes, (!pending.changes.is_empty()).then_some(pending)))
    }

    /// Refuses messages if all of them would have more than a quarter of the database. They can
    /// have more already, because the limit of the database can be lowered. That refuses nothing
    /// else.
    fn require_room(
        &self,
        pending: &HistoryMutation,
        database_max_bytes: u64,
    ) -> Result<(), RuntimeError> {
        if pending.added_rows == 0 {
            return Ok(());
        }
        let count = self.message_count.checked_add(pending.added_rows);
        let bytes = self.logical_bytes.checked_add(pending.added_bytes);
        if count.ok_or(RuntimeError::Overflow)? > self.maximum_messages
            || bytes.ok_or(RuntimeError::Overflow)? > MAX_TOTAL_BYTES.min(database_max_bytes / 4)
        {
            return Err(RuntimeError::LimitExceeded);
        }
        Ok(())
    }

    fn prepare_policy(
        &self,
        domain: &DomainState,
        write: &DurableWrite,
        revision: u64,
        pending: &mut HistoryMutation,
    ) -> Result<(), RuntimeError> {
        let channel_id = match write {
            DurableWrite::PutChannel(channel) => {
                if !self.policy_needs_control(domain, channel)? {
                    return Ok(());
                }
                channel.channel_id
            }
            DurableWrite::DeleteChannel { channel_id, .. }
                if self.channels.contains_key(channel_id) =>
            {
                *channel_id
            }
            _ => return Ok(()),
        };
        self.change(pending, channel_id, revision)?
            .control
            .history_authorization_generation = revision;
        Ok(())
    }

    fn policy_needs_control(
        &self,
        domain: &DomainState,
        channel: &agenc_relay_domain::DurableChannel,
    ) -> Result<bool, RuntimeError> {
        let old = domain.channel(channel.channel_id);
        let enabling = channel.history != HistoryPolicy::Off
            && old.is_none_or(|old| old.history_policy() != channel.history);
        if enabling && !self.enabled {
            return Err(RuntimeError::InvalidValue);
        }
        Ok(enabling
            || (self.channels.contains_key(&channel.channel_id) && policy_changed(domain, channel)))
    }

    fn prepare_message(
        &self,
        input: &CaptureInput<'_>,
        route: &agenc_relay_domain::MessageRoute,
    ) -> Result<Option<(HistoryMessageRecord, MemoryPermit)>, RuntimeError> {
        let batch = input.plan.message_batch().ok_or_else(corrupt)?;
        if !matches!(batch.kind(), MessageKind::Privmsg | MessageKind::Notice) {
            return Ok(None);
        }
        let ResolvedMessageTarget::Channel(channel_id) = route.target() else {
            return Ok(None);
        };
        let channel = input.domain.channel(channel_id).ok_or_else(corrupt)?;
        let Some(seconds) = retention_seconds(channel.history_policy()) else {
            return Ok(None);
        };
        validate_message_channel(input, channel)?;
        let permit = acquire(&self.budget, DECODE_WORKING_CHARGE)?;
        let sender = input.domain.session(batch.sender()).ok_or_else(corrupt)?;
        let received = route.accepted_at().get();
        if received == 0 {
            return Err(corrupt());
        }
        let expires = received
            .checked_add(u64::from(seconds) * 1_000)
            .ok_or(RuntimeError::Overflow)?;
        let message = HistoryMessageRecord {
            channel_id,
            channel_sequence: input.accepting_generation,
            message_id: route.message_id(),
            received_unix_milliseconds: received,
            expires_unix_milliseconds: expires,
            retention_seconds: seconds,
            channel_name: channel.name().clone(),
            sender: SourceView {
                user_id: batch.sender(),
                nickname: sender.nickname().clone(),
                public_cloak: sender.public_cloak(),
                account_label: sender
                    .account_id()
                    .and_then(|id| input.domain.account(id))
                    .and_then(|account| account.label())
                    .cloned(),
            },
            kind: batch.kind(),
            tags: input.intent.client_tags.clone(),
            body: batch.body().unwrap_or("").to_owned(),
        };
        Ok(Some((message, permit)))
    }

    fn admit_message(
        &self,
        pending: &mut HistoryMutation,
        message: HistoryMessageRecord,
        writes: &mut Vec<RecordWrite>,
        revision: u64,
    ) -> Result<(), RuntimeError> {
        let key = history_message_key(message.channel_id, message.channel_sequence)?;
        let plaintext = encode_row(
            HISTORY_MESSAGE_KIND,
            revision,
            Some(message.expires_unix_milliseconds.div_ceil(1_000)),
            message.encode()?,
        )?;
        let logical_bytes = logical_record_charge(
            key.as_bytes().len(),
            plaintext
                .len()
                .checked_add(MIN_SEALED_RECORD_BYTES)
                .ok_or(RuntimeError::Overflow)?,
        )?;
        let permit = acquire(&self.budget, MESSAGE_CHARGE)?;
        let change = self.change(pending, message.channel_id, message.channel_sequence)?;
        if message.channel_sequence <= change.control.high_water_sequence {
            return Err(corrupt());
        }
        change.control.high_water_sequence = message.channel_sequence;
        change.control.retained_message_count = change
            .control
            .retained_message_count
            .checked_add(1)
            .ok_or(RuntimeError::Overflow)?;
        change.control.retained_logical_bytes = change
            .control
            .retained_logical_bytes
            .checked_add(logical_bytes)
            .ok_or(RuntimeError::Overflow)?;
        if change.control.retained_message_count > self.maximum_messages / CHANNEL_SHARE
            || change.control.retained_logical_bytes > MAX_CHANNEL_BYTES
        {
            return Err(RuntimeError::LimitExceeded);
        }
        change.rows.push(HistoryRow {
            reference: row_reference(&message),
            logical_bytes,
            _permit: permit,
        });
        pending.added_rows = pending
            .added_rows
            .checked_add(1)
            .ok_or(RuntimeError::Overflow)?;
        pending.added_bytes = pending
            .added_bytes
            .checked_add(logical_bytes)
            .ok_or(RuntimeError::Overflow)?;
        writes.push(RecordWrite::put(TableId::History, key, plaintext)?);
        Ok(())
    }

    pub(super) fn change<'a>(
        &self,
        pending: &'a mut HistoryMutation,
        channel_id: ChannelInstanceId,
        revision: u64,
    ) -> Result<&'a mut ChannelChange, RuntimeError> {
        if !pending.changes.contains_key(&channel_id) {
            pending
                ._working
                .push(acquire(&self.budget, CONTROL_WORKING_CHARGE)?);
            let (control, new_control_permit) =
                self.control_for_change(pending, channel_id, revision)?;
            pending.changes.insert(
                channel_id,
                ChannelChange {
                    control,
                    new_control_permit,
                    rows: Vec::new(),
                    deleted: Vec::new(),
                    remove_control: false,
                },
            );
        }
        pending.changes.get_mut(&channel_id).ok_or_else(corrupt)
    }

    fn control_for_change(
        &self,
        pending: &HistoryMutation,
        channel_id: ChannelInstanceId,
        revision: u64,
    ) -> Result<(HistoryControlRecord, Option<MemoryPermit>), RuntimeError> {
        if let Some(channel) = self.channels.get(&channel_id) {
            return Ok((channel.control.clone(), None));
        }
        let added = pending
            .changes
            .values()
            .filter(|change| change.new_control_permit.is_some())
            .count();
        if self
            .channels
            .len()
            .checked_add(added)
            .ok_or(RuntimeError::Overflow)?
            >= MAX_CHANNELS
        {
            return Err(RuntimeError::LimitExceeded);
        }
        Ok((
            HistoryControlRecord::empty(channel_id, revision)?,
            Some(acquire(&self.budget, CHANNEL_CHARGE)?),
        ))
    }

    pub(crate) fn committed(&mut self, pending: HistoryMutation) -> Result<(), RuntimeError> {
        for (id, change) in pending.changes {
            self.commit_channel(id, change)?;
        }
        self.message_count = self
            .message_count
            .checked_sub(pending.removed_rows)
            .and_then(|count| count.checked_add(pending.added_rows))
            .ok_or(RuntimeError::Overflow)?;
        self.logical_bytes = self
            .logical_bytes
            .checked_sub(pending.removed_bytes)
            .and_then(|bytes| bytes.checked_add(pending.added_bytes))
            .ok_or(RuntimeError::Overflow)?;
        Ok(())
    }

    fn commit_channel(
        &mut self,
        id: ChannelInstanceId,
        change: ChannelChange,
    ) -> Result<(), RuntimeError> {
        if change.remove_control {
            let channel = self.channels.remove(&id).ok_or_else(corrupt)?;
            if !channel.rows.is_empty() {
                return Err(corrupt());
            }
            return Ok(());
        }
        let channel = match self.channels.entry(id) {
            Entry::Occupied(entry) => {
                let channel = entry.into_mut();
                channel.control = change.control;
                channel
            }
            Entry::Vacant(entry) => {
                let permit = change.new_control_permit.ok_or_else(corrupt)?;
                entry.insert(HistoryChannel::new(change.control, permit))
            }
        };
        channel.remove(&change.deleted)?;
        change
            .rows
            .into_iter()
            .try_for_each(|row| channel.insert(row))
    }
}

pub(super) fn encode_row(
    kind: u16,
    revision: u64,
    expiry: Option<u64>,
    body: Vec<u8>,
) -> Result<Vec<u8>, RuntimeError> {
    Ok(PersistentRecordValue::new(
        TableId::History,
        kind,
        revision,
        1,
        expiry,
        Vec::new(),
        body,
    )?
    .encode()?)
}

struct CaptureInput<'a> {
    domain: &'a DomainState,
    plan: &'a MutationPlan,
    intent: &'a MutationContext,
    accepting_generation: u64,
}

fn validate_message_channel(
    input: &CaptureInput<'_>,
    channel: &agenc_relay_domain::ChannelState,
) -> Result<(), RuntimeError> {
    if channel.visibility() != Visibility::Listed
        || channel.persistence_policy() != PersistencePolicy::Registered
        || input.domain.channel_is_quarantined(channel.channel_id())
    {
        return Err(RuntimeError::InvalidValue);
    }
    Ok(())
}

fn policy_changed(domain: &DomainState, channel: &agenc_relay_domain::DurableChannel) -> bool {
    domain.channel(channel.channel_id).is_some_and(|old| {
        old.history_policy() != channel.history
            || old.visibility() != channel.visibility
            || old.persistence_policy() != channel.persistence
            || domain.channel_is_quarantined(channel.channel_id) != channel.admin_quarantined
    })
}
