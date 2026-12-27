//! Deletes messages whose time is over, and those that an operator has purged, some at a time.
//! Nobody can read them any more by then.

use agenc_relay_domain::{DomainState, HistoryPolicy};
use agenc_relay_storage::{
    TableId,
    history_records::{
        HISTORY_CONTROL_KIND, HistoryPurgeState, history_control_key, history_message_key,
    },
};
use agenc_relay_types::{ChannelInstanceId, UtcMillisecond};

use crate::RuntimeError;
use crate::conversations::Update;
use crate::state_core::durable::RecordWrite;
use crate::state_core::fanout::FanoutRequest;
use crate::state_core::staging::{DurableAdmission, Staging};
use crate::state_core::{StageRefused, StateCore, StateCoreContext};

use super::capture::encode_row;
use super::{HistoryMutation, HistoryState, corrupt};

/// How many messages one batch deletes.
const MAX_DELETIONS: usize = 1_000;
/// The memory that it takes to delete them.
const DELETE_WORKING_BYTES: u64 = 8_388_608;

impl HistoryState {
    /// An operator deletes the messages of a channel. From now on nobody can read them.
    pub(crate) fn prepare_purge(
        &self,
        channel_id: ChannelInstanceId,
        revision: u64,
        operation_id: [u8; 32],
        audit_intent_sequence: u64,
        generation: u64,
    ) -> Result<(Vec<RecordWrite>, HistoryMutation), RuntimeError> {
        if !self.coordinator || operation_id == [0; 32] {
            return Err(corrupt());
        }
        let mut pending = HistoryMutation::new();
        let change = self.change(&mut pending, channel_id, generation)?;
        if change.control.purge != HistoryPurgeState::Idle {
            return Err(RuntimeError::LimitExceeded);
        }
        change.control.history_authorization_generation = generation;
        change.control.purged_through = change.control.high_water_sequence;
        if change.control.retained_message_count != 0 {
            change.control.purge = HistoryPurgeState::Active {
                cutoff_sequence: change.control.high_water_sequence,
                last_scanned_sequence: 0,
                operation_id,
                audit_intent_sequence,
            };
        }
        let write = control_write(channel_id, revision, &change.control)?;
        Ok((vec![write], pending))
    }

    /// An operator closes or opens a channel. Whoever reads its history now has to ask again.
    pub(crate) fn prepare_admin_authority_change(
        &self,
        channel_id: ChannelInstanceId,
        revision: u64,
        generation: u64,
    ) -> Result<Option<(Vec<RecordWrite>, HistoryMutation)>, RuntimeError> {
        if !self.coordinator || !self.channels.contains_key(&channel_id) {
            return Ok(None);
        }
        let mut pending = HistoryMutation::new();
        let change = self.change(&mut pending, channel_id, generation)?;
        change.control.history_authorization_generation = generation;
        let write = control_write(channel_id, revision, &change.control)?;
        Ok(Some((vec![write], pending)))
    }

    /// Whether all messages are gone that an operator has purged.
    pub(crate) fn purge_complete(&self, channel_id: ChannelInstanceId) -> bool {
        self.channels
            .get(&channel_id)
            .is_none_or(|channel| channel.control.purge == HistoryPurgeState::Idle)
    }

    /// The next messages that have to go, or all that is left of a channel without messages.
    fn prepare_cleanup(
        &self,
        domain: &DomainState,
        now: u64,
        revision: u64,
    ) -> Result<Option<(Vec<RecordWrite>, HistoryMutation)>, RuntimeError> {
        if !self.coordinator {
            return Ok(None);
        }
        let selected = self
            .channels
            .iter()
            .find(|(id, channel)| self.needs_cleanup(domain, **id, channel, now));
        let Some((id, channel)) = selected else {
            return Ok(None);
        };
        let mut pending = HistoryMutation::new();
        pending
            ._working
            .push(self.budget.try_acquire(DELETE_WORKING_BYTES)?);
        let change = self.change(&mut pending, *id, revision)?;
        let mut writes = Vec::new();
        if channel.rows.is_empty() && channel.control.purge == HistoryPurgeState::Idle {
            change.remove_control = true;
            writes.push(RecordWrite::delete(
                TableId::History,
                history_control_key(*id)?,
            )?);
            return Ok(Some((writes, pending)));
        }
        let cutoff = match channel.control.purge {
            HistoryPurgeState::Idle => 0,
            HistoryPurgeState::Active {
                cutoff_sequence, ..
            } => cutoff_sequence,
        };
        let bytes = append_deletions(*id, channel, change, cutoff, now, &mut writes)?;
        let removed = u64::try_from(change.deleted.len()).map_err(|_| RuntimeError::Overflow)?;
        change.control.retained_message_count = change
            .control
            .retained_message_count
            .checked_sub(removed)
            .ok_or_else(corrupt)?;
        change.control.retained_logical_bytes = change
            .control
            .retained_logical_bytes
            .checked_sub(bytes)
            .ok_or_else(corrupt)?;
        advance_purge(channel, change, cutoff);
        writes.push(control_write(*id, revision, &change.control)?);
        pending.removed_rows = removed;
        pending.removed_bytes = bytes;
        Ok(Some((writes, pending)))
    }

    fn needs_cleanup(
        &self,
        domain: &DomainState,
        id: ChannelInstanceId,
        channel: &super::HistoryChannel,
        now: u64,
    ) -> bool {
        if channel.control.purge != HistoryPurgeState::Idle || channel.has_expired(now) {
            return true;
        }
        channel.rows.is_empty()
            && channel.available_results == 0
            && self.queries.load(std::sync::atomic::Ordering::Acquire) == 0
            && domain
                .channel(id)
                .is_none_or(|channel| channel.history_policy() == HistoryPolicy::Off)
    }
}

fn control_write(
    id: ChannelInstanceId,
    revision: u64,
    control: &agenc_relay_storage::history_records::HistoryControlRecord,
) -> Result<RecordWrite, RuntimeError> {
    RecordWrite::put(
        TableId::History,
        history_control_key(id)?,
        encode_row(HISTORY_CONTROL_KIND, revision, None, control.encode()?)?,
    )
}

impl HistoryState {
    /// Counts the stored answers that can still be asked for again and show rows of a channel.
    /// Its history stays while there is one.
    pub(crate) fn result_retained(
        &mut self,
        channel_id: ChannelInstanceId,
        add: bool,
    ) -> Result<(), RuntimeError> {
        let Some(channel) = self.channels.get_mut(&channel_id) else {
            return Ok(());
        };
        let updated = if add {
            channel.available_results.checked_add(1)
        } else {
            channel.available_results.checked_sub(1)
        };
        let Some(updated) = updated else {
            self.enabled = false;
            return Err(corrupt());
        };
        channel.available_results = updated;
        Ok(())
    }
}

impl StateCoreContext {
    pub(crate) fn history_result_retained(
        &mut self,
        channel_id: ChannelInstanceId,
        add: bool,
    ) -> Result<(), RuntimeError> {
        self.history
            .as_mut()
            .map_or(Ok(()), |history| history.result_retained(channel_id, add))
    }

    /// The time by which a message is too old. Nothing is as long as the clock may be wrong.
    fn expiry_now(&self) -> u64 {
        let wall = self.utc_milliseconds().ok();
        let wall = wall.filter(|wall| self.drift.accepts_wall(self.now(), wall.second()));
        wall.map_or(0, UtcMillisecond::get)
    }

    fn stage_history_cleanup(&mut self) -> Result<(), RuntimeError> {
        if self.quiescing {
            return Ok(());
        }
        let Some(history) = &self.history else {
            return Ok(());
        };
        let now = self.expiry_now();
        let plan = self
            .domain
            .plan_account_service_checkpoint()
            .map_err(|_| corrupt())?;
        let Some((writes, history)) =
            history.prepare_cleanup(&self.domain, now, plan.resulting_revision().get())?
        else {
            return Ok(());
        };
        self.stage_prepared(Staging {
            plan,
            request: FanoutRequest::empty(),
            origin: None,
            record_writes: writes,
            conversations: Update::default(),
            admission: DurableAdmission::Ordinary,
            projection: None,
            history: Some(history),
        })
        .map_err(|error| match error {
            StageRefused::Busy | StageRefused::Quiescing => RuntimeError::LimitExceeded,
            _ => corrupt(),
        })?;
        Ok(())
    }
}

impl StateCore {
    pub(in crate::state_core) fn maintain_history(&mut self) {
        self.complete_history_purge();
        if self.checkpoint_pending.is_some() {
            return;
        }
        // What cannot be deleted now is tried again a few seconds later. Nobody can read it anyway.
        let _is_staged = self
            .context
            .tidy_up(StateCoreContext::stage_history_cleanup);
    }
}

/// Notes how far a purge has come, and whether it is over.
fn advance_purge(
    channel: &super::HistoryChannel,
    change: &mut super::capture::ChannelChange,
    cutoff: u64,
) {
    if let HistoryPurgeState::Active {
        last_scanned_sequence,
        ..
    } = &mut change.control.purge
    {
        *last_scanned_sequence = change
            .deleted
            .iter()
            .copied()
            .filter(|sequence| *sequence <= cutoff)
            .max()
            .unwrap_or(*last_scanned_sequence);
        if channel
            .rows
            .range(..=cutoff)
            .all(|(sequence, _)| change.deleted.contains(sequence))
        {
            change.control.purge = HistoryPurgeState::Idle;
        }
    }
}

/// Adds the deletion of the next messages, and returns how many bytes they have.
fn append_deletions(
    id: ChannelInstanceId,
    channel: &super::HistoryChannel,
    change: &mut super::capture::ChannelChange,
    cutoff: u64,
    now: u64,
    writes: &mut Vec<RecordWrite>,
) -> Result<u64, RuntimeError> {
    let mut bytes = 0_u64;
    for (sequence, row) in channel
        .rows
        .iter()
        .filter(|(sequence, row)| {
            **sequence <= cutoff || row.reference.expires_unix_milliseconds <= now
        })
        .take(MAX_DELETIONS)
    {
        change.deleted.push(*sequence);
        bytes = bytes
            .checked_add(row.logical_bytes)
            .ok_or(RuntimeError::Overflow)?;
        writes.push(RecordWrite::delete(
            TableId::History,
            history_message_key(id, *sequence)?,
        )?);
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests;
