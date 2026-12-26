//! `CHANNEL HISTORY PURGE`: the operator hears of it when the last message is gone.

use agenc_relay_admin::AdminAuditEvent;
use agenc_relay_types::ChannelInstanceId;

use super::{AdminCoreFailure, AdminCoreResult, AdminMutation};
use crate::state_core::StateCore;
use crate::state_core::durable::RecordWrite;
use crate::state_core::history::HistoryMutation;

impl StateCore {
    pub(super) fn validate_history_purge(&self, channel_id: ChannelInstanceId) -> AdminCoreResult {
        if self.history_purge.is_some() {
            return Err(AdminCoreFailure::Busy);
        }
        if self.context.domain.channel(channel_id).is_none() || self.context.history.is_none() {
            return Err(AdminCoreFailure::InvalidTarget);
        }
        Ok(())
    }

    /// What a change means for the history of its channel.
    pub(super) fn prepare_admin_history(
        &self,
        mutation: Option<AdminMutation>,
        event: &AdminAuditEvent,
    ) -> AdminCoreResult<(Vec<RecordWrite>, Option<HistoryMutation>)> {
        let Some(history) = &self.context.history else {
            return Ok((Vec::new(), None));
        };
        let revision = self
            .context
            .domain
            .revision()
            .checked_add(1)
            .map_err(|_| AdminCoreFailure::StorageUnavailable)?
            .get();
        let generation = self
            .context
            .head
            .state_generation
            .checked_add(1)
            .ok_or(AdminCoreFailure::StorageUnavailable)?;
        let prepared = match mutation {
            Some(AdminMutation::PurgeChannelHistory(id)) => Some(
                history
                    .prepare_purge(
                        id,
                        revision,
                        event.hash(),
                        event.tbs().audit_sequence,
                        generation,
                    )
                    .map_err(|_| AdminCoreFailure::Busy)?,
            ),
            Some(AdminMutation::QuarantineChannel(id)) => history
                .prepare_admin_authority_change(id, revision, generation)
                .map_err(|_| AdminCoreFailure::StorageUnavailable)?,
            _ => None,
        };
        Ok(prepared.map_or_else(
            || (Vec::new(), None),
            |(writes, mutation)| (writes, Some(mutation)),
        ))
    }

    /// Tells the operator who waits for a purge that it is done.
    pub(in crate::state_core) fn complete_history_purge(&mut self) {
        let history = self.context.history.as_ref();
        let is_done = |channel| history.is_some_and(|history| history.purge_complete(channel));
        if let Some((_, reply)) = self.history_purge.take_if(|(channel, _)| is_done(*channel)) {
            let _told = reply.send(Ok(()));
        }
    }
}
