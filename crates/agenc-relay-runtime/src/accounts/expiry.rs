//! Deletes rows that are no longer needed: the logins of deleted accounts and used invitations.

use agenc_relay_storage::TableId;

use super::rows::{Effect, RowEnd, Rows};
use super::{AccountService, stage};
use crate::RuntimeError;
use crate::state_core::timers::{TimedId, TimerKind};
use crate::state_core::{StageRefused, StateCoreContext};

/// Rows of one batch.
const SWEPT_ROWS: usize = 256;
/// The time between two sweeps.
const SWEEP_MILLIS: u64 = 60 * 60 * 1_000;

impl AccountService {
    /// Starts the first sweep.
    pub(crate) fn startup(&mut self, context: &mut StateCoreContext) {
        self.is_sweep_due = true;
        self.sweep(context);
    }

    /// It is time for the next sweep.
    pub(crate) fn timer_fired(&mut self, context: &mut StateCoreContext) {
        self.is_sweep_due = true;
        self.sweep(context);
    }

    /// Deletes the rows whose time is over, if a sweep is due and storage is free. This has to be
    /// called after every batch. The sweep ends when no such row is left: one batch may not take
    /// all of them, and storage may refuse it.
    pub(crate) fn sweep(&mut self, context: &mut StateCoreContext) {
        if !self.is_sweep_due {
            return;
        }
        let Some(deleted) = context.tidy_up(|context| self.delete_expired(context)) else {
            return;
        };
        self.is_sweep_due = matches!(deleted, Ok(true));
        if !self.is_sweep_due
            && let Ok(next) = context.now().checked_add(SWEEP_MILLIS)
        {
            // The heap has room for one timer per kind of every owner.
            let _scheduled =
                context
                    .timers_mut()
                    .schedule(next, TimerKind::ExpiredRows, TimedId::Global);
        }
    }

    /// Hands the deletion of the next rows to storage. `false`: there are none.
    fn delete_expired(&mut self, context: &mut StateCoreContext) -> Result<bool, StageRefused> {
        let expired = self.expired_rows(context);
        if expired.is_empty() {
            return Ok(false);
        }
        let plan = context
            .domain()
            .plan_account_service_checkpoint()
            .map_err(StageRefused::Domain)?;
        let mut rows = Rows::default();
        self.put_expiry(&expired, &mut rows)
            .map_err(|error| StageRefused::Fanout(error.into()))?;
        rows.effects
            .extend(expired.into_iter().map(Effect::Expired));
        let accepted = stage(context, plan, rows.writes)?;
        self.staged(accepted, rows.effects, None);
        Ok(true)
    }

    /// The rows whose time is over. A clock that has just jumped says nothing about that.
    fn expired_rows(&self, context: &StateCoreContext) -> Vec<RowEnd> {
        match context.utc_now() {
            Ok(now) if context.drift().accepts_wall(context.now(), now) => self
                .ends
                .iter()
                .take_while(|row| row.second <= now.get())
                .take(SWEPT_ROWS)
                .cloned()
                .collect(),
            _ => Vec::new(),
        }
    }

    fn put_expiry(&self, expired: &[RowEnd], rows: &mut Rows) -> Result<(), RuntimeError> {
        let (logins, others): (Vec<_>, Vec<_>) = expired
            .iter()
            .partition(|row| row.table == TableId::LoginIndex);
        self.index
            .expire(logins.into_iter().map(|row| &row.key), rows)?;
        for row in others {
            rows.delete(row.table, row.key.clone())?;
        }
        Ok(())
    }
}
