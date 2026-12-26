//! What the administration changes. An event of the audit log and the change that it stands for are
//! stored with one batch, so the log never says anything that did not happen.

use agenc_relay_admin::{AdminAuditCheckpoint, AdminAuditEvent};
use agenc_relay_domain::{DomainError, PersistencePolicy};
use agenc_relay_storage::{CommitOutcome, CommitReceipt, StorageError};
use agenc_relay_types::{TransactionId, UserId};
use tokio::sync::oneshot;

use super::{AdminCoreFailure, AdminCoreRequest, AdminCoreResult, AdminMutation};
use crate::RuntimeError;
use crate::bridge::StorageCompletionMessage;
use crate::state_core::durable::{
    AdminMutationAfterImage, HeadCounters, IndexUpdate, ProjectedBatch,
    project_admin_audit_retention, project_admin_event,
};
use crate::state_core::history::HistoryMutation;
use crate::state_core::storing::next_transaction_id;
use crate::state_core::{CorruptionCause, IndeterminateCause, StateCore, StateCoreExit};

/// An administrative batch that is with storage.
pub(in crate::state_core) struct PendingAdminCommit {
    pub(in crate::state_core) transaction_id: TransactionId,
    pub(in crate::state_core) updates: Vec<IndexUpdate>,
    effect: AdminEffect,
}

/// What an administrative batch changes once it is stored, and who waits for it.
struct AdminEffect {
    mutation: Option<AdminMutation>,
    history: Option<HistoryMutation>,
    reply: oneshot::Sender<AdminCoreResult>,
}

impl AdminEffect {
    /// Nothing but the log changes.
    const fn none(reply: oneshot::Sender<AdminCoreResult>) -> Self {
        Self {
            mutation: None,
            history: None,
            reply,
        }
    }

    fn refuse(self, failure: AdminCoreFailure) {
        let _told = self.reply.send(Err(failure));
    }
}

impl StateCore {
    /// Does what the administration asks. `waiting` is how much input waits meanwhile.
    pub(in crate::state_core) fn step_admin_request(
        &mut self,
        request: AdminCoreRequest,
        waiting: usize,
    ) -> Option<StateCoreExit> {
        match request {
            AdminCoreRequest::CommitAudit { event, reply } => {
                return self.store_admin_event(&event, None, reply);
            }
            AdminCoreRequest::CommitMutation { event, reply } => {
                match self.prepare_admin_mutation(&event) {
                    Ok(change) => return self.store_admin_event(&event, Some(change), reply),
                    Err(failure) => {
                        let _told = reply.send(Err(failure));
                    }
                }
            }
            AdminCoreRequest::CommitRetention { checkpoint, reply } => {
                return self.store_audit_checkpoint(&checkpoint, reply);
            }
            AdminCoreRequest::Snapshot { reply } => {
                let _told = reply.send(Ok(self.admin_snapshot(waiting)));
            }
            AdminCoreRequest::Show { target, reply } => {
                let _told = reply.send(self.admin_show(&target));
            }
            AdminCoreRequest::Kill { user_id, reply } => {
                let _told = reply.send(self.admin_kill(user_id));
            }
            AdminCoreRequest::PeerQuarantine { reply, .. } if self.context.quiescing => {
                let _told = reply.send(Err(AdminCoreFailure::Quiescing));
            }
            AdminCoreRequest::PeerQuarantine {
                server,
                is_locked_out,
                reply,
            } => {
                let context = &mut self.context;
                self.router
                    .set_quarantine(context, server, is_locked_out, reply);
            }
            AdminCoreRequest::Links { reply } => {
                let _told = reply.send(Ok(self.router.peer_links()));
            }
        }
        None
    }

    /// Stores an event of the audit log with the change that it stands for.
    fn store_admin_event(
        &mut self,
        event: &AdminAuditEvent,
        change: Option<(AdminMutation, AdminMutationAfterImage)>,
        reply: oneshot::Sender<AdminCoreResult>,
    ) -> Option<StateCoreExit> {
        let (mutation, after_image) = change.unzip();
        let prepared = self
            .require_free_storage()
            .and_then(|()| self.prepare_admin_history(mutation, event));
        let (history_writes, history) = match prepared {
            Ok(prepared) => prepared,
            Err(failure) => {
                let _told = reply.send(Err(failure));
                return None;
            }
        };
        let effect = AdminEffect {
            mutation,
            history,
            reply,
        };
        let changed = after_image
            .as_ref()
            .map(|after_image| (after_image, history_writes.as_slice()));
        self.submit_admin_batch(effect, |context, transaction_id| {
            project_admin_event(
                transaction_id,
                event,
                changed,
                &context.index,
                &context.keys,
                context.head,
                context.ceilings,
            )
        })
    }

    /// Replaces old events of the audit log with a checkpoint.
    fn store_audit_checkpoint(
        &mut self,
        checkpoint: &AdminAuditCheckpoint,
        reply: oneshot::Sender<AdminCoreResult>,
    ) -> Option<StateCoreExit> {
        // A clock that has just jumped does not say which events are old.
        let is_clock_trusted = self
            .context
            .utc_now()
            .is_ok_and(|now| self.context.drift().accepts_wall(self.context.now(), now));
        let is_possible = if is_clock_trusted {
            self.require_free_storage()
        } else {
            Err(AdminCoreFailure::Unavailable)
        };
        if let Err(failure) = is_possible {
            let _told = reply.send(Err(failure));
            return None;
        }
        self.submit_admin_batch(AdminEffect::none(reply), |context, transaction_id| {
            project_admin_audit_retention(
                transaction_id,
                checkpoint,
                &context.index,
                &context.keys,
                context.head,
                context.ceilings,
            )
        })
    }

    /// An administrative batch goes to storage at once, so nothing else may be there or wait for
    /// it.
    fn require_free_storage(&self) -> AdminCoreResult {
        if self.context.quiescing {
            Err(AdminCoreFailure::Quiescing)
        } else if self.storage_is_busy() {
            Err(AdminCoreFailure::Busy)
        } else {
            Ok(())
        }
    }

    /// Hands a batch to storage. Whoever waits for it hears of its end, or now that storage
    /// refuses it.
    fn submit_admin_batch(
        &mut self,
        effect: AdminEffect,
        project: impl FnOnce(
            &super::super::StateCoreContext,
            TransactionId,
        ) -> Result<ProjectedBatch, RuntimeError>,
    ) -> Option<StateCoreExit> {
        let projected = next_transaction_id(self.context.entropy.as_mut())
            .and_then(|transaction_id| project(&self.context, transaction_id));
        let refusal = match projected {
            Ok(ProjectedBatch { batch, updates }) => match self.context.bridge.submit(batch) {
                Ok(transaction_id) => {
                    self.context.admin_commit = Some(PendingAdminCommit {
                        transaction_id,
                        updates,
                        effect,
                    });
                    return None;
                }
                Err(error) => error,
            },
            Err(RuntimeError::Storage(
                error @ (StorageError::LimitExceeded | StorageError::StaleState),
            )) => error,
            Err(_) => return Some(StateCoreExit::Corrupt(CorruptionCause::ProjectionFailed)),
        };
        self.context.change_refused(refusal);
        effect.refuse(AdminCoreFailure::StorageUnavailable);
        None
    }

    /// Storage has answered an administrative batch.
    pub(in crate::state_core) fn finish_admin_commit(
        &mut self,
        pending: PendingAdminCommit,
        message: StorageCompletionMessage,
    ) -> Option<StateCoreExit> {
        if pending.transaction_id != message.transaction_id {
            let cause = IndeterminateCause::TransactionMismatch;
            return Some(StateCoreExit::Indeterminate(cause));
        }
        match message.outcome {
            CommitOutcome::Committed(receipt) => self.apply_admin_commit(pending, receipt).err(),
            CommitOutcome::Rejected(error) => {
                self.context.change_refused(error);
                pending.effect.refuse(AdminCoreFailure::StorageUnavailable);
                None
            }
            CommitOutcome::Indeterminate => Some(StateCoreExit::Indeterminate(
                IndeterminateCause::StorageIndeterminate,
            )),
        }
    }

    fn apply_admin_commit(
        &mut self,
        pending: PendingAdminCommit,
        receipt: CommitReceipt,
    ) -> Result<(), StateCoreExit> {
        if receipt.transaction_id != pending.transaction_id {
            return Err(StateCoreExit::Indeterminate(
                IndeterminateCause::TransactionMismatch,
            ));
        }
        let AdminEffect {
            mutation,
            history,
            reply,
        } = pending.effect;
        self.context
            .head_stored(HeadCounters::from_receipt(&receipt));
        self.context.index.commit(receipt.records, pending.updates);
        let corrupt = StateCoreExit::Corrupt(CorruptionCause::ApplyFailed);
        if let Some(mutation) = mutation {
            self.apply_admin_mutation(mutation).map_err(|_| corrupt)?;
        }
        if let Some(change) = history {
            let history = self.context.history.as_mut().ok_or(corrupt)?;
            history.committed(change).map_err(|_| corrupt)?;
        }
        if let Some(AdminMutation::PurgeChannelHistory(channel)) = mutation {
            self.history_purge = Some((channel, reply));
        } else {
            let _told = reply.send(Ok(()));
        }
        Ok(())
    }

    /// An edge has neither accounts nor channels that an operator could change.
    pub(in crate::state_core) fn require_accounts(&self) -> AdminCoreResult {
        match self.router.edge_replica() {
            Some(_) => Err(AdminCoreFailure::Unavailable),
            None => Ok(()),
        }
    }

    /// The change that an event stands for, with the row that it leaves behind.
    fn prepare_admin_mutation(
        &self,
        event: &AdminAuditEvent,
    ) -> AdminCoreResult<(AdminMutation, AdminMutationAfterImage)> {
        if self.context.quiescing {
            return Err(AdminCoreFailure::Quiescing);
        }
        self.require_accounts()?;
        let mutation = AdminMutation::of(event, &self.context.conversations);
        let mutation = mutation.ok_or(AdminCoreFailure::InvalidTarget)?;
        self.validate_admin_mutation(mutation)?;
        Ok((mutation, self.prepare_admin_after_image(mutation)?))
    }

    pub(in crate::state_core) fn validate_admin_mutation(
        &self,
        mutation: AdminMutation,
    ) -> AdminCoreResult {
        let domain = &self.context.domain;
        let is_possible = match mutation {
            AdminMutation::SuspendAccount {
                account_id,
                expires_at,
            } => {
                let now = self.context.utc_now();
                let now = now.map_err(|_| AdminCoreFailure::StorageUnavailable)?;
                domain.account(account_id).is_some() && now < expires_at
            }
            AdminMutation::RestoreAccount(account_id) => {
                domain.account_has_admin_suspension(account_id)
            }
            AdminMutation::QuarantineChannel(channel_id) => {
                let is_registered = domain.channel(channel_id).is_some_and(|channel| {
                    channel.persistence_policy() == PersistencePolicy::Registered
                });
                is_registered && !domain.channel_is_quarantined(channel_id)
            }
            AdminMutation::PurgeChannelHistory(channel_id) => {
                return self.validate_history_purge(channel_id);
            }
            AdminMutation::CloseChannel(_) => true,
        };
        if is_possible {
            Ok(())
        } else {
            Err(AdminCoreFailure::InvalidTarget)
        }
    }

    pub(in crate::state_core) fn prepare_admin_after_image(
        &self,
        mutation: AdminMutation,
    ) -> AdminCoreResult<AdminMutationAfterImage> {
        let domain = &self.context.domain;
        let suspended_until = |account_id, expires_at| {
            let mut account = domain
                .durable_account(account_id)
                .ok_or(AdminCoreFailure::InvalidTarget)?;
            account.admin_suspension_expires_at = expires_at;
            account.revision = domain
                .revision()
                .checked_add(1)
                .map_err(|_| AdminCoreFailure::StorageUnavailable)?;
            Ok(AdminMutationAfterImage::Account(account))
        };
        match mutation {
            AdminMutation::SuspendAccount {
                account_id,
                expires_at,
            } => suspended_until(account_id, Some(expires_at)),
            AdminMutation::RestoreAccount(account_id) => suspended_until(account_id, None),
            AdminMutation::QuarantineChannel(channel_id) => {
                let mut channel = domain
                    .durable_channel(channel_id)
                    .ok_or(AdminCoreFailure::InvalidTarget)?;
                channel.admin_quarantined = true;
                Ok(AdminMutationAfterImage::Channel(channel))
            }
            AdminMutation::PurgeChannelHistory(_) => Ok(AdminMutationAfterImage::OnlyHistory),
            AdminMutation::CloseChannel(id) => Ok(AdminMutationAfterImage::NoConversation(id)),
        }
    }

    pub(in crate::state_core) fn apply_admin_mutation(
        &mut self,
        mutation: AdminMutation,
    ) -> Result<(), DomainError> {
        let domain = &mut self.context.domain;
        match mutation {
            AdminMutation::SuspendAccount {
                account_id,
                expires_at,
            } => {
                let users = domain.users_for_account(account_id);
                domain.admin_suspend_account(account_id, expires_at)?;
                for user_id in users {
                    self.end_user(user_id);
                }
            }
            AdminMutation::RestoreAccount(account_id) => {
                domain.admin_restore_account(account_id)?;
            }
            AdminMutation::QuarantineChannel(channel_id) => {
                domain.admin_quarantine_channel(channel_id)?;
            }
            AdminMutation::PurgeChannelHistory(_) => {
                domain.admin_purge_history()?;
            }
            AdminMutation::CloseChannel(id) => {
                let closed = self.context.conversations.close(id);
                closed.map_err(|_| DomainError::InvariantViolation)?;
            }
        }
        Ok(())
    }

    pub(in crate::state_core) fn admin_kill(&mut self, user_id: UserId) -> AdminCoreResult {
        if self.context.quiescing {
            return Err(AdminCoreFailure::Quiescing);
        }
        if self.end_user(user_id) {
            Ok(())
        } else {
            Err(AdminCoreFailure::InvalidTarget)
        }
    }

    /// Ends the session of a user, wherever the user is connected. `false` if there is none.
    fn end_user(&mut self, user: UserId) -> bool {
        self.context.end_user(user) || self.router.end_user_of_edge(&mut self.context, user)
    }
}
