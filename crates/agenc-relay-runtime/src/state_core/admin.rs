//! What the administration asks of the state owner.

pub(super) mod changes;
mod figures;
mod purge;
pub(crate) mod show;

use std::collections::BTreeMap;

use agenc_relay_admin::{
    AdminAuditCheckpoint, AdminAuditEvent, AdminAuditPhase, AdminCommand, ShowTarget, StatsSelector,
};
use agenc_relay_conversations::identity::ConversationId;
use agenc_relay_types::{AccountId, ChannelInstanceId, ServerId, UserId, UtcSecond};
use tokio::sync::{mpsc, oneshot};

use self::show::Shown;
use crate::conversations::{CONVERSATION_FIGURES, Conversations};
use crate::observe::metrics::STATS_RATE_FIELDS;

/// Requests that wait for the state owner. The administration has one at a time.
const ADMIN_CORE_CAPACITY: usize = 1;

/// Why the state owner did not do what it was asked.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AdminCoreFailure {
    /// Other work has to end first.
    Busy,
    /// The target does not exist or does not allow this.
    InvalidTarget,
    /// Everything is as the command wants it already.
    NothingToDo,
    /// The relay is about to stop.
    Quiescing,
    /// This relay cannot tell.
    Unavailable,
    /// The database is not available, or the state owner is gone.
    StorageUnavailable,
}

pub(crate) type AdminCoreResult<T = ()> = Result<T, AdminCoreFailure>;

/// What the link to another relay does.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PeerLink {
    /// The two relays work together.
    Up,
    /// They do not.
    Down,
    /// An operator has locked the other relay out.
    Quarantined,
}

pub(crate) type PeerLinks = BTreeMap<ServerId, PeerLink>;

/// The change of the state that an audit event stands for. Both are stored together.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum AdminMutation {
    SuspendAccount {
        account_id: AccountId,
        expires_at: UtcSecond,
    },
    RestoreAccount(AccountId),
    QuarantineChannel(ChannelInstanceId),
    PurgeChannelHistory(ChannelInstanceId),
    /// Ends an encrypted channel.
    CloseChannel(ConversationId),
}

impl AdminMutation {
    /// The change that an event stands for. A suspension starts at the time of its event, so the
    /// log alone tells when it ends.
    pub(super) fn of(event: &AdminAuditEvent, conversations: &Conversations) -> Option<Self> {
        let tbs = event.tbs();
        if tbs.phase != AdminAuditPhase::CommittedMutation {
            return None;
        }
        match AdminCommand::parse_exact(&tbs.command.tbs.command).ok()? {
            AdminCommand::AccountSuspend {
                account, seconds, ..
            } => Some(Self::SuspendAccount {
                account_id: account,
                expires_at: UtcSecond::from_unix_seconds(
                    tbs.created_at.checked_add(seconds.get())?,
                ),
            }),
            AdminCommand::AccountRestore { account, .. } => Some(Self::RestoreAccount(account)),
            AdminCommand::ChannelQuarantine { channel, .. } => {
                Some(Self::QuarantineChannel(channel))
            }
            AdminCommand::ChannelHistoryPurge { channel, .. } => {
                Some(Self::PurgeChannelHistory(channel))
            }
            AdminCommand::ChannelClose { name, .. } => {
                let (id, _) = conversations.channel(name.canonical())?;
                Some(Self::CloseChannel(id))
            }
            _ => None,
        }
    }
}

/// The figures of `STATS`, in the order of [`StatsSelector::fields`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct AdminCoreSnapshot {
    runtime: [u64; 8],
    storage: [u64; 14],
    federation: [u64; 6],
    queues: [u64; 11],
    conversations: [u64; CONVERSATION_FIGURES],
    rates: [u64; STATS_RATE_FIELDS],
}

impl AdminCoreSnapshot {
    pub(crate) const fn new(runtime: [u64; 8], storage: [u64; 14], queues: [u64; 11]) -> Self {
        Self {
            runtime,
            storage,
            federation: [0; 6],
            queues,
            conversations: [0; CONVERSATION_FIGURES],
            rates: [0; STATS_RATE_FIELDS],
        }
    }

    pub(crate) const fn values(&self, selector: StatsSelector) -> &[u64] {
        match selector {
            StatsSelector::Runtime => &self.runtime,
            StatsSelector::Storage => &self.storage,
            StatsSelector::Federation => &self.federation,
            StatsSelector::Queues => &self.queues,
            StatsSelector::Conversations => &self.conversations,
            StatsSelector::Rates => &self.rates,
        }
    }

    #[cfg(test)]
    pub(crate) fn figure(
        &self,
        selector: StatsSelector,
        name: &str,
    ) -> crate::test_support::TestResult<u64> {
        let mut figures = selector.fields().iter().zip(self.values(selector));
        let figure = figures.find(|(shown, _)| **shown == name);
        Ok(*figure.ok_or("no such figure")?.1)
    }

    pub(crate) fn with_observed_runtime(
        mut self,
        runtime_prefix: [u64; 3],
        rates: [u64; STATS_RATE_FIELDS],
    ) -> Self {
        let [new_uptime, new_clients, new_tls] = runtime_prefix;
        let [uptime, clients, tls, ..] = &mut self.runtime;
        *uptime = new_uptime;
        *clients = new_clients;
        *tls = new_tls;
        self.rates = rates;
        self
    }

    pub(crate) fn with_federation(mut self, federation: [u64; 6]) -> Self {
        self.federation = federation;
        self
    }

    pub(crate) const fn with_conversations(
        mut self,
        conversations: [u64; CONVERSATION_FIGURES],
    ) -> Self {
        self.conversations = conversations;
        self
    }

    pub(crate) fn with_storage(mut self, storage: [u64; 14]) -> Self {
        self.storage = storage;
        self
    }
}

/// One request. The answer says when its effect is stored, if there is something to store.
pub(crate) enum AdminCoreRequest {
    /// Store an event that changes nothing else.
    CommitAudit {
        event: Box<AdminAuditEvent>,
        reply: oneshot::Sender<AdminCoreResult>,
    },
    /// Store an event together with the change that it stands for.
    CommitMutation {
        event: Box<AdminAuditEvent>,
        reply: oneshot::Sender<AdminCoreResult>,
    },
    /// Store a checkpoint and delete the events that it stands for.
    CommitRetention {
        checkpoint: Box<AdminAuditCheckpoint>,
        reply: oneshot::Sender<AdminCoreResult>,
    },
    Snapshot {
        reply: oneshot::Sender<AdminCoreResult<AdminCoreSnapshot>>,
    },
    Show {
        target: ShowTarget,
        reply: oneshot::Sender<AdminCoreResult<Shown>>,
    },
    /// End the session of a user. The answer does not wait for the end.
    Kill {
        user_id: UserId,
        reply: oneshot::Sender<AdminCoreResult>,
    },
    /// Lock a relay out, or let it in again.
    PeerQuarantine {
        server: ServerId,
        is_locked_out: bool,
        reply: oneshot::Sender<AdminCoreResult>,
    },
    Links {
        reply: oneshot::Sender<AdminCoreResult<PeerLinks>>,
    },
}

/// The administration's side of the channel.
///
/// Whoever drops a call before the answer does not know whether it had an effect. The relay finds
/// out from the audit log at its next start.
pub(crate) struct AdminCorePort {
    sender: mpsc::Sender<AdminCoreRequest>,
}

impl AdminCorePort {
    pub(crate) async fn commit_audit(&self, event: AdminAuditEvent) -> AdminCoreResult {
        let event = Box::new(event);
        self.ask(|reply| AdminCoreRequest::CommitAudit { event, reply })
            .await
    }

    pub(crate) async fn commit_mutation(&self, event: AdminAuditEvent) -> AdminCoreResult {
        let event = Box::new(event);
        self.ask(|reply| AdminCoreRequest::CommitMutation { event, reply })
            .await
    }

    pub(crate) async fn commit_retention(
        &self,
        checkpoint: AdminAuditCheckpoint,
    ) -> AdminCoreResult {
        let checkpoint = Box::new(checkpoint);
        self.ask(|reply| AdminCoreRequest::CommitRetention { checkpoint, reply })
            .await
    }

    pub(crate) async fn snapshot(&self) -> AdminCoreResult<AdminCoreSnapshot> {
        self.ask(|reply| AdminCoreRequest::Snapshot { reply }).await
    }

    /// What there is to tell about a user, an account or a channel.
    pub(crate) async fn show(&self, target: ShowTarget) -> AdminCoreResult<Shown> {
        self.ask(|reply| AdminCoreRequest::Show { target, reply })
            .await
    }

    /// Ends the session of one user.
    pub(crate) async fn kill(&self, user_id: UserId) -> AdminCoreResult {
        self.ask(|reply| AdminCoreRequest::Kill { user_id, reply })
            .await
    }

    /// Closes the link to a peer, and accepts none until the peer is let in again.
    pub(crate) async fn lock_out(&self, server: ServerId) -> AdminCoreResult {
        self.quarantine(server, true).await
    }

    /// Accepts a peer again that was locked out.
    pub(crate) async fn let_in(&self, server: ServerId) -> AdminCoreResult {
        self.quarantine(server, false).await
    }

    async fn quarantine(&self, server: ServerId, is_locked_out: bool) -> AdminCoreResult {
        self.ask(|reply| AdminCoreRequest::PeerQuarantine {
            server,
            is_locked_out,
            reply,
        })
        .await
    }

    /// What the links to the other relays do.
    pub(crate) async fn links(&self) -> AdminCoreResult<PeerLinks> {
        self.ask(|reply| AdminCoreRequest::Links { reply }).await
    }

    async fn ask<T>(
        &self,
        request: impl FnOnce(oneshot::Sender<AdminCoreResult<T>>) -> AdminCoreRequest,
    ) -> AdminCoreResult<T> {
        let (reply, answer) = oneshot::channel();
        self.sender
            .send(request(reply))
            .await
            .map_err(|_| AdminCoreFailure::StorageUnavailable)?;
        answer
            .await
            .unwrap_or(Err(AdminCoreFailure::StorageUnavailable))
    }

    /// Hands a request of somebody else on, for a test that stands between the administration and
    /// the state owner.
    #[cfg(test)]
    pub(crate) async fn pass_on(&self, request: AdminCoreRequest) -> AdminCoreResult {
        let sent = self.sender.send(request).await;
        sent.map_err(|_| AdminCoreFailure::StorageUnavailable)
    }
}

/// The state owner's side of the channel.
pub(crate) type AdminCoreInbox = mpsc::Receiver<AdminCoreRequest>;

pub(crate) fn admin_core_channel() -> (AdminCorePort, AdminCoreInbox) {
    let (sender, inbox) = mpsc::channel(ADMIN_CORE_CAPACITY);
    (AdminCorePort { sender }, inbox)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_statistic_has_as_many_figures_as_names() {
        let snapshot = AdminCoreSnapshot::new([1; 8], [2; 14], [3; 11])
            .with_federation([5; 6])
            .with_conversations([4; CONVERSATION_FIGURES])
            .with_observed_runtime([6; 3], [7; STATS_RATE_FIELDS])
            .with_storage([8; 14]);
        for (selector, first, last) in [
            (StatsSelector::Runtime, 6, 1),
            (StatsSelector::Storage, 8, 8),
            (StatsSelector::Federation, 5, 5),
            (StatsSelector::Queues, 3, 3),
            (StatsSelector::Conversations, 4, 4),
            (StatsSelector::Rates, 7, 7),
        ] {
            let values = snapshot.values(selector);
            assert_eq!(values.len(), selector.fields().len());
            assert_eq!(values.first(), Some(&first));
            assert_eq!(values.last(), Some(&last));
        }
    }
}
