//! The figures of `STATS`.

use agenc_relay_types::UserId;

use super::AdminCoreSnapshot;
use crate::bridge::storage::STORAGE_HANDOFF_CAPACITY;
use crate::state_core::StateCore;

impl StateCore {
    /// `waiting` is how much input waits.
    pub(in crate::state_core) fn admin_snapshot(&self, waiting: usize) -> AdminCoreSnapshot {
        let head = self.context.head;
        let client_queues = self.context.sessions.queue_snapshot();
        let [link_bytes, link_capacity] = self.router.link_queue_bytes();
        let snapshot = AdminCoreSnapshot::new(
            [
                self.context.now().get() / 1_000,
                usize_u64(self.context.sessions.len()),
                0,
                usize_u64(self.context.sessions.registered_len()),
                usize_u64(self.logged_in_sessions()),
                usize_u64(self.context.domain.channel_count()),
                self.context.budget.charged(),
                self.context.budget.capacity(),
            ],
            [
                head.logical_database_bytes,
                head.bulk_database_bytes,
                0,
                self.context.ceilings.database_max_bytes,
                head.backup_stream_bytes,
                self.context.ceilings.backup_max_bytes,
                head.state_generation,
                0,
                head.storage_commit_sequence,
                0,
                0,
                0,
                0,
                0,
            ],
            [
                usize_u64(waiting),
                client_queues.queued_bytes(),
                client_queues.capacity_bytes(),
                link_bytes,
                link_capacity,
                usize_u64(self.context.crypto.in_flight()),
                usize_u64(self.context.crypto.capacity()),
                usize_u64(self.context.bridge.jobs()),
                usize_u64(STORAGE_HANDOFF_CAPACITY),
                client_queues.query_snapshots(),
                client_queues.query_rows(),
            ],
        );
        let snapshot = snapshot.with_conversations(self.router.conversation_stats(&self.context));
        match self.router.federation_stats() {
            Some(values) => snapshot.with_federation(values),
            None => snapshot,
        }
    }

    /// The clients of this relay that are logged in. An edge has their accounts from its
    /// coordinator.
    fn logged_in_sessions(&self) -> usize {
        let edge = self.router.edge_replica();
        let is_logged_in = |user: &UserId| match edge {
            Some(replica) => replica
                .session(*user)
                .is_some_and(|session| session.account.is_some()),
            None => self
                .context
                .domain
                .session(*user)
                .is_some_and(|session| session.account_id().is_some()),
        };
        self.context.sessions.users().filter(is_logged_in).count()
    }
}

fn usize_u64(value: usize) -> u64 {
    u64::try_from(value).unwrap_or(u64::MAX)
}
