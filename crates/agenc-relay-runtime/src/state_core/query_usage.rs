//! The long answers that this relay keeps for the clients of its edges. They count for the same
//! limits as those that wait for its own clients.

use agenc_relay_types::UserId;

use super::session::SessionTable;
use crate::RuntimeError;
use crate::budget::{BackingReservationPort, MemoryPermit};
use crate::connection::ClientQueueSnapshot;
use crate::runtime_config::RuntimeResourceLimits;
use crate::sync::{Arc, Mutex, lock};

/// An answer that is kept.
#[derive(Clone, Copy)]
struct Record {
    id: u64,
    user: UserId,
    rows: u64,
    bytes: u64,
}

#[derive(Default)]
struct Records {
    entries: Vec<Record>,
    last_id: u64,
    /// The memory of the entries. Rust drops the fields in their order, so that is free before.
    capacity: Option<MemoryPermit>,
}

struct Shared {
    records: Mutex<Records>,
    _allocation: MemoryPermit,
}

/// All answers that are kept. It takes memory only when there is one for the first time.
#[derive(Default)]
pub(crate) struct QueryUsageLedger {
    shared: Mutex<Option<Arc<Shared>>>,
}

/// An answer counts until this is dropped.
pub(crate) struct QueryUsageLease {
    id: u64,
    shared: Arc<Shared>,
}

impl Drop for QueryUsageLease {
    fn drop(&mut self) {
        let mut records = lock(&self.shared.records);
        if let Some(position) = records.entries.iter().position(|entry| entry.id == self.id) {
            records.entries.remove(position);
        }
    }
}

impl QueryUsageLedger {
    /// The list, which is made when it is needed for the first time.
    fn owner(&self, backing: &BackingReservationPort) -> Result<Arc<Shared>, RuntimeError> {
        let mut shared = lock(&self.shared);
        if let Some(owner) = shared.as_ref() {
            return Ok(Arc::clone(owner));
        }
        let allocation = backing.reserve(size_of::<Shared>() + 2 * size_of::<usize>())?;
        let owner = Arc::new(Shared {
            records: Mutex::new(Records::default()),
            _allocation: allocation,
        });
        *shared = Some(Arc::clone(&owner));
        Ok(owner)
    }

    pub(super) fn global(&self, base: ClientQueueSnapshot) -> ClientQueueSnapshot {
        let owner = lock(&self.shared);
        let Some(owner) = owner.as_ref() else {
            return base;
        };
        lock(&owner.records).global(base)
    }

    pub(super) fn session(&self, user: UserId, base: ClientQueueSnapshot) -> ClientQueueSnapshot {
        let owner = lock(&self.shared);
        let Some(owner) = owner.as_ref() else {
            return base;
        };
        lock(&owner.records).session(user, base)
    }
}

impl Records {
    fn insert(
        &mut self,
        record: Record,
        backing: &BackingReservationPort,
    ) -> Result<(), RuntimeError> {
        if self.entries.len() == self.entries.capacity() {
            let capacity = self
                .entries
                .len()
                .checked_add(1)
                .ok_or(RuntimeError::Overflow)?;
            let capacity = capacity.checked_mul(2).ok_or(RuntimeError::Overflow)?;
            let bytes = capacity
                .checked_mul(size_of::<Record>())
                .ok_or(RuntimeError::Overflow)?;
            let permit = backing.reserve(bytes)?;
            let mut entries = Vec::new();
            entries
                .try_reserve_exact(capacity)
                .map_err(|_| RuntimeError::MemoryExhausted)?;
            entries.extend_from_slice(&self.entries);
            self.entries = entries;
            self.capacity = Some(permit);
        }
        self.entries.push(record);
        self.last_id = record.id;
        Ok(())
    }

    fn session(&self, user: UserId, base: ClientQueueSnapshot) -> ClientQueueSnapshot {
        self.entries
            .iter()
            .filter(|entry| entry.user == user)
            .fold(base, |usage, entry| {
                usage.with_queries(1, entry.rows, entry.bytes)
            })
    }

    fn global(&self, base: ClientQueueSnapshot) -> ClientQueueSnapshot {
        self.entries.iter().fold(base, |usage, entry| {
            usage.with_queries(1, entry.rows, entry.bytes)
        })
    }
}

/// Counts new answers for one user.
pub(crate) struct QueryReservationPort<'a> {
    sessions: &'a SessionTable,
    ledger: &'a QueryUsageLedger,
    user: UserId,
    limits: RuntimeResourceLimits,
    backing: BackingReservationPort,
}

impl<'a> QueryReservationPort<'a> {
    pub(super) fn new(
        sessions: &'a SessionTable,
        ledger: &'a QueryUsageLedger,
        user: UserId,
        limits: RuntimeResourceLimits,
        backing: BackingReservationPort,
    ) -> Self {
        Self {
            sessions,
            ledger,
            user,
            limits,
            backing,
        }
    }

    /// Counts an answer with so many rows and bytes, if the user and all users together may have one
    /// more.
    pub(crate) fn reserve_snapshot(
        &self,
        rows: usize,
        bytes: u64,
    ) -> Result<QueryUsageLease, RuntimeError> {
        let rows = u64::try_from(rows).map_err(|_| RuntimeError::Overflow)?;
        if rows == 0 {
            return Err(RuntimeError::InvalidValue);
        }
        let shared = self.ledger.owner(&self.backing)?;
        let mut records = lock(&shared.records);
        let global = records.global(self.sessions.permitted_queries());
        let session = records.session(self.user, self.sessions.base_query_usage(self.user));
        if !self.limits.admits_query(session, global, rows, bytes) {
            return Err(RuntimeError::LimitExceeded);
        }
        let id = records
            .last_id
            .checked_add(1)
            .ok_or(RuntimeError::Overflow)?;
        records.insert(
            Record {
                id,
                user: self.user,
                rows,
                bytes,
            },
            &self.backing,
        )?;
        drop(records);
        Ok(QueryUsageLease { id, shared })
    }
}

impl super::StateCoreContext {
    pub(crate) fn query_reservations(&self, user: UserId) -> QueryReservationPort<'_> {
        self.sessions
            .query_reservations(user, self.resource_limits, self.backing_reservations())
    }
}
