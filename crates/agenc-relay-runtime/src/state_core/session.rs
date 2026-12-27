//! The connections of the clients of this relay, and the session that each of them has once it is
//! registered. What stands here is known to no other relay. The address of a client is not here,
//! only its network.

use std::collections::BTreeMap;

use agenc_relay_client_wire::CapabilityState;
use agenc_relay_types::{SessionId, UserId};

use crate::RuntimeError;
use crate::admission::{BucketKey, EvictionCandidate};
use crate::connection::sink::{ClientQueueSnapshot, ClientSink, ConnectionGeneration, QueryTotals};
use crate::purpose::ListenerPurpose;
use crate::state_core::inbox::{PhysicalCloseNotice, SourceAddressKey};
use crate::sync::Arc;

/// The most sessions that one batch ends. It writes a channel once for all of them. If their
/// channels are too large for one batch, half as many are tried.
pub(crate) const MAX_ENDED: usize = 128;

/// The session of a connection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BoundSession {
    /// Its number.
    pub session_id: SessionId,
    /// The user that others see.
    pub user_id: UserId,
}

/// What is known about a connection.
pub struct ConnectionEntry {
    sink: Arc<dyn ClientSink>,
    purpose: ListenerPurpose,
    source: SourceAddressKey,
    session: Option<BoundSession>,
    capabilities: Option<CapabilityState>,
    /// The rows and bytes of a long answer that is being written.
    active_query: Option<(u64, u64)>,
    /// Nobody reads what is said to this client any more.
    sink_gone: bool,
    /// The relay has ended the connection, so what the client sent and
    /// nobody has read yet does not count.
    closed_here: bool,
    /// How many lines of the client have arrived here.
    last_line_sequence: u64,
    /// The end of the connection, while lines that the client sent before are still on their way.
    pending_physical_close: Option<PhysicalCloseNotice>,
}

/// What to do with a line that has arrived.
pub(crate) struct LineAcceptance {
    /// Whether it counts.
    pub(crate) route: bool,
    /// The end of the connection, if this was the last line.
    pub(crate) completed_close: Option<PhysicalCloseNotice>,
}

impl ConnectionEntry {
    /// The queue of what is sent to the client.
    #[must_use]
    pub fn sink(&self) -> &Arc<dyn ClientSink> {
        &self.sink
    }

    /// What the listener that has accepted it is for.
    #[must_use]
    pub const fn purpose(&self) -> ListenerPurpose {
        self.purpose
    }

    /// The bucket that this connection shares with all others from the same place.
    pub(crate) const fn source_bucket(&self) -> BucketKey {
        match self.purpose {
            ListenerPurpose::ClientOnion => BucketKey::OnionListener,
            _ => BucketKey::Prefix(self.source),
        }
    }

    /// The session, if the client is registered.
    #[must_use]
    pub const fn session(&self) -> Option<BoundSession> {
        self.session
    }

    /// The capabilities that a registered client has enabled.
    #[must_use]
    pub const fn capabilities(&self) -> Option<&CapabilityState> {
        self.capabilities.as_ref()
    }

    /// Whether nobody reads what is said to this client any more.
    #[must_use]
    pub const fn sink_gone(&self) -> bool {
        self.sink_gone
    }
}

/// All connections and their sessions.
#[derive(Default)]
pub struct SessionTable {
    connections: BTreeMap<ConnectionGeneration, ConnectionEntry>,
    users: BTreeMap<UserId, ConnectionGeneration>,
    query_usage: super::query_usage::QueryUsageLedger,
    query_totals: Arc<QueryTotals>,
}

impl SessionTable {
    /// Adds a connection. Its number must be new.
    pub fn open(
        &mut self,
        generation: ConnectionGeneration,
        purpose: ListenerPurpose,
        source: SourceAddressKey,
        sink: Arc<dyn ClientSink>,
    ) -> Result<(), RuntimeError> {
        if generation != sink.generation()
            || source != source.prefix_key()
            || self.connections.contains_key(&generation)
        {
            return Err(RuntimeError::InvalidValue);
        }
        self.connections.insert(
            generation,
            ConnectionEntry {
                sink,
                purpose,
                source,
                session: None,
                capabilities: None,
                active_query: None,
                sink_gone: false,
                closed_here: false,
                last_line_sequence: 0,
                pending_physical_close: None,
            },
        );
        Ok(())
    }

    /// Notes that a connection has ended. Returns the notice if all that the client sent before has
    /// arrived here. An error means that the notice does not fit the connection.
    pub(crate) fn begin_physical_close(
        &mut self,
        notice: PhysicalCloseNotice,
    ) -> Result<Option<PhysicalCloseNotice>, PhysicalCloseNotice> {
        let Some(entry) = self.connections.get_mut(&notice.generation) else {
            return Err(notice);
        };
        if entry.pending_physical_close.is_some()
            || notice.final_line_sequence < entry.last_line_sequence
        {
            return Err(notice);
        }
        entry.sink_gone = true;
        if notice.final_line_sequence == entry.last_line_sequence {
            return Ok(Some(notice));
        }
        entry.pending_physical_close = Some(notice);
        Ok(None)
    }

    /// Counts a line that has arrived. An error means that one was lost on the way.
    pub(crate) fn accept_line(
        &mut self,
        generation: ConnectionGeneration,
        sequence: u64,
    ) -> Result<Option<LineAcceptance>, RuntimeError> {
        let Some(entry) = self.connections.get_mut(&generation) else {
            return Ok(None);
        };
        let expected = entry
            .last_line_sequence
            .checked_add(1)
            .ok_or(RuntimeError::InvalidValue)?;
        if sequence != expected {
            return Err(RuntimeError::InvalidValue);
        }
        entry.last_line_sequence = sequence;
        let completed_close = entry
            .pending_physical_close
            .take_if(|notice| sequence == notice.final_line_sequence);
        Ok(Some(LineAcceptance {
            route: !entry.closed_here,
            completed_close,
        }))
    }

    /// Whether a connection has ended while its last lines are still being
    /// carried out.
    pub(crate) fn has_left(&self, generation: ConnectionGeneration) -> bool {
        self.connections
            .get(&generation)
            .is_some_and(ConnectionEntry::sink_gone)
    }

    /// Whether the lines of a client count. They do after it has left as
    /// well, but not after the relay has ended the connection.
    pub(crate) fn hears(&self, generation: ConnectionGeneration) -> bool {
        self.connections
            .get(&generation)
            .is_some_and(|entry| !entry.closed_here)
    }

    /// Gives a connection its session.
    pub fn bind_session(
        &mut self,
        generation: ConnectionGeneration,
        session: BoundSession,
        capabilities: CapabilityState,
    ) -> Result<(), RuntimeError> {
        let entry = self
            .connections
            .get_mut(&generation)
            .ok_or(RuntimeError::InvalidValue)?;
        if entry.session.is_some()
            || entry.capabilities.is_some()
            || self.users.contains_key(&session.user_id)
        {
            return Err(RuntimeError::InvalidValue);
        }
        entry.session = Some(session);
        entry.capabilities = Some(capabilities);
        self.users.insert(session.user_id, generation);
        Ok(())
    }

    /// Takes over what the client of a session has enabled by now.
    pub(crate) fn refresh_capabilities(
        &mut self,
        generation: ConnectionGeneration,
        session: BoundSession,
        capabilities: &CapabilityState,
    ) -> Result<(), RuntimeError> {
        let entry = self
            .connections
            .get_mut(&generation)
            .ok_or(RuntimeError::InvalidValue)?;
        if entry.session != Some(session) || self.users.get(&session.user_id) != Some(&generation) {
            return Err(RuntimeError::InvalidValue);
        }
        if entry.capabilities.as_ref() != Some(capabilities) {
            entry.capabilities = Some(capabilities.clone());
        }
        Ok(())
    }

    /// Takes the session from a connection again, because it could not be stored.
    pub fn unbind_session(
        &mut self,
        generation: ConnectionGeneration,
        session: BoundSession,
    ) -> Result<(), RuntimeError> {
        let entry = self
            .connections
            .get_mut(&generation)
            .ok_or(RuntimeError::InvalidValue)?;
        if entry.session != Some(session) || self.users.get(&session.user_id) != Some(&generation) {
            return Err(RuntimeError::InvalidValue);
        }
        entry.session = None;
        entry.capabilities = None;
        self.users.remove(&session.user_id);
        Ok(())
    }

    /// Whether lines wait that the client has sent and the state owner has not taken yet, or that
    /// are for the client and have not been sent yet.
    pub(crate) fn has_waiting_lines(&self, generation: ConnectionGeneration) -> bool {
        self.connections.get(&generation).is_some_and(|entry| {
            entry.last_line_sequence < entry.sink.accepted_lines()
                || entry.sink.queue_snapshot().queued_bytes() > 0
        })
    }

    /// Notes that the relay has ended the connection. It stays here until the client is gone.
    pub fn mark_sink_gone(&mut self, generation: ConnectionGeneration) -> bool {
        match self.connections.get_mut(&generation) {
            Some(entry) => {
                entry.sink_gone = true;
                entry.closed_here = true;
                true
            }
            None => false,
        }
    }

    /// Removes a connection and its session.
    pub fn close(&mut self, generation: ConnectionGeneration) -> Option<ConnectionEntry> {
        let entry = self.connections.remove(&generation)?;
        if let Some(session) = entry.session
            && self.users.get(&session.user_id) == Some(&generation)
        {
            self.users.remove(&session.user_id);
        }
        Some(entry)
    }

    /// The connection with this number.
    #[must_use]
    pub fn connection(&self, generation: ConnectionGeneration) -> Option<&ConnectionEntry> {
        self.connections.get(&generation)
    }

    /// Where to send something to a user. `None` if nobody would read it.
    #[must_use]
    pub fn sink_for_user(
        &self,
        user_id: UserId,
    ) -> Option<(ConnectionGeneration, Arc<dyn ClientSink>)> {
        let generation = *self.users.get(&user_id)?;
        self.sink_for_generation(generation)
            .map(|sink| (generation, sink))
    }

    /// Where to send something to a client. `None` if nobody would read it.
    #[must_use]
    pub fn sink_for_generation(
        &self,
        generation: ConnectionGeneration,
    ) -> Option<Arc<dyn ClientSink>> {
        let entry = self.connections.get(&generation)?;
        if entry.sink_gone {
            return None;
        }
        Some(Arc::clone(&entry.sink))
    }

    /// The connection of a user.
    #[must_use]
    pub fn generation_for_user(&self, user_id: UserId) -> Option<ConnectionGeneration> {
        self.users.get(&user_id).copied()
    }

    /// The capabilities that the client of a user has enabled.
    #[must_use]
    pub fn capabilities_for_user(&self, user_id: UserId) -> Option<&CapabilityState> {
        let generation = self.users.get(&user_id)?;
        self.connections.get(generation)?.capabilities()
    }

    /// How many connections there are.
    #[must_use]
    pub fn len(&self) -> usize {
        self.connections.len()
    }

    /// Whether there is no connection.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.connections.is_empty()
    }

    /// How many sessions there are.
    #[must_use]
    pub fn registered_len(&self) -> usize {
        self.users.len()
    }

    /// The users of all registered sessions.
    pub(crate) fn users(&self) -> impl Iterator<Item = UserId> + '_ {
        self.users.keys().copied()
    }

    /// All connections, the oldest first.
    pub fn generations(&self) -> impl Iterator<Item = ConnectionGeneration> + '_ {
        self.connections.keys().copied()
    }

    /// The connections that could be closed to free memory, with what they hold: the lines that wait
    /// for the client, and the objects of the encrypted chats.
    #[must_use]
    pub fn eviction_candidates(&self) -> Vec<EvictionCandidate> {
        self.connections
            .iter()
            .filter(|(_, entry)| !entry.sink_gone)
            .map(|(generation, entry)| EvictionCandidate {
                generation: *generation,
                charged_bytes: entry
                    .sink
                    .line_bytes()
                    .saturating_add(entry.sink.object_bytes()),
            })
            .collect()
    }

    /// What waits for all clients together, and what their long answers hold.
    #[must_use]
    pub fn queue_snapshot(&self) -> ClientQueueSnapshot {
        self.query_usage.global(self.base_queue_snapshot())
    }

    /// Where the permits of queries are counted.
    pub(super) fn query_totals(&self) -> Arc<QueryTotals> {
        Arc::clone(&self.query_totals)
    }

    /// The rows and bytes that queries hold with a permit. Only these limit
    /// new ones, so the rest of the snapshot stays empty.
    pub(super) fn permitted_queries(&self) -> ClientQueueSnapshot {
        let (rows, bytes) = (self.query_totals.rows(), self.query_totals.bytes());
        ClientQueueSnapshot::default().with_queries(0, rows, bytes)
    }

    /// The rows and bytes that all queries hold, with a permit or a lease.
    pub(super) fn live_queries(&self) -> ClientQueueSnapshot {
        self.query_usage.global(self.permitted_queries())
    }

    fn base_queue_snapshot(&self) -> ClientQueueSnapshot {
        self.connections
            .values()
            .filter(|entry| !entry.sink_gone)
            .map(ConnectionEntry::queue_snapshot)
            .fold(ClientQueueSnapshot::default(), ClientQueueSnapshot::plus)
    }

    /// Counts a long answer that is being written.
    pub(crate) fn begin_active_query(
        &mut self,
        generation: ConnectionGeneration,
        rows: u64,
        bytes: u64,
    ) -> Result<(), RuntimeError> {
        let entry = self
            .connections
            .get_mut(&generation)
            .filter(|entry| !entry.sink_gone)
            .ok_or(RuntimeError::InvalidValue)?;
        if entry.active_query.is_some() || bytes == 0 {
            return Err(RuntimeError::InvalidValue);
        }
        entry.active_query = Some((rows, bytes));
        Ok(())
    }

    /// The last part of a long answer is in the queue, or the answer was given up.
    pub(crate) fn end_active_query(&mut self, generation: ConnectionGeneration) {
        if let Some(entry) = self.connections.get_mut(&generation) {
            entry.active_query = None;
        }
    }

    pub(crate) fn query_snapshot_for(
        &self,
        generation: ConnectionGeneration,
    ) -> Option<ClientQueueSnapshot> {
        let entry = self
            .connections
            .get(&generation)
            .filter(|entry| !entry.sink_gone)?;
        let base = entry.queue_snapshot();
        Some(
            entry
                .session
                .map_or(base, |bound| self.query_usage.session(bound.user_id, base)),
        )
    }

    pub(super) fn base_query_usage(&self, user: UserId) -> ClientQueueSnapshot {
        self.users
            .get(&user)
            .and_then(|generation| self.connections.get(generation))
            .filter(|entry| !entry.sink_gone)
            .map(ConnectionEntry::queue_snapshot)
            .unwrap_or_default()
    }

    pub(crate) fn query_reservations(
        &self,
        user: UserId,
        limits: crate::runtime_config::RuntimeResourceLimits,
        backing: crate::budget::BackingReservationPort,
    ) -> super::query_usage::QueryReservationPort<'_> {
        super::query_usage::QueryReservationPort::new(
            self,
            &self.query_usage,
            user,
            limits,
            backing,
        )
    }
}

impl ConnectionEntry {
    fn queue_snapshot(&self) -> ClientQueueSnapshot {
        let queued = self.sink.queue_snapshot();
        self.active_query
            .map_or(queued, |(rows, bytes)| queued.with_queries(1, rows, bytes))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::budget::MemoryBudget;
    use crate::connection::sink::{
        ClientQueueDemand, ClientQueueReservation, QueueAllocationError, SharedClientFrame,
        SinkReserveError, TentativeClientQueueReservation,
    };
    use crate::state_core::inbox::CloseReason;

    const FIRST: ConnectionGeneration = ConnectionGeneration::new(1);
    const SECOND: ConnectionGeneration = ConnectionGeneration::new(2);

    struct ClosedSink(ConnectionGeneration);

    impl ClientSink for ClosedSink {
        fn generation(&self) -> ConnectionGeneration {
            self.0
        }

        fn try_reserve(
            &self,
            _demand: ClientQueueDemand,
        ) -> Result<TentativeClientQueueReservation, SinkReserveError> {
            Err(SinkReserveError::Closed)
        }

        fn prepare(
            &self,
            _tentative: TentativeClientQueueReservation,
            _backing: Option<crate::budget::MemoryPermit>,
        ) -> Result<ClientQueueReservation, QueueAllocationError> {
            Err(QueueAllocationError::Closed)
        }

        fn commit(&self, _reservation: ClientQueueReservation, _frames: Vec<SharedClientFrame>) {}

        fn close_at_once(&self, _reason: CloseReason) {}

        fn close_after_flush(&self, _reason: CloseReason) {}

        fn queue_snapshot(&self) -> ClientQueueSnapshot {
            ClientQueueSnapshot::default()
        }
    }

    fn open(
        table: &mut SessionTable,
        generation: ConnectionGeneration,
        purpose: ListenerPurpose,
        source: SourceAddressKey,
    ) -> Result<(), RuntimeError> {
        table.open(
            generation,
            purpose,
            source,
            Arc::new(ClosedSink(generation)),
        )
    }

    /// The first and the second connection.
    fn two_connections() -> Result<SessionTable, RuntimeError> {
        let mut table = SessionTable::default();
        for generation in [FIRST, SECOND] {
            let onion = SourceAddressKey::onion_listener();
            open(&mut table, generation, ListenerPurpose::ClientOnion, onion)?;
        }
        Ok(table)
    }

    /// Says that a connection has ended after so many lines.
    fn end_after(
        lines: u64,
        generation: ConnectionGeneration,
        budget: &MemoryBudget,
    ) -> Result<PhysicalCloseNotice, RuntimeError> {
        Ok(PhysicalCloseNotice {
            generation,
            reason: CloseReason::TransportLoss,
            final_line_sequence: lines,
            state_permit: budget.try_acquire(1)?,
        })
    }

    fn bound(seed: u8) -> BoundSession {
        BoundSession {
            session_id: SessionId::from_bytes([seed; 16]),
            user_id: UserId::from_bytes([seed; 16]),
        }
    }

    fn enabled(name: &str) -> Result<CapabilityState, RuntimeError> {
        CapabilityState::with_enabled(name).map_err(|_| RuntimeError::InvalidValue)
    }

    #[test]
    fn a_long_answer_counts_until_it_is_sent_or_its_client_has_left() -> Result<(), RuntimeError> {
        let mut table = two_connections()?;
        table.begin_active_query(FIRST, 10, 1_024)?;
        table.begin_active_query(SECOND, 20, 2_048)?;
        let usage = |usage: ClientQueueSnapshot| {
            let (answers, rows) = (usage.query_snapshots(), usage.query_rows());
            (answers, rows, usage.query_bytes())
        };
        assert_eq!(usage(table.queue_snapshot()), (2, 30, 3_072));
        assert_eq!(
            table.query_snapshot_for(FIRST).map(usage),
            Some((1, 10, 1_024))
        );
        // A client gets one long answer at a time.
        assert!(table.begin_active_query(FIRST, 99, 99).is_err());
        table.end_active_query(FIRST);
        assert_eq!(usage(table.queue_snapshot()), (1, 20, 2_048));
        assert!(table.close(SECOND).is_some());
        assert_eq!(usage(table.queue_snapshot()), (0, 0, 0));
        assert!(table.begin_active_query(SECOND, 1, 1).is_err());
        assert!(table.begin_active_query(FIRST, 1, 0).is_err(), "no answer");
        Ok(())
    }

    #[test]
    fn a_connection_shares_the_bucket_of_its_network_or_of_the_onion_service()
    -> Result<(), RuntimeError> {
        let network = SourceAddressKey::ipv4([192, 0, 2, 0]);
        let other_network = SourceAddressKey::ipv4([192, 0, 3, 0]);
        let onion = SourceAddressKey::onion_listener();
        let mut table = SessionTable::default();
        for (number, purpose, source, bucket) in [
            (
                1,
                ListenerPurpose::ClientTls,
                network,
                BucketKey::Prefix(network),
            ),
            (
                2,
                ListenerPurpose::ClientWss,
                network,
                BucketKey::Prefix(network),
            ),
            (
                3,
                ListenerPurpose::ClientTls,
                other_network,
                BucketKey::Prefix(other_network),
            ),
            (
                4,
                ListenerPurpose::ClientOnion,
                onion,
                BucketKey::OnionListener,
            ),
        ] {
            let generation = ConnectionGeneration::new(number);
            open(&mut table, generation, purpose, source)?;
            let connection = table.connection(generation);
            assert!(connection.map(ConnectionEntry::source_bucket) == Some(bucket));
        }
        Ok(())
    }

    #[test]
    fn a_number_is_used_once_and_the_address_of_a_client_never_gets_here()
    -> Result<(), RuntimeError> {
        let mut table = SessionTable::default();
        let address = SourceAddressKey::ipv4([10, 0, 0, 1]);
        let purpose = ListenerPurpose::ClientTls;
        assert!(open(&mut table, FIRST, purpose, address).is_err());
        assert!(table.is_empty());
        open(&mut table, FIRST, purpose, address.prefix_key())?;
        assert!(open(&mut table, FIRST, purpose, address.prefix_key()).is_err());
        assert_eq!(table.len(), 1);
        Ok(())
    }

    #[test]
    fn a_connection_has_one_session_and_a_session_one_connection() -> Result<(), RuntimeError> {
        let mut table = two_connections()?;
        let none = CapabilityState::default;
        table.bind_session(FIRST, bound(1), enabled("message-tags")?)?;
        assert!(table.bind_session(FIRST, bound(2), none()).is_err());
        assert!(table.bind_session(SECOND, bound(1), none()).is_err());
        let nobody = ConnectionGeneration::new(99);
        assert!(table.bind_session(nobody, bound(3), none()).is_err());
        assert_eq!(table.registered_len(), 1);
        let capabilities = table.capabilities_for_user(bound(1).user_id);
        assert!(capabilities.is_some_and(|state| state.enabled("message-tags")));

        // It is taken away again only from the connection that has it.
        assert!(table.unbind_session(FIRST, bound(2)).is_err());
        assert_eq!(table.registered_len(), 1);
        table.unbind_session(FIRST, bound(1))?;
        assert_eq!(table.registered_len(), 0);
        assert!(table.capabilities_for_user(bound(1).user_id).is_none());
        let first = table.connection(FIRST).ok_or(RuntimeError::InvalidValue)?;
        assert_eq!(first.session(), None);
        assert!(table.unbind_session(FIRST, bound(1)).is_err());
        table.bind_session(SECOND, bound(1), none())
    }

    #[test]
    fn only_the_client_of_a_session_changes_its_capabilities() -> Result<(), RuntimeError> {
        let mut table = two_connections()?;
        table.bind_session(FIRST, bound(1), CapabilityState::default())?;
        let has_prefixes = |table: &SessionTable| {
            let capabilities = table.capabilities_for_user(bound(1).user_id);
            capabilities.map(|state| state.enabled("multi-prefix"))
        };
        let prefixes = enabled("multi-prefix")?;
        for (generation, session) in [(FIRST, bound(2)), (SECOND, bound(1))] {
            assert!(
                table
                    .refresh_capabilities(generation, session, &prefixes)
                    .is_err()
            );
        }
        assert_eq!(has_prefixes(&table), Some(false));
        table.refresh_capabilities(FIRST, bound(1), &prefixes)?;
        assert_eq!(has_prefixes(&table), Some(true));
        table.refresh_capabilities(FIRST, bound(1), &CapabilityState::default())?;
        assert_eq!(has_prefixes(&table), Some(false));
        Ok(())
    }

    #[test]
    fn a_user_is_found_until_the_connection_has_ended() -> Result<(), RuntimeError> {
        let mut table = two_connections()?;
        let user = bound(1).user_id;
        table.bind_session(FIRST, bound(1), CapabilityState::default())?;
        assert_eq!(table.generation_for_user(user), Some(FIRST));
        let found = table.sink_for_user(user);
        assert!(
            found
                .is_some_and(|(generation, sink)| generation == FIRST
                    && sink.generation() == FIRST)
        );
        assert!(table.sink_for_user(bound(9).user_id).is_none());

        assert!(table.mark_sink_gone(FIRST));
        assert!(!table.mark_sink_gone(ConnectionGeneration::new(99)));
        assert!(table.sink_for_user(user).is_none());
        assert!(table.sink_for_generation(FIRST).is_none());
        assert!(table.has_left(FIRST));

        let closed = table.close(FIRST).ok_or(RuntimeError::InvalidValue)?;
        assert_eq!(closed.session(), Some(bound(1)));
        assert!(table.close(FIRST).is_none());
        assert_eq!(table.registered_len(), 0);
        assert!(table.generations().eq([SECOND]));
        Ok(())
    }

    #[test]
    fn a_connection_ends_after_the_last_line_that_its_client_has_sent() -> Result<(), RuntimeError>
    {
        let mut table = two_connections()?;
        let budget = MemoryBudget::new(1);
        let end = table.begin_physical_close(end_after(2, FIRST, &budget)?);
        assert!(end.is_ok_and(|ready| ready.is_none()));
        let first = table.accept_line(FIRST, 1)?;
        let first = first.ok_or(RuntimeError::InvalidValue)?;
        assert!(first.route);
        assert!(first.completed_close.is_none());
        // Once the relay has ended the connection, nothing counts any more.
        table.mark_sink_gone(FIRST);
        let second = table.accept_line(FIRST, 2)?;
        let second = second.ok_or(RuntimeError::InvalidValue)?;
        assert!(!second.route);
        assert_eq!(budget.available(), 0);
        drop(second.completed_close.ok_or(RuntimeError::InvalidValue)?);
        assert_eq!(budget.available(), 1);
        assert!(table.accept_line(SECOND, 2).is_err(), "the first is lost");
        Ok(())
    }

    #[test]
    fn a_connection_ends_once_and_not_before_a_line_that_has_come() -> Result<(), RuntimeError> {
        let mut table = two_connections()?;
        let budget = MemoryBudget::new(2);
        assert!(table.accept_line(FIRST, 1)?.is_some());
        for (lines, fits) in [(0, false), (3, true), (3, false)] {
            let end = table.begin_physical_close(end_after(lines, FIRST, &budget)?);
            assert_eq!(end.is_ok(), fits, "an end after {lines} lines");
            assert_eq!(table.has_left(FIRST), lines == 3);
        }
        Ok(())
    }
}
