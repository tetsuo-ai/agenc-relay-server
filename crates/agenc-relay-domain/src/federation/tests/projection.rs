#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};

use agenc_relay_types::{
    AccountId, AccountRandomId, ChannelInstanceId, ControlPolicy, EntryId, Generation, InviteId,
    MessageId, MonotonicTick, Revision, ServerId, SessionId, UserId, UtcMillisecond, UtcSecond,
};

use super::records::simple_mode_bits;
use super::sessions::presence_events;
use super::standing::EdgeStanding;
use super::*;
use crate::federation::record::{
    AccountRecord, DeliveryTarget, InviteRecord, MembershipRecord, ProjectedEvent, ProjectionKey,
    ProjectionRecord, SessionHideKind,
};
use crate::federation::replica::EdgeReplica;
use crate::model::test_public_cloak;
use crate::{
    AccountState, CanonicalCommand, ChannelKeyVerifier, ChannelNameValue, ChannelTarget,
    CommandEnvelope, DepartureReason, DisplayNameValue, DomainError, DomainState, DurableAccount,
    DurableChannel, DurableSession, DurableWrite, EntropyPurpose, ExternalInputRequest,
    ExternalInputs, MessageCommand, MessageKind, MessageTarget, MessageText, NicknameValue,
    PlanDecision, PresenceChange, Role, SessionSeed, TopicText,
};

const LOCAL: ServerId = ServerId::from_bytes([200; 16]);
const EDGE_A: ServerId = ServerId::from_bytes([10; 16]);
const EDGE_B: ServerId = ServerId::from_bytes([11; 16]);

/// The rows that the plans have stored so far.
#[derive(Default)]
struct Rows {
    accounts: BTreeMap<AccountId, DurableAccount>,
    sessions: BTreeMap<SessionId, DurableSession>,
    channels: BTreeMap<ChannelInstanceId, DurableChannel>,
}

impl Rows {
    fn store(&mut self, writes: &[DurableWrite]) {
        for write in writes {
            match write.clone() {
                DurableWrite::PutAccount(account) => {
                    self.accounts.insert(account.account_id, account);
                }
                DurableWrite::DeleteAccount(account_id) => {
                    self.accounts.remove(&account_id);
                }
                DurableWrite::PutSession(session) => {
                    self.sessions.insert(session.session_id, session);
                }
                DurableWrite::DeleteSession(session_id) => {
                    self.sessions.remove(&session_id);
                }
                DurableWrite::PutChannel(channel) => {
                    self.channels.insert(channel.channel_id, channel);
                }
                DurableWrite::DeleteChannel { channel_id, .. } => {
                    self.channels.remove(&channel_id);
                }
            }
        }
    }

    /// Checks that a restart finds the live state in these rows.
    fn check(&self, state: &DomainState) -> Result<(), DomainError> {
        state.validate()?;
        let restored = DomainState::restore(
            state.revision(),
            self.accounts.values().cloned().collect(),
            self.sessions.values().cloned().collect(),
            self.channels.values().cloned().collect(),
            MonotonicTick::from_ticks(0),
            UtcSecond::from_unix_seconds(0),
        )?;
        let sessions = |state: &DomainState| -> Vec<Option<DurableSession>> {
            state
                .session_user_ids()
                .map(|user| state.durable_session(user))
                .collect()
        };
        assert!(restored.durable_accounts().eq(state.durable_accounts()));
        assert!(restored.durable_channels().eq(state.durable_channels()));
        assert!(sessions(&restored) == sessions(state));
        Ok(())
    }
}

struct Harness {
    state: DomainState,
    rows: Rows,
    index: CoordinatorProjection,
    /// The entries that the coordinator has stored for each edge.
    entries: BTreeMap<ServerId, BTreeMap<ProjectionKey, ProjectionRecord>>,
    replicas: BTreeMap<ServerId, EdgeReplica>,
    next_id: u8,
}

impl Harness {
    fn new() -> Self {
        let mut replicas = BTreeMap::new();
        replicas.insert(EDGE_A, EdgeReplica::new(EDGE_A));
        replicas.insert(EDGE_B, EdgeReplica::new(EDGE_B));
        Self {
            state: DomainState::new(),
            rows: Rows::default(),
            index: CoordinatorProjection::new(LOCAL),
            entries: BTreeMap::new(),
            replicas,
            next_id: 100,
        }
    }

    fn fresh_id(&mut self) -> [u8; 16] {
        self.next_id = self.next_id.wrapping_add(1);
        [self.next_id; 16]
    }

    fn seed(&self, n: u8, home: ServerId) -> Result<SessionSeed, DomainError> {
        Ok(SessionSeed {
            session_id: SessionId::from_bytes([n; 16]),
            user_id: UserId::from_bytes([n.wrapping_add(64); 16]),
            home_server_id: home,
            account_id: None,
            device: None,
            account_session_generation: Generation::new(0),
            nickname: NicknameValue::parse(&format!("user{n}"))?,
            display_name: DisplayNameValue::prepare(&format!("User {n}"))?,
            public_cloak: test_public_cloak(n)?,
            created_at_utc: UtcSecond::from_unix_seconds(10),
            revision: self.state.revision(),
        })
    }

    /// Derives one plan's projection, applies the plan to the state and the
    /// projection to the index, and leaves every replica untouched.
    fn advance(
        &mut self,
        plan: crate::MutationPlan,
        context: &MutationContext,
    ) -> Result<(MutationProjection, Revision), DomainError> {
        let projection = self.index.derive(&self.state, &plan, context)?;
        self.rows.store(plan.durable_writes());
        let receipt = self.state.apply(plan)?;
        self.rows.check(&self.state)?;
        self.index.apply(&projection);
        for delta in &projection.edges {
            let entries = self.entries.entry(delta.target).or_default();
            entries.retain(|key, _| !delta.removals.contains(key));
            let changed = delta.upserts.iter().cloned();
            entries.extend(changed.map(|record| (record.key(), record)));
        }
        Ok((projection, receipt.revision()))
    }

    /// Applies one plan, derives its projection, commits it to the index,
    /// and applies every event copy to the matching replica.
    fn commit(
        &mut self,
        plan: crate::MutationPlan,
        context: &MutationContext,
    ) -> Result<MutationProjection, DomainError> {
        let (projection, revision) = self.advance(plan, context)?;
        for delta in &projection.edges {
            let replica = self
                .replicas
                .get_mut(&delta.target)
                .ok_or(DomainError::NotFound)?;
            let before = replica.clone();
            let mut hidden = BTreeSet::new();
            for event in &delta.events {
                replica
                    .apply(event, revision.get())
                    .map_err(|_| DomainError::InvariantViolation)?;
                // The edge stores each event by itself. If it stops here, it
                // must be able to start again from what it has stored.
                let mut recovered = EdgeReplica::new(delta.target);
                recovered
                    .install_recovered(replica.projection_generation(), replica.entries().collect())
                    .map_err(|_| DomainError::InvariantViolation)?;
                assert!(recovered == *replica, "a restart changed the replica");
                if let ProjectedEvent::SessionHidden { source, .. } = event {
                    assert!(
                        hidden.insert(source.user_id),
                        "an edge heard twice that a session ended"
                    );
                }
            }
            // The edge takes the events back if it could not store them.
            let mut unchanged = replica.clone();
            unchanged.take_back();
            assert!(unchanged == before, "a change was not taken back");
            check_lookups(&unchanged);
            replica.keep();
            check_lookups(replica);
        }
        self.check_edges()?;
        Ok(projection)
    }

    /// Checks every edge, also those that the last plan did not concern: what
    /// it holds and what the index says that it holds is its snapshot cut.
    fn check_edges(&self) -> Result<(), DomainError> {
        for (edge, replica) in &self.replicas {
            replica
                .validate()
                .map_err(|_| DomainError::InvariantViolation)?;
            let cut = CoordinatorProjection::standing_of(&self.state, *edge);
            let cut_keys: Vec<ProjectionKey> = cut.iter().map(ProjectionRecord::key).collect();
            let mut index_keys: Vec<ProjectionKey> = self
                .index
                .edge(*edge)
                .map(|standing| standing.keys().collect())
                .unwrap_or_default();
            index_keys.sort();
            assert_eq!(
                cut_keys, index_keys,
                "snapshot cut keys differ from the index"
            );
            let stored = self.entries.get(edge);
            let stored = stored.into_iter().flat_map(BTreeMap::values);
            assert!(
                stored.eq(&cut),
                "snapshot cut records differ from the stored entries"
            );
            let mut entries: Vec<ProjectionRecord> = replica.entries().collect();
            entries.sort_by_key(ProjectionRecord::key);
            assert!(
                cut == entries,
                "snapshot cut records differ from the replica"
            );
        }
        Ok(())
    }

    fn open(&mut self, n: u8, home: ServerId) -> Result<UserId, DomainError> {
        let seed = self.seed(n, home)?;
        let user = seed.user_id;
        let plan = self.state.plan_session_opened(seed)?;
        self.commit(plan, &MutationContext::default())?;
        Ok(user)
    }

    /// Creates an account. No edge hears of it before it has a session there.
    fn account(&mut self, seed: u8) -> Result<AccountId, DomainError> {
        let account_id = AccountId::from_random(AccountRandomId::from_bytes([seed; 16]));
        let plan = self.state.plan_account_created(AccountState::new(
            account_id,
            [1; 32],
            Generation::new(1),
            self.state.revision(),
        ))?;
        let projection = self.commit(plan, &MutationContext::default())?;
        assert_eq!(event_count(&projection), 0);
        Ok(account_id)
    }

    /// Opens a session of an account and returns what the edges hear of it.
    fn open_account(
        &mut self,
        n: u8,
        home: ServerId,
        account_id: AccountId,
    ) -> Result<(UserId, MutationProjection), DomainError> {
        let mut seed = self.seed(n, home)?;
        seed.account_id = Some(account_id);
        seed.account_session_generation = Generation::new(1);
        let user = seed.user_id;
        let plan = self.state.plan_session_opened(seed)?;
        let projection = self.commit(plan, &MutationContext::default())?;
        Ok((user, projection))
    }

    /// Opens a session of a new account.
    fn open_registered(
        &mut self,
        n: u8,
        home: ServerId,
        account: u8,
    ) -> Result<(UserId, AccountId), DomainError> {
        let account_id = self.account(account)?;
        let (user, _) = self.open_account(n, home, account_id)?;
        Ok((user, account_id))
    }

    fn run(
        &mut self,
        user: UserId,
        build: impl Fn() -> Result<CanonicalCommand, DomainError>,
        context: &MutationContext,
    ) -> Result<MutationProjection, DomainError> {
        let plan = self.plan(user, build)?;
        self.commit(plan, context)
    }

    /// Plans one client command, answering every external input request.
    fn plan(
        &mut self,
        user: UserId,
        build: impl Fn() -> Result<CanonicalCommand, DomainError>,
    ) -> Result<crate::MutationPlan, DomainError> {
        let session = self.state.session(user).ok_or(DomainError::NotFound)?;
        let envelope =
            CommandEnvelope::new(session.session_id(), user, self.state.revision(), build()?);
        let authorized = self
            .state
            .authorize(envelope)
            .map_err(|failure| failure.error())?;
        let decision = self.state.plan_authorized(authorized, None)?;
        let plan = match decision {
            PlanDecision::Mutation(plan) => plan,
            PlanDecision::NeedsExternal(requests) => {
                let mut inputs = ExternalInputs::default();
                for request in &requests {
                    match request {
                        ExternalInputRequest::UtcNow { .. } => {
                            inputs.utc_now = Some(UtcMillisecond::from_unix_milliseconds(20_250));
                        }
                        ExternalInputRequest::MonotonicNow { .. } => {
                            inputs.monotonic_now = Some(MonotonicTick::from_ticks(20));
                        }
                        ExternalInputRequest::Entropy { purpose, .. } => match purpose {
                            EntropyPurpose::ChannelInstance(_) => inputs
                                .channel_ids
                                .push(ChannelInstanceId::from_bytes(self.fresh_id())),
                            EntropyPurpose::Message(_) => {
                                inputs
                                    .message_ids
                                    .push(MessageId::from_bytes(self.fresh_id()));
                            }
                            EntropyPurpose::Invite => {
                                inputs
                                    .invite_ids
                                    .push(InviteId::from_bytes(self.fresh_id()));
                            }
                            EntropyPurpose::MaskEntry(_) => {
                                inputs.entry_ids.push(EntryId::from_bytes(self.fresh_id()));
                            }
                        },
                        ExternalInputRequest::ChannelKeyConstruction { .. } => {
                            let verifier = ChannelKeyVerifier::new(self.fresh_id(), [1; 32]);
                            inputs.key_verifiers.push(verifier);
                        }
                        ExternalInputRequest::ChannelKeyVerification { .. } => {
                            return Err(DomainError::InvariantViolation);
                        }
                    }
                }
                let session = self.state.session(user).ok_or(DomainError::NotFound)?;
                let envelope = CommandEnvelope::new(
                    session.session_id(),
                    user,
                    self.state.revision(),
                    build()?,
                );
                let authorized = self
                    .state
                    .authorize(envelope)
                    .map_err(|failure| failure.error())?;
                match self.state.plan_authorized(authorized, Some(inputs))? {
                    PlanDecision::Mutation(plan) => plan,
                    _ => return Err(DomainError::InvariantViolation),
                }
            }
            PlanDecision::Query(_) | PlanDecision::Rejected(_) => {
                return Err(DomainError::InvariantViolation);
            }
        };
        Ok(plan)
    }
}

/// Compares what a replica finds by a second key with all its entries.
fn check_lookups(replica: &EdgeReplica) {
    let mut joined = BTreeSet::new();
    for entry in replica.entries() {
        assert!(replica.record(&entry.key()) == Some(entry.clone()));
        if let ProjectionRecord::Membership(record) = entry {
            joined.insert((record.user_id, record.channel_id));
        }
    }
    let found = replica.sessions().flat_map(|session| {
        let channels = replica.channels_of(session.user_id);
        channels.map(|channel_id| (session.user_id, channel_id))
    });
    assert!(found.collect::<BTreeSet<_>>() == joined);
}

fn events_for(projection: &MutationProjection, edge: ServerId) -> Vec<&ProjectedEvent> {
    projection
        .edges
        .iter()
        .find(|delta| delta.target == edge)
        .map(|delta| delta.events.iter().collect())
        .unwrap_or_default()
}

/// How many events all edges together get.
fn event_count(projection: &MutationProjection) -> usize {
    let edges = projection.edges.iter();
    edges.map(|delta| delta.events.len()).sum()
}

fn kinds(events: &[&ProjectedEvent]) -> Vec<agenc_relay_types::FederationEventKind> {
    events.iter().map(|event| event.kind()).collect()
}

#[test]
fn sessions_channels_messages_and_departures_project_least_information() -> Result<(), DomainError>
{
    use agenc_relay_types::FederationEventKind as K;
    let mut harness = Harness::new();
    let alice = harness.open(1, EDGE_A)?;
    let bob = harness.open(2, EDGE_B)?;
    let standing_a = harness.index.edge(EDGE_A).ok_or(DomainError::NotFound)?;
    assert_eq!(standing_a.entry_count(), 1);
    assert!(
        harness
            .replicas
            .get(&EDGE_A)
            .and_then(|replica| replica.session(alice))
            .is_some()
    );
    assert!(
        harness
            .replicas
            .get(&EDGE_B)
            .and_then(|replica| replica.session(alice))
            .is_none()
    );

    let name = ChannelNameValue::parse("#room")?;
    let join = || CanonicalCommand::join(vec![ChannelTarget::new(name.clone(), false)]);
    let projection = harness.run(alice, join, &MutationContext::default())?;
    let to_a = events_for(&projection, EDGE_A);
    assert_eq!(kinds(&to_a), vec![K::ChannelVisible, K::MemberJoined]);
    assert!(events_for(&projection, EDGE_B).is_empty());
    let channel_id = harness
        .state
        .resolve_channel(&name)
        .ok_or(DomainError::NotFound)?;
    assert!(
        harness
            .index
            .edge(EDGE_A)
            .is_some_and(|standing| standing.holds_channel(channel_id))
    );
    let replica_a = harness.replicas.get(&EDGE_A).ok_or(DomainError::NotFound)?;
    assert_eq!(
        replica_a.local_members(channel_id).collect::<Vec<_>>(),
        vec![alice]
    );
    assert_eq!(
        replica_a
            .channel(channel_id)
            .map(|detail| detail.channel_revision),
        Some(harness.state.revision())
    );

    let projection = harness.run(bob, join, &MutationContext::default())?;
    assert_eq!(
        kinds(&events_for(&projection, EDGE_A)),
        vec![K::MemberJoined]
    );
    assert_eq!(
        kinds(&events_for(&projection, EDGE_B)),
        vec![K::ChannelVisible, K::MemberJoined]
    );
    let Some(ProjectedEvent::MemberJoined {
        home_session_revision,
        ..
    }) = events_for(&projection, EDGE_A).first().copied()
    else {
        return Err(DomainError::InvariantViolation);
    };
    assert_eq!(*home_session_revision, None);
    let Some(ProjectedEvent::MemberJoined {
        home_session_revision,
        ..
    }) = events_for(&projection, EDGE_B).get(1).copied()
    else {
        return Err(DomainError::InvariantViolation);
    };
    assert_eq!(*home_session_revision, Some(harness.state.revision()));

    let message = || {
        Ok(CanonicalCommand::message(MessageCommand::new(
            MessageKind::Privmsg,
            vec![MessageTarget::Channel(name.clone())],
            Some(MessageText::parse("hello")?),
        )?))
    };
    let projection = harness.run(alice, message, &MutationContext::default())?;
    for edge in [EDGE_A, EDGE_B] {
        let events = events_for(&projection, edge);
        let Some(ProjectedEvent::MessageDelivered(record)) = events.first().copied() else {
            return Err(DomainError::InvariantViolation);
        };
        assert!(record.target == DeliveryTarget::Channel(channel_id));
        assert_eq!(record.body, "hello");
        assert_eq!(record.received_unix_milliseconds, 20_250);
        assert_eq!(record.sender.user_id, alice);
    }

    let topic = || {
        Ok(CanonicalCommand::topic_set(
            name.clone(),
            TopicText::try_from_str("welcome", ControlPolicy::RejectAll)?,
        ))
    };
    let context = MutationContext {
        actor: Some(alice),
        ..MutationContext::default()
    };
    let projection = harness.run(alice, topic, &context)?;
    assert_eq!(
        kinds(&events_for(&projection, EDGE_B)),
        vec![K::TopicChanged]
    );

    let part = || {
        CanonicalCommand::part(
            vec![name.clone()],
            Some(DepartureReason::try_from_str(
                "bye",
                ControlPolicy::RejectAll,
            )?),
        )
    };
    let context = MutationContext {
        reason: Some("bye".to_owned()),
        ..MutationContext::default()
    };
    let projection = harness.run(bob, part, &context)?;
    assert_eq!(
        kinds(&events_for(&projection, EDGE_A)),
        vec![K::MemberParted]
    );
    assert_eq!(
        kinds(&events_for(&projection, EDGE_B)),
        vec![K::MemberParted, K::ChannelHidden]
    );
    assert!(
        harness
            .index
            .edge(EDGE_B)
            .is_some_and(|standing| !standing.holds_channel(channel_id))
    );
    assert!(
        harness
            .replicas
            .get(&EDGE_B)
            .and_then(|replica| replica.channel(channel_id))
            .is_none()
    );

    let plan = harness.state.plan_session_disconnected(alice)?;
    let context = MutationContext {
        hide_kind: Some(SessionHideKind::TransportLost),
        ..MutationContext::default()
    };
    let projection = harness.commit(plan, &context)?;
    let to_a = events_for(&projection, EDGE_A);
    assert_eq!(kinds(&to_a), vec![K::SessionHidden, K::ChannelDestroyed]);
    let Some(ProjectedEvent::SessionHidden {
        channels,
        kind,
        reason,
        ..
    }) = to_a.first().copied()
    else {
        return Err(DomainError::InvariantViolation);
    };
    assert_eq!(channels.len(), 1);
    assert_eq!(*kind, SessionHideKind::TransportLost);
    assert_eq!(reason, "connection closed");
    assert!(events_for(&projection, EDGE_B).is_empty());
    let replica_a = harness.replicas.get(&EDGE_A).ok_or(DomainError::NotFound)?;
    assert_eq!(replica_a.entry_count(), 0);
    assert_eq!(
        harness.index.edge(EDGE_A).map(EdgeStanding::entry_count),
        Some(0)
    );
    assert_eq!(event_count(&projection), 2);
    Ok(())
}

/// The sender's edge does not know the user it writes to, but shows the
/// sender its message with that name.
#[test]
fn a_direct_message_names_its_target_to_both_home_edges() -> Result<(), DomainError> {
    let mut harness = Harness::new();
    let alice = harness.open(1, EDGE_A)?;
    let bob = harness.open(2, EDGE_B)?;
    let nickname = harness
        .state
        .session(bob)
        .ok_or(DomainError::NotFound)?
        .nickname()
        .clone();
    let message = || {
        Ok(CanonicalCommand::message(MessageCommand::new(
            MessageKind::Privmsg,
            vec![MessageTarget::User(nickname.clone())],
            Some(MessageText::parse("hello")?),
        )?))
    };
    let projection = harness.run(alice, message, &MutationContext::default())?;
    for edge in [EDGE_A, EDGE_B] {
        let events = events_for(&projection, edge);
        let [ProjectedEvent::MessageDelivered(record)] = events.as_slice() else {
            return Err(DomainError::InvariantViolation);
        };
        assert!(record.target == DeliveryTarget::User(bob, nickname.clone()));
        assert_eq!(record.sender.user_id, alice);
    }
    let knows_bob = |edge| {
        let replica = harness.replicas.get(&edge);
        replica.is_some_and(|replica| replica.session(bob).is_some())
    };
    assert!(!knows_bob(EDGE_A) && knows_bob(EDGE_B));
    Ok(())
}

#[test]
fn nickname_and_away_changes_reach_home_and_shared_edges_only() -> Result<(), DomainError> {
    use agenc_relay_types::FederationEventKind as K;
    let mut harness = Harness::new();
    let alice = harness.open(1, EDGE_A)?;
    let bob = harness.open(2, EDGE_B)?;
    let _carol = harness.open(3, LOCAL)?;
    let nick = || Ok(CanonicalCommand::nick(NicknameValue::parse("alice2")?));
    let projection = harness.run(alice, nick, &MutationContext::default())?;
    assert_eq!(
        kinds(&events_for(&projection, EDGE_A)),
        vec![K::NicknameChanged]
    );
    assert!(events_for(&projection, EDGE_B).is_empty());
    assert!(projection.edges.iter().all(|delta| delta.target != LOCAL));

    let name = ChannelNameValue::parse("#shared")?;
    for user in [alice, bob] {
        let join = || CanonicalCommand::join(vec![ChannelTarget::new(name.clone(), false)]);
        harness.run(user, join, &MutationContext::default())?;
    }
    let nick = || Ok(CanonicalCommand::nick(NicknameValue::parse("alice3")?));
    let projection = harness.run(alice, nick, &MutationContext::default())?;
    let to_b = events_for(&projection, EDGE_B);
    assert_eq!(kinds(&to_b), vec![K::NicknameChanged]);
    let Some(ProjectedEvent::NicknameChanged { old_nickname, view }) = to_b.first().copied() else {
        return Err(DomainError::InvariantViolation);
    };
    assert_eq!(old_nickname.canonical(), "alice2");
    assert!(view.home_projection.is_none());
    let shared = harness.state.channel_names.get(&name).copied();
    let shared: Vec<_> = shared.into_iter().collect();
    assert_eq!(shared.len(), 1);
    assert_eq!(view.channels, shared);
    let to_a = events_for(&projection, EDGE_A);
    let Some(ProjectedEvent::NicknameChanged { view, .. }) = to_a.first().copied() else {
        return Err(DomainError::InvariantViolation);
    };
    assert!(view.home_projection.is_some());
    assert_eq!(view.channels, shared);
    assert_eq!(
        harness
            .replicas
            .get(&EDGE_A)
            .and_then(|replica| replica.session(alice))
            .map(|session| session.nickname.canonical().to_owned()),
        Some("alice3".to_owned())
    );

    let standing = harness.index.edge(EDGE_A).ok_or(DomainError::NotFound)?;
    let keys: Vec<ProjectionKey> = standing.keys().collect();
    assert_eq!(keys.len(), 3);
    let records: Vec<ProjectionRecord> = harness
        .replicas
        .get(&EDGE_A)
        .ok_or(DomainError::NotFound)?
        .entries()
        .collect();
    assert_eq!(records.len(), 3);
    Ok(())
}

#[test]
fn mode_bits_and_user_bits_follow_the_registered_layout() {
    let modes = crate::ChannelModes {
        invite_only: true,
        moderated: false,
        topic_protected: true,
        join_key: false,
    };
    assert_eq!(
        simple_mode_bits(modes, crate::Visibility::Listed),
        0b10_0101
    );
    assert_eq!(
        simple_mode_bits(modes, crate::Visibility::Unlisted),
        0b10_1101
    );
    assert_eq!(
        simple_mode_bits(modes, crate::Visibility::Secret),
        0b11_0101
    );
}

/// The text of an account's ID has another order than its bytes.
#[test]
fn an_edge_takes_a_copy_with_any_accounts() -> Result<(), DomainError> {
    let mut harness = Harness::new();
    for (session, account) in [0, 60, 110, 215, 250, 255].into_iter().enumerate() {
        let session = u8::try_from(session).map_err(|_| DomainError::Overflow)?;
        harness.open_registered(session + 1, EDGE_A, account)?;
    }
    let copy = CoordinatorProjection::standing_of(&harness.state, EDGE_A);
    assert_eq!(copy.len(), 12);
    assert_eq!(EdgeReplica::new(EDGE_A).install(1, copy), Ok(()));
    Ok(())
}

#[test]
fn standing_keys_round_trip_through_removal() -> Result<(), DomainError> {
    let mut standing = EdgeStanding::default();
    let channel = ChannelInstanceId::from_bytes([1; 16]);
    let user = UserId::from_bytes([2; 16]);
    let invite = InviteId::from_bytes([3; 16]);
    let account = AccountId::from_random(AccountRandomId::from_bytes([4; 16]));
    let detail = ChannelDetailRecord {
        channel_id: channel,
        name: ChannelNameValue::parse("#k")?,
        channel_revision: Revision::new(1),
        visibility: crate::Visibility::Listed,
        persistence: crate::PersistencePolicy::Ephemeral,
        simple_mode_bits: 4,
        history: crate::HistoryPolicy::Off,
    };
    standing.insert(&ProjectionRecord::ChannelDetail(detail));
    standing.insert(&ProjectionRecord::Membership(MembershipRecord {
        channel_id: channel,
        user_id: user,
        role: Role::Member,
        membership_revision: Revision::new(1),
        joined_at: UtcSecond::from_unix_seconds(1),
    }));
    standing.insert(&ProjectionRecord::Invite(InviteRecord {
        channel_id: channel,
        invite_id: invite,
        target: Principal::Guest(user),
        inviter_user_id: user,
        creation_revision: Revision::new(1),
        expires_at: UtcSecond::from_unix_seconds(2),
    }));
    standing.insert(&ProjectionRecord::Account(AccountRecord {
        account_id: account,
        account_session_generation: Generation::new(1),
        account_revision: Revision::new(1),
    }));
    assert_eq!(standing.entry_count(), 4);
    assert!(standing.holds_invite(channel, invite));
    assert!(standing.holds_account(account));
    for (key, left) in [
        (ProjectionKey::Session(user), 4),
        (ProjectionKey::Membership(channel, user), 3),
        (ProjectionKey::Invite(channel, invite), 2),
        (ProjectionKey::Account(account), 1),
        (ProjectionKey::ChannelDetail(channel), 0),
    ] {
        standing.remove(key);
        assert_eq!(standing.entry_count(), left, "{key:?}");
    }
    Ok(())
}

#[test]
fn away_and_display_name_reach_home_and_shared_edges() -> Result<(), DomainError> {
    use agenc_relay_types::FederationEventKind as K;
    let mut harness = Harness::new();
    let alice = harness.open(1, EDGE_A)?;
    let bob = harness.open(2, EDGE_B)?;
    let name = ChannelNameValue::parse("#room")?;
    for user in [alice, bob] {
        let join = || CanonicalCommand::join(vec![ChannelTarget::new(name.clone(), false)]);
        harness.run(user, join, &MutationContext::default())?;
    }
    let away = || {
        crate::CanonicalCommand::presence(crate::PresenceCommand::Away(Some(
            crate::AwayText::try_from_str("brb", ControlPolicy::RejectAll)?,
        )))
    };
    let projection = harness.run(alice, away, &MutationContext::default())?;
    assert_eq!(
        kinds(&events_for(&projection, EDGE_B)),
        vec![K::AwayChanged]
    );
    assert_eq!(
        kinds(&events_for(&projection, EDGE_A)),
        vec![K::AwayChanged]
    );

    let setname = || {
        Ok(CanonicalCommand::setname(DisplayNameValue::prepare(
            "Alice A.",
        )?))
    };
    let projection = harness.run(alice, setname, &MutationContext::default())?;
    assert_eq!(
        kinds(&events_for(&projection, EDGE_B)),
        vec![K::DisplayNameChanged]
    );
    Ok(())
}

#[test]
fn kicks_and_mode_changes_project_to_member_edges() -> Result<(), DomainError> {
    use crate::{ModeChange, ModeOperation};
    use agenc_relay_types::FederationEventKind as K;
    let mut harness = Harness::new();
    let alice = harness.open(1, EDGE_A)?;
    let bob = harness.open(2, EDGE_B)?;
    let name = ChannelNameValue::parse("#ops")?;
    for user in [alice, bob] {
        let join = || CanonicalCommand::join(vec![ChannelTarget::new(name.clone(), false)]);
        harness.run(user, join, &MutationContext::default())?;
    }
    // Alice, the channel owner, grants Bob voice, then removes it.
    let grant = {
        let name = name.clone();
        let target = harness
            .state
            .session(bob)
            .ok_or(DomainError::NotFound)?
            .nickname()
            .clone();
        move || {
            CanonicalCommand::mode(
                name.clone(),
                vec![ModeChange::Role {
                    operation: ModeOperation::Add,
                    role: Role::Voice,
                    target: target.clone(),
                }],
            )
        }
    };
    let context = MutationContext {
        actor: Some(alice),
        ..MutationContext::default()
    };
    let projection = harness.run(alice, grant, &context)?;
    assert!(kinds(&events_for(&projection, EDGE_B)).contains(&K::ChannelModesChanged));

    // Alice kicks Bob; both edges observe the removal.
    let kick = {
        let name = name.clone();
        let target = harness
            .state
            .session(bob)
            .ok_or(DomainError::NotFound)?
            .nickname()
            .clone();
        move || {
            CanonicalCommand::kick(
                name.clone(),
                vec![target.clone()],
                Some(DepartureReason::try_from_str(
                    "out",
                    ControlPolicy::RejectAll,
                )?),
            )
        }
    };
    let context = MutationContext {
        actor: Some(alice),
        reason: Some("out".to_owned()),
        ..MutationContext::default()
    };
    let projection = harness.run(alice, kick, &context)?;
    assert!(kinds(&events_for(&projection, EDGE_B)).contains(&K::MemberParted));
    let channel_id = harness
        .state
        .resolve_channel(&name)
        .ok_or(DomainError::NotFound)?;
    assert!(
        harness
            .replicas
            .get(&EDGE_B)
            .and_then(|replica| replica.channel(channel_id))
            .is_none()
    );
    Ok(())
}

#[test]
fn nobody_sees_the_sessions_of_an_edge_that_has_ended() -> Result<(), DomainError> {
    let mut harness = Harness::new();
    let alice = harness.open(1, EDGE_A)?;
    let bob = harness.open(2, EDGE_B)?;
    let name = ChannelNameValue::parse("#room")?;
    let join = || CanonicalCommand::join(vec![ChannelTarget::new(name.clone(), false)]);
    harness.run(alice, join, &MutationContext::default())?;
    harness.run(bob, join, &MutationContext::default())?;
    let channel = harness
        .state
        .resolve_channel(&name)
        .ok_or(DomainError::NotFound)?;
    harness.state.fence_federation_peer(EDGE_A);
    assert_eq!(
        harness.state.project_presence(bob, alice),
        crate::PresenceProjection::Absent
    );
    assert_eq!(
        harness
            .state
            .resolve_nickname(&NicknameValue::parse("user1")?),
        None
    );
    assert!(!harness.state.session_user_ids().any(|user| user == alice));
    let crate::ProjectionDecision::Visible(view) = harness.state.project_channel(bob, channel)?
    else {
        return Err(DomainError::InvariantViolation);
    };
    assert_eq!(
        view.members().len(),
        1,
        "the physical membership is absent behind the peer fence"
    );
    assert!(
        harness.state.durable_session(alice).is_some(),
        "cleanup still needs the retained row"
    );
    Ok(())
}

#[path = "projection_accounts.rs"]
mod accounts;

#[path = "projection_invites.rs"]
mod invites;

#[path = "projection_modes.rs"]
mod modes;

#[path = "projection_presence.rs"]
mod presence;

#[path = "projection_reach.rs"]
mod reach;

#[path = "projection_revision_drift.rs"]
mod revision_drift;

#[path = "projection_roles.rs"]
mod roles;
#[path = "projection_walk.rs"]
mod walk;
