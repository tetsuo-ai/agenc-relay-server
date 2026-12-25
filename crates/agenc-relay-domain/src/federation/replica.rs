//! The edge's read-only committed replica of projected global state.
//!
//! The replica accepts snapshot installs and ordered event applications and
//! enforces every projection consistency rule before the runtime renders a
//! client frame: revisions never regress, a state-changing event carries the
//! coordinator state generation it was produced at, memberships persist only
//! for local sessions, and an unreferenced account projection disappears with
//! its last local session.

mod table;

use std::collections::BTreeSet;
use std::error::Error;
use std::fmt;

use agenc_relay_types::{
    AccountId, ChannelInstanceId, ChannelMode, InviteId, ModeDirection, Revision, ServerId, UserId,
};

use crate::federation::projection::{
    MODE_BIT_INVITE_ONLY, MODE_BIT_MODERATED, MODE_BIT_PRIVATE, MODE_BIT_SECRET,
    MODE_BIT_TOPIC_PROTECTED,
};
use crate::federation::record::{
    AccountRecord, ChannelDetailRecord, InviteRecord, InviteRemovalKind, MembershipRecord,
    ProjectedEvent, ProjectedModeChange, ProjectionKey, ProjectionRecord, SessionRecord,
};
use crate::{Principal, Visibility};
use table::Table;

/// Closed reasons an event or snapshot is refused as a fatal peer violation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReplicaError {
    /// The event names a session, channel, invite, or account this edge does
    /// not hold, or holds a duplicate.
    UnknownEntity,
    /// A home projection or membership was addressed to another edge.
    WrongHome,
    /// A revision regressed, jumped past the generation, or repeated
    /// inconsistently.
    Revision,
    /// A home-session revision was present or absent contrary to locality.
    HomeSessionRevision,
    /// A membership, invite, or child record referenced an absent parent.
    DanglingReference,
    /// A snapshot entry set was not unique and sorted.
    SnapshotOrder,
    /// A channel was hidden while it still had local children.
    ChildrenRemain,
    /// A record's fields violate a record invariant.
    InvalidRecord,
}

impl fmt::Display for ReplicaError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::UnknownEntity => "federation replica entity is unknown or duplicated",
            Self::WrongHome => "federation replica record belongs to another home edge",
            Self::Revision => "federation replica revision is inconsistent",
            Self::HomeSessionRevision => "federation replica home-session revision is inconsistent",
            Self::DanglingReference => "federation replica reference does not resolve",
            Self::SnapshotOrder => "federation snapshot entries are not unique and sorted",
            Self::ChildrenRemain => "federation channel hidden while local children remain",
            Self::InvalidRecord => "federation projection record violates an invariant",
        };
        formatter.write_str(message)
    }
}

impl Error for ReplicaError {}

/// What the runtime must render or clean up after one applied event.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ApplyOutcome {
    /// Local users that should receive client output for this event.
    pub local_recipients: BTreeSet<UserId>,
    /// Standing entries deleted by this event, for durable erase before ACK.
    pub removed: Vec<ProjectionKey>,
    /// Standing entries inserted or replaced by this event.
    pub upserted: Vec<ProjectionKey>,
}

/// The installed projection of one edge.
#[derive(Clone, Eq, PartialEq)]
pub struct EdgeReplica {
    local_server_id: ServerId,
    projection_generation: u64,
    sessions: Table<UserId, SessionRecord>,
    channels: Table<ChannelInstanceId, ChannelDetailRecord>,
    memberships: Table<(ChannelInstanceId, UserId), MembershipRecord>,
    invites: Table<(ChannelInstanceId, InviteId), InviteRecord>,
    accounts: Table<AccountId, AccountRecord>,
}

/// Where a set of entries comes from, which decides what it may lack.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum EntrySource {
    /// A snapshot of the coordinator, which lacks nothing.
    Snapshot,
    /// The rows of an edge that may have stopped between two events (see
    /// `install_recovered`).
    OwnRows,
}

impl EdgeReplica {
    /// Creates an empty replica for the given local edge identity.
    #[must_use]
    pub fn new(local_server_id: ServerId) -> Self {
        Self {
            local_server_id,
            projection_generation: 0,
            sessions: Table::default(),
            channels: Table::default(),
            memberships: Table::default(),
            invites: Table::default(),
            accounts: Table::default(),
        }
    }

    /// Returns the installed projection generation.
    #[must_use]
    pub const fn projection_generation(&self) -> u64 {
        self.projection_generation
    }

    /// Returns the number of standing entries.
    #[must_use]
    pub fn entry_count(&self) -> usize {
        self.sessions
            .len()
            .saturating_add(self.channels.len())
            .saturating_add(self.memberships.len())
            .saturating_add(self.invites.len())
            .saturating_add(self.accounts.len())
    }

    /// Returns one local session projection.
    #[must_use]
    pub fn session(&self, user_id: UserId) -> Option<&SessionRecord> {
        self.sessions.get(&user_id)
    }

    /// Returns one channel detail.
    #[must_use]
    pub fn channel(&self, channel_id: ChannelInstanceId) -> Option<&ChannelDetailRecord> {
        self.channels.get(&channel_id)
    }

    /// Returns one local membership.
    #[must_use]
    pub fn membership(
        &self,
        channel_id: ChannelInstanceId,
        user_id: UserId,
    ) -> Option<&MembershipRecord> {
        self.memberships.get(&(channel_id, user_id))
    }

    /// Returns one invite copy.
    #[must_use]
    pub fn invite(
        &self,
        channel_id: ChannelInstanceId,
        invite_id: InviteId,
    ) -> Option<&InviteRecord> {
        self.invites.get(&(channel_id, invite_id))
    }

    /// Returns one account projection.
    #[must_use]
    pub fn account(&self, account_id: AccountId) -> Option<&AccountRecord> {
        self.accounts.get(&account_id)
    }

    /// Iterates local members of a channel in User ID order.
    pub fn local_members(
        &self,
        channel_id: ChannelInstanceId,
    ) -> impl Iterator<Item = UserId> + '_ {
        self.memberships
            .keys_in(
                (channel_id, UserId::from_bytes([0; 16]))
                    ..=(channel_id, UserId::from_bytes([u8::MAX; 16])),
            )
            .map(|(_, user)| user)
    }

    /// Iterates the invites to a channel.
    fn invites_to(&self, channel_id: ChannelInstanceId) -> impl Iterator<Item = InviteId> + '_ {
        self.invites
            .keys_in(
                (channel_id, InviteId::from_bytes([0; 16]))
                    ..=(channel_id, InviteId::from_bytes([u8::MAX; 16])),
            )
            .map(|(_, invite)| invite)
    }

    /// Iterates the users of an account that have a session here.
    fn users_of(&self, account_id: AccountId) -> impl Iterator<Item = UserId> + '_ {
        self.sessions.keys_with(&account_id)
    }

    /// Returns the current record under one standing key.
    #[must_use]
    pub fn record(&self, key: &ProjectionKey) -> Option<ProjectionRecord> {
        match key.kind() {
            ProjectionKey::SESSION => {
                let user_id = UserId::from_bytes(key.primary().try_into().ok()?);
                let record = self.sessions.get(&user_id)?;
                Some(ProjectionRecord::Session(record.clone()))
            }
            ProjectionKey::CHANNEL_DETAIL => {
                let channel_id = ChannelInstanceId::from_bytes(key.primary().try_into().ok()?);
                let record = self.channels.get(&channel_id)?;
                Some(ProjectionRecord::ChannelDetail(record.clone()))
            }
            ProjectionKey::MEMBERSHIP => {
                let (channel_id, user_id) = child_of_channel(key)?;
                let key = (channel_id, UserId::from_bytes(user_id));
                Some(ProjectionRecord::Membership(*self.memberships.get(&key)?))
            }
            ProjectionKey::INVITE => {
                let (channel_id, invite_id) = child_of_channel(key)?;
                let key = (channel_id, InviteId::from_bytes(invite_id));
                Some(ProjectionRecord::Invite(*self.invites.get(&key)?))
            }
            ProjectionKey::ACCOUNT => {
                let account_id = AccountId::parse_wire_bytes(key.primary()).ok()?;
                Some(ProjectionRecord::Account(*self.accounts.get(&account_id)?))
            }
            _ => None,
        }
    }

    /// Iterates the channels this edge is entitled to.
    pub fn channels(&self) -> impl Iterator<Item = &ChannelDetailRecord> + '_ {
        self.channels.values()
    }

    /// Iterates the local sessions.
    pub fn sessions(&self) -> impl Iterator<Item = &SessionRecord> + '_ {
        self.sessions.values()
    }

    /// Iterates every channel a local user belongs to.
    pub fn channels_of(&self, user_id: UserId) -> impl Iterator<Item = ChannelInstanceId> + '_ {
        self.memberships
            .keys_with(&user_id)
            .map(|(channel_id, _)| channel_id)
    }

    /// Iterates every standing entry in snapshot order.
    pub fn entries(&self) -> impl Iterator<Item = ProjectionRecord> + '_ {
        let sessions = self
            .sessions
            .values()
            .cloned()
            .map(ProjectionRecord::Session);
        let channels = self
            .channels
            .values()
            .cloned()
            .map(ProjectionRecord::ChannelDetail);
        let memberships = self
            .memberships
            .values()
            .copied()
            .map(ProjectionRecord::Membership);
        let invites = self.invites.values().copied().map(ProjectionRecord::Invite);
        let accounts = self
            .accounts
            .values()
            .copied()
            .map(ProjectionRecord::Account);
        sessions
            .chain(channels)
            .chain(memberships)
            .chain(invites)
            .chain(accounts)
    }

    /// Installs a complete verified snapshot as the new generation.
    ///
    /// Entries must be unique and sorted by key; every reference must
    /// resolve within the set; no membership or session may belong to another
    /// home; no account may be unreferenced; and every channel must be one
    /// this edge is entitled to, which is what a coordinator snapshot always
    /// is.
    pub fn install(
        &mut self,
        projection_generation: u64,
        entries: Vec<ProjectionRecord>,
    ) -> Result<(), ReplicaError> {
        self.install_checked(projection_generation, entries, EntrySource::Snapshot)
    }

    /// Installs the generation this edge already holds, rebuilt from its own
    /// durable rows.
    ///
    /// An edge stores each event by itself, so it may have stopped between two
    /// events of one change. Three things that no snapshot contains are
    /// therefore allowed here:
    ///
    /// - a channel without a local member or an invitation, because
    ///   `ChannelVisible` comes before `MemberJoined` and `ChannelHidden` after
    ///   the last member has gone;
    /// - a session whose account record is still to come, because
    ///   `SessionVisible` comes before `AccountStateChanged`;
    /// - an invitation whose target has no session, because `SessionHidden`
    ///   comes before `InviteRemoved`, and before the session that replaces the
    ///   closed one.
    ///
    /// Every other rule of a snapshot holds.
    pub fn install_recovered(
        &mut self,
        projection_generation: u64,
        entries: Vec<ProjectionRecord>,
    ) -> Result<(), ReplicaError> {
        self.install_checked(projection_generation, entries, EntrySource::OwnRows)
    }

    fn install_checked(
        &mut self,
        projection_generation: u64,
        entries: Vec<ProjectionRecord>,
        source: EntrySource,
    ) -> Result<(), ReplicaError> {
        let mut candidate = Self::new(self.local_server_id);
        candidate.projection_generation = projection_generation;
        let mut previous: Option<ProjectionKey> = None;
        for entry in entries {
            let key = entry.key();
            if previous.as_ref().is_some_and(|prior| prior >= &key) {
                return Err(ReplicaError::SnapshotOrder);
            }
            previous = Some(key);
            candidate.load(entry)?;
        }
        candidate.validate_from(source)?;
        *self = candidate;
        Ok(())
    }

    /// Checks every record and snapshot structural invariant.
    pub fn validate(&self) -> Result<(), ReplicaError> {
        self.validate_from(EntrySource::Snapshot)
    }

    fn validate_from(&self, source: EntrySource) -> Result<(), ReplicaError> {
        self.validate_sessions(source)?;
        self.validate_children(source)?;
        if source == EntrySource::Snapshot {
            for channel_id in self.channels.keys() {
                if !self.has_entitlement(*channel_id) {
                    return Err(ReplicaError::DanglingReference);
                }
            }
        }
        for account_id in self.accounts.keys() {
            if !self.hosts_principal(Principal::Account(*account_id)) {
                return Err(ReplicaError::DanglingReference);
            }
        }
        Ok(())
    }

    fn validate_sessions(&self, source: EntrySource) -> Result<(), ReplicaError> {
        for session in self.sessions.values() {
            if session.home_server_id != self.local_server_id {
                return Err(ReplicaError::WrongHome);
            }
            validate_session(session)?;
            if let Some((account_id, generation)) = session.account {
                match self.accounts.get(&account_id) {
                    Some(account) if account.account_session_generation != generation => {
                        return Err(ReplicaError::InvalidRecord);
                    }
                    None if source == EntrySource::Snapshot => {
                        return Err(ReplicaError::DanglingReference);
                    }
                    _ => {}
                }
            }
        }
        Ok(())
    }

    /// Every membership and invite is keyed by its own record identifiers at
    /// insertion, so only the references they carry can dangle.
    fn validate_children(&self, source: EntrySource) -> Result<(), ReplicaError> {
        for (channel_id, user_id) in self.memberships.keys() {
            if !self.channels.contains_key(channel_id) || !self.sessions.contains_key(user_id) {
                return Err(ReplicaError::DanglingReference);
            }
        }
        self.validate_invites(source)
    }

    fn validate_invites(&self, source: EntrySource) -> Result<(), ReplicaError> {
        for (channel_id, invite) in self
            .invites
            .iter()
            .map(|((channel, _), invite)| (channel, invite))
        {
            let target_missing =
                source == EntrySource::Snapshot && !self.hosts_principal(invite.target);
            if target_missing || !self.channels.contains_key(channel_id) {
                return Err(ReplicaError::DanglingReference);
            }
        }
        Ok(())
    }

    /// Applies one ordered event from the active generation.
    ///
    /// `coordinator_state_generation` is the event's generation; a
    /// state-changing event must carry it as the resulting revision.
    ///
    /// The changes can be taken back until they are kept. An event that is
    /// refused may have changed something already.
    pub fn apply(
        &mut self,
        event: &ProjectedEvent,
        coordinator_state_generation: u64,
    ) -> Result<ApplyOutcome, ReplicaError> {
        let generation =
            Revision::new(coordinator_state_generation).map_err(|_| ReplicaError::Revision)?;
        let mut outcome = ApplyOutcome::default();
        match event {
            ProjectedEvent::SessionVisible(view) => self.apply_session_view(
                view.home_projection.as_ref(),
                view.source.user_id,
                &mut outcome,
            )?,
            ProjectedEvent::SessionHidden {
                source, channels, ..
            } => self.apply_session_hidden(source.user_id, channels, generation, &mut outcome)?,
            ProjectedEvent::NicknameChanged { view, .. }
            | ProjectedEvent::AwayChanged { view, .. }
            | ProjectedEvent::DisplayNameChanged { view, .. }
            | ProjectedEvent::AccountLabelChanged(view) => {
                self.apply_session_view(
                    view.home_projection.as_ref(),
                    view.source.user_id,
                    &mut outcome,
                )?;
                for channel_id in &view.channels {
                    if !self.channels.contains_key(channel_id) {
                        return Err(ReplicaError::UnknownEntity);
                    }
                    let members = self.local_members(*channel_id);
                    outcome.local_recipients.extend(members);
                }
            }
            ProjectedEvent::ChannelVisible(detail) => {
                if self.channels.contains_key(&detail.channel_id) {
                    return Err(ReplicaError::UnknownEntity);
                }
                validate_detail(detail)?;
                outcome
                    .upserted
                    .push(ProjectionKey::channel_detail(detail.channel_id));
                self.channels.insert(detail.channel_id, detail.clone());
            }
            ProjectedEvent::ChannelHidden {
                channel_id,
                last_revision,
            } => {
                self.expect_channel_revision(
                    *channel_id,
                    *last_revision,
                    generation,
                    false,
                    &mut outcome,
                )?;
                if self.has_entitlement(*channel_id) {
                    return Err(ReplicaError::ChildrenRemain);
                }
                self.channels.remove(channel_id);
                outcome
                    .removed
                    .push(ProjectionKey::channel_detail(*channel_id));
            }
            ProjectedEvent::MemberJoined {
                view,
                home_session_revision,
                ..
            } => {
                let channel_id = view.membership.channel_id;
                let user_id = view.membership.user_id;
                self.expect_channel_revision(
                    channel_id,
                    view.membership.membership_revision,
                    generation,
                    true,
                    &mut outcome,
                )?;
                self.advance_home_session(
                    user_id,
                    *home_session_revision,
                    generation,
                    &mut outcome,
                )?;
                if self.sessions.contains_key(&user_id) {
                    if self.memberships.contains_key(&(channel_id, user_id)) {
                        return Err(ReplicaError::UnknownEntity);
                    }
                    self.memberships
                        .insert((channel_id, user_id), view.membership);
                    outcome
                        .upserted
                        .push(ProjectionKey::membership(channel_id, user_id));
                }
                outcome
                    .local_recipients
                    .extend(self.local_members(channel_id));
            }
            ProjectedEvent::MemberParted {
                channel_id,
                source,
                resulting_revision,
                home_session_revision,
                ..
            } => {
                outcome
                    .local_recipients
                    .extend(self.local_members(*channel_id));
                self.expect_channel_revision(
                    *channel_id,
                    *resulting_revision,
                    generation,
                    true,
                    &mut outcome,
                )?;
                self.advance_home_session(
                    source.user_id,
                    *home_session_revision,
                    generation,
                    &mut outcome,
                )?;
                self.remove_membership(*channel_id, source.user_id, &mut outcome);
            }
            ProjectedEvent::Kicked {
                channel_id,
                target,
                resulting_revision,
                target_home_session_revision,
                ..
            } => {
                outcome
                    .local_recipients
                    .extend(self.local_members(*channel_id));
                self.expect_channel_revision(
                    *channel_id,
                    *resulting_revision,
                    generation,
                    true,
                    &mut outcome,
                )?;
                self.advance_home_session(
                    target.user_id,
                    *target_home_session_revision,
                    generation,
                    &mut outcome,
                )?;
                self.remove_membership(*channel_id, target.user_id, &mut outcome);
            }
            ProjectedEvent::ChannelModesChanged {
                channel_id,
                resulting_revision,
                changes,
                ..
            } => {
                self.expect_channel_revision(
                    *channel_id,
                    *resulting_revision,
                    generation,
                    true,
                    &mut outcome,
                )?;
                self.apply_mode_changes(*channel_id, changes, &mut outcome)?;
                outcome
                    .local_recipients
                    .extend(self.local_members(*channel_id));
            }
            ProjectedEvent::TopicChanged {
                channel_id,
                resulting_revision,
                ..
            } => {
                self.expect_channel_revision(
                    *channel_id,
                    *resulting_revision,
                    generation,
                    true,
                    &mut outcome,
                )?;
                outcome
                    .local_recipients
                    .extend(self.local_members(*channel_id));
            }
            ProjectedEvent::Invited {
                channel_id,
                invite_id,
                resulting_revision,
                local_projection,
                ..
            } => {
                // An older invite only follows a session of its account to
                // this edge: the channel has heard of it.
                if local_projection.is_none_or(|record| record.creation_revision == generation) {
                    outcome
                        .local_recipients
                        .extend(self.local_members(*channel_id));
                }
                if let Some(record) = local_projection {
                    if record.channel_id != *channel_id || record.invite_id != *invite_id {
                        return Err(ReplicaError::InvalidRecord);
                    }
                    if !self.channels.contains_key(channel_id)
                        || !self.hosts_principal(record.target)
                    {
                        return Err(ReplicaError::DanglingReference);
                    }
                    if self.invites.contains_key(&(*channel_id, *invite_id)) {
                        return Err(ReplicaError::UnknownEntity);
                    }
                    self.bump_channel_revision(
                        *channel_id,
                        *resulting_revision,
                        generation,
                        &mut outcome,
                    )?;
                    self.invites.insert((*channel_id, *invite_id), *record);
                    outcome
                        .upserted
                        .push(ProjectionKey::invite(*channel_id, *invite_id));
                    outcome
                        .local_recipients
                        .extend(self.principal_users(record.target));
                } else {
                    // The invite advanced the channel on the coordinator, so a
                    // member edge that hosts no target still takes the revision.
                    self.bump_channel_revision(
                        *channel_id,
                        *resulting_revision,
                        generation,
                        &mut outcome,
                    )?;
                }
            }
            ProjectedEvent::InviteRemoved {
                channel_id,
                invite_id,
                resulting_revision,
                kind,
            } => {
                let record = *self
                    .invites
                    .get(&(*channel_id, *invite_id))
                    .ok_or(ReplicaError::UnknownEntity)?;
                self.invites.remove(&(*channel_id, *invite_id));
                if *kind == InviteRemovalKind::ProjectionHidden {
                    self.expect_channel_revision(
                        *channel_id,
                        *resulting_revision,
                        generation,
                        false,
                        &mut outcome,
                    )?;
                } else {
                    self.expect_channel_revision(
                        *channel_id,
                        *resulting_revision,
                        generation,
                        true,
                        &mut outcome,
                    )?;
                }
                outcome
                    .removed
                    .push(ProjectionKey::invite(*channel_id, *invite_id));
                outcome
                    .local_recipients
                    .extend(self.principal_users(record.target));
            }
            ProjectedEvent::MessageDelivered(message) => match &message.target {
                crate::federation::record::DeliveryTarget::Channel(channel_id) => {
                    let detail = self
                        .channels
                        .get(channel_id)
                        .ok_or(ReplicaError::UnknownEntity)?;
                    if detail.channel_revision != message.target_revision {
                        return Err(ReplicaError::Revision);
                    }
                    outcome
                        .local_recipients
                        .extend(self.local_members(*channel_id));
                }
                crate::federation::record::DeliveryTarget::User(user_id, _) => {
                    if self.sessions.contains_key(user_id) {
                        outcome.local_recipients.insert(*user_id);
                    }
                    if self.sessions.contains_key(&message.sender.user_id) {
                        outcome.local_recipients.insert(message.sender.user_id);
                    }
                }
            },
            ProjectedEvent::ChannelDestroyed {
                channel_id,
                final_revision,
            } => {
                self.expect_channel_revision(
                    *channel_id,
                    *final_revision,
                    generation,
                    true,
                    &mut outcome,
                )?;
                outcome
                    .local_recipients
                    .extend(self.local_members(*channel_id));
                let members: Vec<UserId> = self.local_members(*channel_id).collect();
                for user_id in members {
                    self.remove_membership(*channel_id, user_id, &mut outcome);
                }
                let invites: Vec<InviteId> = self.invites_to(*channel_id).collect();
                for invite_id in invites {
                    self.invites.remove(&(*channel_id, invite_id));
                    outcome
                        .removed
                        .push(ProjectionKey::invite(*channel_id, invite_id));
                }
                self.channels.remove(channel_id);
                outcome
                    .removed
                    .push(ProjectionKey::channel_detail(*channel_id));
            }
            ProjectedEvent::ChannelPolicyChanged(detail) => {
                let existing = self
                    .channels
                    .get(&detail.channel_id)
                    .ok_or(ReplicaError::UnknownEntity)?;
                if detail.channel_revision.get() < existing.channel_revision.get()
                    || detail.channel_revision != generation
                {
                    return Err(ReplicaError::Revision);
                }
                validate_detail(detail)?;
                self.channels.insert(detail.channel_id, detail.clone());
                outcome
                    .upserted
                    .push(ProjectionKey::channel_detail(detail.channel_id));
                outcome
                    .local_recipients
                    .extend(self.local_members(detail.channel_id));
            }
            ProjectedEvent::AccountStateChanged(record) => {
                if !self.hosts_principal(Principal::Account(record.account_id)) {
                    return Err(ReplicaError::DanglingReference);
                }
                if let Some(existing) = self.accounts.get(&record.account_id)
                    && existing.account_revision.get() > record.account_revision.get()
                {
                    return Err(ReplicaError::Revision);
                }
                self.accounts.insert(record.account_id, *record);
                outcome
                    .upserted
                    .push(ProjectionKey::account(record.account_id));
                outcome
                    .local_recipients
                    .extend(self.principal_users(Principal::Account(record.account_id)));
            }
            ProjectedEvent::PresenceChanged(change) => {
                if !change
                    .watchers
                    .iter()
                    .all(|watcher| self.sessions.contains_key(watcher))
                {
                    return Err(ReplicaError::UnknownEntity);
                }
                outcome.local_recipients.extend(&change.watchers);
            }
        }
        // A row removed by this event supersedes its earlier revision bump.
        // Several effects may update the same surviving row; persist it once.
        outcome
            .upserted
            .retain(|key| !outcome.removed.contains(key));
        outcome.upserted.sort_unstable();
        outcome.upserted.dedup();
        Ok(outcome)
    }

    /// Makes the changes of all events since the last call permanent.
    pub fn keep(&mut self) {
        self.sessions.keep();
        self.channels.keep();
        self.memberships.keep();
        self.invites.keep();
        self.accounts.keep();
    }

    /// Takes back the changes of all events since the last [`Self::keep`].
    pub fn take_back(&mut self) {
        self.sessions.take_back();
        self.channels.take_back();
        self.memberships.take_back();
        self.invites.take_back();
        self.accounts.take_back();
    }

    fn load(&mut self, entry: ProjectionRecord) -> Result<(), ReplicaError> {
        match entry {
            ProjectionRecord::Session(record) => {
                validate_session(&record)?;
                self.sessions.load(record.user_id, record);
            }
            ProjectionRecord::ChannelDetail(record) => {
                validate_detail(&record)?;
                self.channels.load(record.channel_id, record);
            }
            ProjectionRecord::Membership(record) => {
                self.memberships
                    .load((record.channel_id, record.user_id), record);
            }
            ProjectionRecord::Invite(record) => {
                self.invites
                    .load((record.channel_id, record.invite_id), record);
            }
            ProjectionRecord::Account(record) => {
                if record.account_session_generation.get() == 0
                    || record.account_revision.get() == 0
                {
                    return Err(ReplicaError::InvalidRecord);
                }
                self.accounts.load(record.account_id, record);
            }
        }
        Ok(())
    }

    fn hosts_principal(&self, principal: Principal) -> bool {
        match principal {
            Principal::Guest(user_id) => self.sessions.contains_key(&user_id),
            Principal::Account(account_id) => self.users_of(account_id).next().is_some(),
        }
    }

    fn principal_users(&self, principal: Principal) -> Vec<UserId> {
        match principal {
            Principal::Guest(user_id) => self
                .sessions
                .contains_key(&user_id)
                .then_some(user_id)
                .into_iter()
                .collect(),
            Principal::Account(account_id) => self.users_of(account_id).collect(),
        }
    }

    fn has_entitlement(&self, channel_id: ChannelInstanceId) -> bool {
        self.local_members(channel_id).next().is_some()
            || self.invites_to(channel_id).next().is_some()
    }

    fn apply_session_view(
        &mut self,
        home_projection: Option<&SessionRecord>,
        user_id: UserId,
        outcome: &mut ApplyOutcome,
    ) -> Result<(), ReplicaError> {
        let Some(record) = home_projection else {
            if self.sessions.contains_key(&user_id) {
                return Err(ReplicaError::HomeSessionRevision);
            }
            return Ok(());
        };
        self.check_home_record(record, user_id)?;
        self.sessions.insert(user_id, record.clone());
        outcome.upserted.push(ProjectionKey::session(user_id));
        outcome.local_recipients.insert(user_id);
        Ok(())
    }

    /// Checks identity, home, invariants, revision monotonicity, and the
    /// account of one incoming home projection. A session keeps its account.
    fn check_home_record(
        &self,
        record: &SessionRecord,
        user_id: UserId,
    ) -> Result<(), ReplicaError> {
        if record.user_id != user_id {
            return Err(ReplicaError::InvalidRecord);
        }
        if record.home_server_id != self.local_server_id {
            return Err(ReplicaError::WrongHome);
        }
        validate_session(record)?;
        if let Some(existing) = self.sessions.get(&user_id) {
            if existing.session_revision.get() > record.session_revision.get() {
                return Err(ReplicaError::Revision);
            }
            if existing.account != record.account {
                return Err(ReplicaError::InvalidRecord);
            }
        }
        if let Some((account_id, generation)) = record.account
            && let Some(account) = self.accounts.get(&account_id)
            && account.account_session_generation != generation
        {
            return Err(ReplicaError::InvalidRecord);
        }
        Ok(())
    }

    fn apply_session_hidden(
        &mut self,
        user_id: UserId,
        channels: &[(ChannelInstanceId, Revision)],
        generation: Revision,
        outcome: &mut ApplyOutcome,
    ) -> Result<(), ReplicaError> {
        let mut previous: Option<ChannelInstanceId> = None;
        for (channel_id, revision) in channels {
            if previous.is_some_and(|prior| prior >= *channel_id) {
                return Err(ReplicaError::SnapshotOrder);
            }
            previous = Some(*channel_id);
            self.expect_channel_revision(*channel_id, *revision, generation, true, outcome)?;
            outcome
                .local_recipients
                .extend(self.local_members(*channel_id));
        }
        let Some(session) = self.sessions.get(&user_id) else {
            return Ok(());
        };
        let account = session.account;
        self.sessions.remove(&user_id);
        outcome.removed.push(ProjectionKey::session(user_id));
        let joined: Vec<ChannelInstanceId> = self.channels_of(user_id).collect();
        for channel_id in joined {
            if !channels.iter().any(|(listed, _)| *listed == channel_id) {
                return Err(ReplicaError::DanglingReference);
            }
            self.memberships.remove(&(channel_id, user_id));
            outcome
                .removed
                .push(ProjectionKey::membership(channel_id, user_id));
        }
        if let Some((account_id, _)) = account {
            self.drop_unreferenced_account(account_id, outcome);
        }
        Ok(())
    }

    fn drop_unreferenced_account(&mut self, account_id: AccountId, outcome: &mut ApplyOutcome) {
        if self.hosts_principal(Principal::Account(account_id)) {
            return;
        }
        if self.accounts.remove(&account_id) {
            outcome.removed.push(ProjectionKey::account(account_id));
        }
    }

    fn remove_membership(
        &mut self,
        channel_id: ChannelInstanceId,
        user_id: UserId,
        outcome: &mut ApplyOutcome,
    ) {
        if self.memberships.remove(&(channel_id, user_id)) {
            outcome
                .removed
                .push(ProjectionKey::membership(channel_id, user_id));
        }
    }

    /// Checks the carried revision against the installed detail: a
    /// state-changing event carries the generation and never regresses; a
    /// non-changing copy repeats the installed value.
    fn expect_channel_revision(
        &mut self,
        channel_id: ChannelInstanceId,
        carried: Revision,
        generation: Revision,
        state_changing: bool,
        outcome: &mut ApplyOutcome,
    ) -> Result<(), ReplicaError> {
        if state_changing {
            return self.bump_channel_revision(channel_id, carried, generation, outcome);
        }
        let detail = self
            .channels
            .get(&channel_id)
            .ok_or(ReplicaError::UnknownEntity)?;
        if carried != detail.channel_revision && carried != generation {
            return Err(ReplicaError::Revision);
        }
        Ok(())
    }

    fn bump_channel_revision(
        &mut self,
        channel_id: ChannelInstanceId,
        carried: Revision,
        generation: Revision,
        outcome: &mut ApplyOutcome,
    ) -> Result<(), ReplicaError> {
        let detail = self
            .channels
            .get(&channel_id)
            .ok_or(ReplicaError::UnknownEntity)?;
        if carried.get() < detail.channel_revision.get() {
            return Err(ReplicaError::Revision);
        }
        if carried != generation && carried != detail.channel_revision {
            return Err(ReplicaError::Revision);
        }
        if detail.channel_revision != carried {
            let mut detail = detail.clone();
            detail.channel_revision = carried;
            self.channels.insert(channel_id, detail);
            outcome
                .upserted
                .push(ProjectionKey::channel_detail(channel_id));
        }
        Ok(())
    }

    fn advance_home_session(
        &mut self,
        user_id: UserId,
        home_session_revision: Option<Revision>,
        generation: Revision,
        outcome: &mut ApplyOutcome,
    ) -> Result<(), ReplicaError> {
        match (self.sessions.get(&user_id), home_session_revision) {
            (Some(session), Some(revision)) => {
                if revision.get() < session.session_revision.get() || revision != generation {
                    return Err(ReplicaError::HomeSessionRevision);
                }
                if session.session_revision != revision {
                    let mut session = session.clone();
                    session.session_revision = revision;
                    self.sessions.insert(user_id, session);
                    outcome.upserted.push(ProjectionKey::session(user_id));
                }
                Ok(())
            }
            (None, None) => Ok(()),
            _ => Err(ReplicaError::HomeSessionRevision),
        }
    }

    fn apply_mode_changes(
        &mut self,
        channel_id: ChannelInstanceId,
        changes: &[ProjectedModeChange],
        outcome: &mut ApplyOutcome,
    ) -> Result<(), ReplicaError> {
        if !self.channels.contains_key(&channel_id) {
            return Err(ReplicaError::UnknownEntity);
        }
        for change in changes {
            self.apply_mode_change(channel_id, change, outcome)?;
        }
        outcome
            .upserted
            .push(ProjectionKey::channel_detail(channel_id));
        Ok(())
    }

    fn apply_mode_change(
        &mut self,
        channel_id: ChannelInstanceId,
        change: &ProjectedModeChange,
        outcome: &mut ApplyOutcome,
    ) -> Result<(), ReplicaError> {
        match change {
            ProjectedModeChange::Simple { direction, mode } => {
                self.apply_simple_mode(channel_id, *direction, *mode)
            }
            ProjectedModeChange::Prefix { view, .. } => {
                if view.membership.channel_id != channel_id {
                    return Err(ReplicaError::InvalidRecord);
                }
                let key = (channel_id, view.membership.user_id);
                if let Some(existing) = self.memberships.get(&key) {
                    // Only the role changes. When a member joined decides which
                    // messages of the past it may read.
                    let changed = MembershipRecord {
                        role: view.membership.role,
                        ..*existing
                    };
                    if view.membership != changed {
                        return Err(ReplicaError::InvalidRecord);
                    }
                    self.memberships.insert(key, changed);
                    outcome.upserted.push(ProjectionKey::membership(
                        channel_id,
                        view.membership.user_id,
                    ));
                }
                Ok(())
            }
            ProjectedModeChange::List { .. }
            | ProjectedModeChange::Key { .. }
            | ProjectedModeChange::Limit { .. } => Ok(()),
        }
    }

    fn apply_simple_mode(
        &mut self,
        channel_id: ChannelInstanceId,
        direction: ModeDirection,
        mode: ChannelMode,
    ) -> Result<(), ReplicaError> {
        let bit = simple_bit(mode).ok_or(ReplicaError::InvalidRecord)?;
        let mut detail = self
            .channels
            .get(&channel_id)
            .ok_or(ReplicaError::UnknownEntity)?
            .clone();
        match direction {
            ModeDirection::Add => {
                if HIDING_BITS & bit != 0 {
                    detail.simple_mode_bits &= !HIDING_BITS;
                }
                detail.simple_mode_bits |= bit;
            }
            ModeDirection::Remove => detail.simple_mode_bits &= !bit,
        }
        detail.visibility = visibility_of(detail.simple_mode_bits);
        self.channels.insert(channel_id, detail);
        Ok(())
    }
}

/// The channel and the second half of the key of a record below it.
fn child_of_channel(key: &ProjectionKey) -> Option<(ChannelInstanceId, [u8; 16])> {
    let (channel_id, child) = key.primary().split_first_chunk()?;
    Some((
        ChannelInstanceId::from_bytes(*channel_id),
        child.try_into().ok()?,
    ))
}

/// A channel is unlisted or secret, never both.
const HIDING_BITS: u16 = MODE_BIT_PRIVATE | MODE_BIT_SECRET;

const fn visibility_of(simple_mode_bits: u16) -> Visibility {
    if simple_mode_bits & MODE_BIT_SECRET != 0 {
        Visibility::Secret
    } else if simple_mode_bits & MODE_BIT_PRIVATE != 0 {
        Visibility::Unlisted
    } else {
        Visibility::Listed
    }
}

const fn simple_bit(mode: ChannelMode) -> Option<u16> {
    match mode {
        ChannelMode::InviteOnly => Some(MODE_BIT_INVITE_ONLY),
        ChannelMode::Moderated => Some(MODE_BIT_MODERATED),
        ChannelMode::Private => Some(MODE_BIT_PRIVATE),
        ChannelMode::Secret => Some(MODE_BIT_SECRET),
        ChannelMode::TopicProtected => Some(MODE_BIT_TOPIC_PROTECTED),
        _ => None,
    }
}

fn validate_session(record: &SessionRecord) -> Result<(), ReplicaError> {
    match record.account {
        Some((_, generation)) if generation.get() == 0 => Err(ReplicaError::InvalidRecord),
        None if record.account_label.is_some() => Err(ReplicaError::InvalidRecord),
        _ => Ok(()),
    }
}

fn validate_detail(record: &ChannelDetailRecord) -> Result<(), ReplicaError> {
    let bits = record.simple_mode_bits;
    if bits & (1 << 2) == 0
        || bits > 0b11_1111
        || bits & HIDING_BITS == HIDING_BITS
        || record.visibility != visibility_of(bits)
    {
        return Err(ReplicaError::InvalidRecord);
    }
    if record.channel_revision.get() == 0 {
        return Err(ReplicaError::InvalidRecord);
    }
    Ok(())
}

#[cfg(test)]
#[path = "tests/replica.rs"]
mod tests;
