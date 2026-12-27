//! An edge's copy of what its clients can see.
//!
//! A snapshot fills the copy, and the events of the coordinator change it. Each event is checked
//! against the copy, so an edge finds out when the two do not fit together any more: revisions never
//! go back, a change has the state revision of the coordinator, and nothing is changed that is not
//! there. An account goes with its last session on this edge.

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
    ProjectedEvent, ProjectedModeChange, ProjectionKey, ProjectionRecord, SessionEventView,
    SessionRecord, SourceView,
};
use crate::{Principal, Visibility};
use table::Table;

/// Why an event does not fit the copy, or why entries are no copy.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReplicaError {
    /// An event is about something that the edge does not have, or brings what it has already.
    UnknownEntity,
    /// A session belongs to another edge.
    WrongHome,
    /// A revision is older than the one in the copy, or neither that one nor the one of the change.
    Revision,
    /// The new revision of a session does not fit, is missing, or is there for a session of another
    /// edge.
    HomeSessionRevision,
    /// An entry needs another one that is not there: a membership its channel, for example.
    DanglingReference,
    /// The entries of a snapshot are not sorted, or one is there twice.
    SnapshotOrder,
    /// A channel is to go, but somebody of this edge is in it or invited to it.
    ChildrenRemain,
    /// An entry contradicts itself or another one.
    InvalidRecord,
}

impl fmt::Display for ReplicaError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::UnknownEntity => "an entry is missing, or is there already",
            Self::WrongHome => "a session belongs to another edge",
            Self::Revision => "a revision does not fit",
            Self::HomeSessionRevision => "the revision of a session does not fit",
            Self::DanglingReference => "an entry needs another one that is not there",
            Self::SnapshotOrder => "the entries are not in order",
            Self::ChildrenRemain => "a channel cannot go while somebody is in it or invited",
            Self::InvalidRecord => "an entry contradicts itself or another one",
        };
        formatter.write_str(message)
    }
}

impl Error for ReplicaError {}

/// What an event has done.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ApplyOutcome {
    /// The users of this edge who may read a line about it.
    pub local_recipients: BTreeSet<UserId>,
    /// The entries that are gone.
    pub removed: Vec<ProjectionKey>,
    /// The entries that are new or have changed.
    pub upserted: Vec<ProjectionKey>,
}

/// The copy of an edge.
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
    /// The rows of an edge that may have stopped between two events (see `install_recovered`).
    OwnRows,
}

impl EdgeReplica {
    /// An empty copy for this edge.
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

    /// The projection generation of the copy, or 0 if there has been no snapshot.
    #[must_use]
    pub const fn projection_generation(&self) -> u64 {
        self.projection_generation
    }

    /// How many entries the copy has.
    #[must_use]
    pub fn entry_count(&self) -> usize {
        self.sessions
            .len()
            .saturating_add(self.channels.len())
            .saturating_add(self.memberships.len())
            .saturating_add(self.invites.len())
            .saturating_add(self.accounts.len())
    }

    /// The session of a user who is connected to this edge.
    #[must_use]
    pub fn session(&self, user_id: UserId) -> Option<&SessionRecord> {
        self.sessions.get(&user_id)
    }

    /// A channel with members of this edge, or with invitations for them.
    #[must_use]
    pub fn channel(&self, channel_id: ChannelInstanceId) -> Option<&ChannelDetailRecord> {
        self.channels.get(&channel_id)
    }

    /// The membership of a user of this edge.
    #[must_use]
    pub fn membership(
        &self,
        channel_id: ChannelInstanceId,
        user_id: UserId,
    ) -> Option<&MembershipRecord> {
        self.memberships.get(&(channel_id, user_id))
    }

    /// The members of a channel who are connected to this edge.
    fn local_members(&self, channel_id: ChannelInstanceId) -> impl Iterator<Item = UserId> + '_ {
        self.memberships
            .keys_in(
                (channel_id, UserId::from_bytes([0; 16]))
                    ..=(channel_id, UserId::from_bytes([u8::MAX; 16])),
            )
            .map(|(_, user)| user)
    }

    /// The invitations to a channel.
    fn invites_to(&self, channel_id: ChannelInstanceId) -> impl Iterator<Item = InviteId> + '_ {
        self.invites
            .keys_in(
                (channel_id, InviteId::from_bytes([0; 16]))
                    ..=(channel_id, InviteId::from_bytes([u8::MAX; 16])),
            )
            .map(|(_, invite)| invite)
    }

    /// The users of an account who are connected to this edge.
    fn users_of(&self, account_id: AccountId) -> impl Iterator<Item = UserId> + '_ {
        self.sessions.keys_with(&account_id)
    }

    /// The entry with this key.
    #[must_use]
    pub fn record(&self, key: &ProjectionKey) -> Option<ProjectionRecord> {
        Some(match key {
            ProjectionKey::Session(user) => {
                ProjectionRecord::Session(self.sessions.get(user)?.clone())
            }
            ProjectionKey::ChannelDetail(channel) => {
                ProjectionRecord::ChannelDetail(self.channels.get(channel)?.clone())
            }
            ProjectionKey::Membership(channel, user) => {
                ProjectionRecord::Membership(*self.memberships.get(&(*channel, *user))?)
            }
            ProjectionKey::Invite(channel, invite) => {
                ProjectionRecord::Invite(*self.invites.get(&(*channel, *invite))?)
            }
            ProjectionKey::Account(account) => {
                ProjectionRecord::Account(*self.accounts.get(account)?)
            }
        })
    }

    /// All sessions of this edge.
    pub fn sessions(&self) -> impl Iterator<Item = &SessionRecord> + '_ {
        self.sessions.values()
    }

    /// The channels in which a user is a member.
    fn channels_of(&self, user_id: UserId) -> impl Iterator<Item = ChannelInstanceId> + '_ {
        self.memberships
            .keys_with(&user_id)
            .map(|(channel_id, _)| channel_id)
    }

    /// All entries, in the order of a snapshot.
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

    /// Puts a snapshot in the place of the copy.
    ///
    /// Its entries are sorted, and none is there twice. All sessions are of this edge, and whatever
    /// an entry names is there as well. A channel is there only for a member or an invitation, and an
    /// account only for a session.
    pub fn install(
        &mut self,
        projection_generation: u64,
        entries: Vec<ProjectionRecord>,
    ) -> Result<(), ReplicaError> {
        self.install_checked(projection_generation, entries, EntrySource::Snapshot)
    }

    /// Fills the copy from the rows of this edge.
    ///
    /// The edge may have stopped between two events of one change. So its rows can have three things
    /// that no snapshot has:
    ///
    /// - a channel without a member or an invitation, because `ChannelVisible` comes before
    ///   `MemberJoined`, and `ChannelHidden` after the last member has gone;
    /// - a session without its account, because `SessionVisible` comes before `AccountStateChanged`;
    /// - an invitation for somebody without a session, because `SessionHidden` comes before
    ///   `InviteRemoved`, and before the session that takes the place of the old one.
    ///
    /// All other rules of a snapshot hold.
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
            if previous.is_some_and(|previous| previous >= key) {
                return Err(ReplicaError::SnapshotOrder);
            }
            previous = Some(key);
            candidate.load(entry)?;
        }
        candidate.validate(source)?;
        *self = candidate;
        Ok(())
    }

    fn validate(&self, source: EntrySource) -> Result<(), ReplicaError> {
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

    /// Changes the copy with the next event. `coordinator_state_generation` is the revision of the
    /// change that the event tells about.
    ///
    /// What it does can be taken back until it is kept. An event that is refused may have changed
    /// something already.
    pub fn apply(
        &mut self,
        event: &ProjectedEvent,
        coordinator_state_generation: u64,
    ) -> Result<ApplyOutcome, ReplicaError> {
        let generation = Revision::new(coordinator_state_generation);
        let mut outcome = ApplyOutcome::default();
        match event {
            ProjectedEvent::SessionVisible(view) => self.apply_session_view(view, &mut outcome)?,
            ProjectedEvent::SessionHidden {
                source, channels, ..
            } => self.apply_session_hidden(source.user_id, channels, generation, &mut outcome)?,
            ProjectedEvent::NicknameChanged { view, .. }
            | ProjectedEvent::AwayChanged { view, .. }
            | ProjectedEvent::DisplayNameChanged { view, .. }
            | ProjectedEvent::AccountLabelChanged(view) => {
                self.apply_session_view(view, &mut outcome)?;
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
                    .push(ProjectionKey::ChannelDetail(detail.channel_id));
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
                    .push(ProjectionKey::ChannelDetail(*channel_id));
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
                        .push(ProjectionKey::Membership(channel_id, user_id));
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
                // An older invitation only follows a session of its account to this edge: the
                // channel has heard of it.
                if local_projection.is_none_or(|record| record.creation_revision == generation) {
                    outcome
                        .local_recipients
                        .extend(self.local_members(*channel_id));
                }
                // Also an edge that has only members of the channel needs its new revision.
                self.expect_channel_revision(
                    *channel_id,
                    *resulting_revision,
                    generation,
                    true,
                    &mut outcome,
                )?;
                if let Some(record) = local_projection {
                    if record.channel_id != *channel_id || record.invite_id != *invite_id {
                        return Err(ReplicaError::InvalidRecord);
                    }
                    if !self.hosts_principal(record.target) {
                        return Err(ReplicaError::DanglingReference);
                    }
                    if self.invites.contains_key(&(*channel_id, *invite_id)) {
                        return Err(ReplicaError::UnknownEntity);
                    }
                    self.invites.insert((*channel_id, *invite_id), *record);
                    outcome
                        .upserted
                        .push(ProjectionKey::Invite(*channel_id, *invite_id));
                    outcome
                        .local_recipients
                        .extend(self.principal_users(record.target));
                }
            }
            ProjectedEvent::InviteRemoved {
                channel_id,
                invite_id,
                resulting_revision,
                kind,
            } => {
                if !self.invites.remove(&(*channel_id, *invite_id)) {
                    return Err(ReplicaError::UnknownEntity);
                }
                self.expect_channel_revision(
                    *channel_id,
                    *resulting_revision,
                    generation,
                    *kind != InviteRemovalKind::ProjectionHidden,
                    &mut outcome,
                )?;
                outcome
                    .removed
                    .push(ProjectionKey::Invite(*channel_id, *invite_id));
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
                let members: Vec<UserId> = self.local_members(*channel_id).collect();
                for user_id in members {
                    self.remove_membership(*channel_id, user_id, &mut outcome);
                }
                let invites: Vec<InviteId> = self.invites_to(*channel_id).collect();
                for invite_id in invites {
                    self.invites.remove(&(*channel_id, invite_id));
                    outcome
                        .removed
                        .push(ProjectionKey::Invite(*channel_id, invite_id));
                }
                self.channels.remove(channel_id);
                outcome
                    .removed
                    .push(ProjectionKey::ChannelDetail(*channel_id));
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
                    .push(ProjectionKey::ChannelDetail(detail.channel_id));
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
                    .push(ProjectionKey::Account(record.account_id));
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
        // An event can change an entry more than once, and remove one that it has changed.
        outcome
            .upserted
            .retain(|key| !outcome.removed.contains(key));
        outcome.upserted.sort_unstable();
        outcome.upserted.dedup();
        Ok(outcome)
    }

    /// The changes of all events since the last call stay.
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
        view: &SessionEventView,
        outcome: &mut ApplyOutcome,
    ) -> Result<(), ReplicaError> {
        let user_id = view.source.user_id;
        let Some(record) = &view.home_projection else {
            if self.sessions.contains_key(&user_id) {
                return Err(ReplicaError::HomeSessionRevision);
            }
            return Ok(());
        };
        self.check_home_record(record, &view.source)?;
        self.sessions.insert(user_id, record.clone());
        outcome.upserted.push(ProjectionKey::Session(user_id));
        outcome.local_recipients.insert(user_id);
        Ok(())
    }

    /// Whether a session of this edge can have become this one, which others see as `source`. A
    /// session keeps its account.
    fn check_home_record(
        &self,
        record: &SessionRecord,
        source: &SourceView,
    ) -> Result<(), ReplicaError> {
        if record.source_view() != *source {
            return Err(ReplicaError::InvalidRecord);
        }
        if record.home_server_id != self.local_server_id {
            return Err(ReplicaError::WrongHome);
        }
        if let Some(existing) = self.sessions.get(&record.user_id) {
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
        for (channel_id, revision) in channels {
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
        outcome.removed.push(ProjectionKey::Session(user_id));
        let joined: Vec<ChannelInstanceId> = self.channels_of(user_id).collect();
        for channel_id in joined {
            if !channels.iter().any(|(listed, _)| *listed == channel_id) {
                return Err(ReplicaError::DanglingReference);
            }
            self.memberships.remove(&(channel_id, user_id));
            outcome
                .removed
                .push(ProjectionKey::Membership(channel_id, user_id));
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
            outcome.removed.push(ProjectionKey::Account(account_id));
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
                .push(ProjectionKey::Membership(channel_id, user_id));
        }
    }

    /// The revision in an event is the one that the channel has here, or that of the change. If the
    /// event `changes_channel`, the channel has it from now on.
    fn expect_channel_revision(
        &mut self,
        channel_id: ChannelInstanceId,
        carried: Revision,
        generation: Revision,
        changes_channel: bool,
        outcome: &mut ApplyOutcome,
    ) -> Result<(), ReplicaError> {
        let detail = self
            .channels
            .get(&channel_id)
            .ok_or(ReplicaError::UnknownEntity)?;
        let held = detail.channel_revision;
        if carried != held && (carried != generation || carried.get() < held.get()) {
            return Err(ReplicaError::Revision);
        }
        if changes_channel && carried != held {
            let mut detail = detail.clone();
            detail.channel_revision = carried;
            self.channels.insert(channel_id, detail);
            outcome
                .upserted
                .push(ProjectionKey::ChannelDetail(channel_id));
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
                    outcome.upserted.push(ProjectionKey::Session(user_id));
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
            .push(ProjectionKey::ChannelDetail(channel_id));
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
                let key = (channel_id, view.membership.user_id);
                if let Some(existing) = self.memberships.get(&key) {
                    // Only the role changes. When a member joined decides which messages of the
                    // past it may read.
                    let changed = MembershipRecord {
                        role: view.membership.role,
                        ..*existing
                    };
                    if view.membership != changed {
                        return Err(ReplicaError::InvalidRecord);
                    }
                    self.memberships.insert(key, changed);
                    outcome.upserted.push(ProjectionKey::Membership(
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

fn validate_detail(record: &ChannelDetailRecord) -> Result<(), ReplicaError> {
    let bits = record.simple_mode_bits;
    if bits & (1 << 2) == 0
        || bits > 0b11_1111
        || bits & HIDING_BITS == HIDING_BITS
        || record.visibility != visibility_of(bits)
    {
        return Err(ReplicaError::InvalidRecord);
    }
    Ok(())
}

#[cfg(test)]
#[path = "tests/replica.rs"]
mod tests;
