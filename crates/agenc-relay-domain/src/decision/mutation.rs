//! The changes of a plan, what they do to the state, and what has to be stored of it.

use std::collections::BTreeSet;

use agenc_relay_types::{
    AccountId, ChannelInstanceId, DisplayName, InviteId, Nickname, Revision, UserId,
};

use super::accounts::AccountChange;
use super::channel_modes::ModeBatch;
use super::settings::channel_command_id;
use super::{ApplyReceipt, MutationPlan, PlanEffects, RecipientSet};
use crate::federation::record::ProjectedModeChange;
use crate::model::Invite;
use crate::modes::mode_changes;
use crate::persist::DurableWrite;
use crate::presence::{PlannedState, presence_changes};
use crate::{
    AccountState, ChannelCommand, ChannelTopic, DomainError, DomainState, Membership, ModeChange,
    PersistencePolicy, Principal, SessionState,
};

#[derive(Clone)]
pub(super) enum Mutation {
    InsertAccount(AccountState),
    InsertSession(SessionState),
    ChangeAccount {
        account_id: AccountId,
        change: AccountChange,
    },
    DeleteAccount(AccountId),
    Rename {
        user_id: UserId,
        nickname: Nickname,
    },
    SetAway {
        user_id: UserId,
        away: Option<crate::AwayText>,
    },
    SetMonitor {
        user_id: UserId,
        change: MonitorChange,
    },
    SetDisplayName {
        user_id: UserId,
        display_name: DisplayName,
    },
    JoinNew(crate::ChannelState),
    JoinExisting {
        channel_id: ChannelInstanceId,
        membership: Membership,
        consumed_invite: Option<InviteId>,
    },
    Part {
        channel_id: ChannelInstanceId,
        user_id: UserId,
    },
    CloseSessions(Vec<UserId>),
    SetTopic {
        channel_id: ChannelInstanceId,
        topic: ChannelTopic,
    },
    ApplyModes(ChannelInstanceId, ModeBatch),
    ChannelSetting(ChannelCommand),
    CreateInvite {
        channel_id: ChannelInstanceId,
        invite: Invite,
        replaced: Vec<InviteId>,
    },
    ExpireInvites(ChannelInstanceId, Vec<InviteId>),
    EventOnly,
}

#[derive(Clone)]
pub(super) enum MonitorChange {
    Add(Vec<Nickname>),
    Remove(Vec<Nickname>),
    Clear,
}

/// The accounts, sessions and channels that a list of mutations can change.
struct TouchedEntities {
    accounts: BTreeSet<AccountId>,
    sessions: BTreeSet<UserId>,
    channels: BTreeSet<ChannelInstanceId>,
    role_targets: Vec<Nickname>,
}

impl TouchedEntities {
    fn collect(state: &DomainState, mutations: &[Mutation]) -> Self {
        let mut touched = Self {
            accounts: BTreeSet::new(),
            sessions: BTreeSet::new(),
            channels: BTreeSet::new(),
            role_targets: Vec::new(),
        };
        for mutation in mutations {
            touched.note(state, mutation);
        }
        touched
    }

    fn note(&mut self, state: &DomainState, mutation: &Mutation) {
        match mutation {
            Mutation::InsertAccount(account) => {
                self.accounts.insert(account.account_id);
            }
            Mutation::InsertSession(session) => {
                self.sessions.insert(session.user_id);
            }
            Mutation::ChangeAccount { account_id, .. } => {
                self.accounts.insert(*account_id);
            }
            Mutation::DeleteAccount(account_id) => {
                self.accounts.insert(*account_id);
                let channels = state.channels.values();
                let with_role =
                    channels.filter(|channel| channel.role_grants.contains_key(account_id));
                self.channels
                    .extend(with_role.map(|channel| channel.channel_id));
                self.note_invitations(state, Principal::Account(*account_id));
            }
            Mutation::Rename { user_id, .. }
            | Mutation::SetAway { user_id, .. }
            | Mutation::SetDisplayName { user_id, .. } => {
                self.sessions.insert(*user_id);
            }
            Mutation::JoinNew(channel) => {
                self.channels.insert(channel.channel_id);
                self.sessions.extend(channel.memberships.keys().copied());
            }
            Mutation::JoinExisting {
                channel_id,
                membership,
                ..
            } => {
                self.channels.insert(*channel_id);
                self.sessions.insert(membership.user_id);
            }
            Mutation::Part {
                channel_id,
                user_id,
            } => {
                self.channels.insert(*channel_id);
                self.sessions.insert(*user_id);
            }
            Mutation::CloseSessions(users) => self.note_closed_sessions(state, users),
            Mutation::SetTopic { channel_id, .. }
            | Mutation::CreateInvite { channel_id, .. }
            | Mutation::ExpireInvites(channel_id, _) => {
                self.channels.insert(*channel_id);
            }
            Mutation::ApplyModes(channel_id, batch) => {
                self.note_mode_changes(*channel_id, &batch.changes);
            }
            Mutation::ChannelSetting(command) => {
                self.channels.insert(channel_command_id(*command));
            }
            _ => {}
        }
    }

    fn note_closed_sessions(&mut self, state: &DomainState, users: &[UserId]) {
        self.sessions.extend(users);
        for session in users.iter().filter_map(|user| state.sessions.get(user)) {
            self.channels.extend(&session.joined_channels);
            if session.account_id.is_none() {
                self.note_invitations(state, Principal::Guest(session.user_id));
            }
        }
    }

    fn note_invitations(&mut self, state: &DomainState, person: Principal) {
        let invitations = state.invitations_of(person);
        self.channels
            .extend(invitations.map(|(channel_id, _, _)| channel_id));
    }

    fn note_mode_changes(&mut self, channel_id: ChannelInstanceId, changes: &[ModeChange]) {
        self.channels.insert(channel_id);
        for change in changes {
            if let ModeChange::Role { target, .. } = change {
                self.role_targets.push(target.clone());
            }
        }
    }

    fn is_empty(&self) -> bool {
        self.accounts.is_empty() && self.sessions.is_empty() && self.channels.is_empty()
    }

    /// A state with copies of what the mutations touch, and of the nicknames that a change of
    /// roles looks up.
    fn scratch(&self, state: &DomainState) -> DomainState {
        let mut scratch = DomainState::at_revision(state.revision);
        for account in self.accounts.iter().filter_map(|id| state.accounts.get(id)) {
            scratch.insert_account(account.clone());
        }
        for session in self.sessions.iter().filter_map(|id| state.sessions.get(id)) {
            scratch.insert_session(session.clone());
        }
        for channel in self.channels.iter().filter_map(|id| state.channels.get(id)) {
            scratch.insert_channel(channel.clone());
        }
        for target in &self.role_targets {
            if let Some(user_id) = state.nicknames.get(target) {
                scratch.nicknames.insert(target.clone(), *user_id);
            }
        }
        scratch
    }

    fn writes(&self, before: &DomainState, after: &DomainState) -> Vec<DurableWrite> {
        let mut writes = Vec::new();
        for account_id in &self.accounts {
            let previous = before.durable_account(*account_id);
            let Some(next) = after.durable_account(*account_id) else {
                writes.extend(previous.map(|_| DurableWrite::DeleteAccount(*account_id)));
                continue;
            };
            if previous.is_none_or(|previous| !previous.same_content(&next)) {
                writes.push(DurableWrite::PutAccount(next));
            }
        }
        for user_id in &self.sessions {
            let previous = before.durable_session(*user_id);
            let Some(next) = after.durable_session(*user_id) else {
                writes.extend(previous.map(|old| DurableWrite::DeleteSession(old.session_id)));
                continue;
            };
            if previous.is_none_or(|previous| !previous.same_content(&next)) {
                writes.push(DurableWrite::PutSession(next));
            }
        }
        for channel_id in &self.channels {
            let previous = before.durable_channel(*channel_id);
            let Some(next) = after.durable_channel(*channel_id) else {
                writes.extend(previous.map(|old| DurableWrite::DeleteChannel {
                    channel_id: *channel_id,
                    name: old.name,
                }));
                continue;
            };
            if previous.is_none_or(|previous| !previous.same_content(&next)) {
                writes.push(DurableWrite::PutChannel(next));
            }
        }
        writes
    }
}

/// The accounts, sessions and channels that a plan stores or deletes.
#[derive(Default)]
struct WrittenEntities {
    accounts: BTreeSet<AccountId>,
    sessions: BTreeSet<UserId>,
    channels: BTreeSet<ChannelInstanceId>,
}

impl WrittenEntities {
    fn collect(writes: &[DurableWrite]) -> Self {
        let mut written = Self::default();
        for write in writes {
            match write {
                DurableWrite::PutAccount(account) => written.accounts.insert(account.account_id),
                DurableWrite::DeleteAccount(account_id) => written.accounts.insert(*account_id),
                DurableWrite::PutSession(session) => written.sessions.insert(session.user_id),
                DurableWrite::PutChannel(channel) => written.channels.insert(channel.channel_id),
                DurableWrite::DeleteChannel { channel_id, .. } => {
                    written.channels.insert(*channel_id)
                }
                DurableWrite::DeleteSession(_) => false,
            };
        }
        written
    }
}

/// The revisions of what a plan touches but does not store.
///
/// Its stored content stays the same, so its revision has to stay too: an edge with a copy hears of
/// no change, and names the revision of its copy in the next request.
struct HeldRevisions {
    accounts: Vec<(AccountId, Revision)>,
    sessions: Vec<(UserId, Revision)>,
    channels: Vec<(ChannelInstanceId, Revision)>,
}

/// The sessions that others may see differently after the plan, and those that may see others
/// differently. A setting of an account counts for each of its sessions.
fn presence_subjects(mutations: &[Mutation], recipients: &RecipientSet) -> BTreeSet<UserId> {
    let mut subjects = BTreeSet::new();
    for mutation in mutations {
        match mutation {
            Mutation::InsertSession(session) => {
                subjects.insert(session.user_id);
            }
            Mutation::JoinExisting { membership, .. } => {
                subjects.insert(membership.user_id);
            }
            Mutation::Rename { user_id, .. } | Mutation::Part { user_id, .. } => {
                subjects.insert(*user_id);
            }
            Mutation::CloseSessions(users) => subjects.extend(users),
            Mutation::ChangeAccount {
                change:
                    AccountChange::Presence(_)
                    | AccountChange::ContactAdd(_)
                    | AccountChange::ContactRemove(_),
                ..
            } => subjects.extend(recipients.iter()),
            _ => {}
        }
    }
    subjects
}

impl DomainState {
    /// Applies a plan that was made for this state.
    pub fn apply(&mut self, plan: MutationPlan) -> Result<ApplyReceipt, DomainError> {
        if plan.expected_revision != self.revision {
            return Err(DomainError::StaleRevision);
        }
        let held = self.held_revisions(&plan);
        for mutation in plan.mutations {
            self.apply_mutation(mutation, plan.resulting_revision);
        }
        self.keep_revisions(held);
        self.revision = plan.resulting_revision;
        Ok(ApplyReceipt {
            revision: plan.resulting_revision,
            events: plan.events,
        })
    }

    fn held_revisions(&self, plan: &MutationPlan) -> HeldRevisions {
        let touched = TouchedEntities::collect(self, &plan.mutations);
        let written = WrittenEntities::collect(&plan.effects.durable_writes);
        HeldRevisions {
            accounts: touched
                .accounts
                .difference(&written.accounts)
                .filter_map(|id| Some((*id, self.accounts.get(id)?.revision)))
                .collect(),
            sessions: touched
                .sessions
                .difference(&written.sessions)
                .filter_map(|id| Some((*id, self.sessions.get(id)?.revision)))
                .collect(),
            channels: touched
                .channels
                .difference(&written.channels)
                .filter_map(|id| Some((*id, self.channels.get(id)?.revision)))
                .collect(),
        }
    }

    fn keep_revisions(&mut self, held: HeldRevisions) {
        for (id, revision) in held.accounts {
            self.accounts
                .entry(id)
                .and_modify(|account| account.revision = revision);
        }
        for (id, revision) in held.sessions {
            self.sessions
                .entry(id)
                .and_modify(|session| session.revision = revision);
        }
        for (id, revision) in held.channels {
            self.channels
                .entry(id)
                .and_modify(|channel| channel.revision = revision);
        }
    }

    /// Tries the mutations on copies of what they touch. Says what has to be stored, what those who
    /// watch a nickname learn, and what the members of a channel see of its modes.
    pub(super) fn effects_of(
        &self,
        mutations: &[Mutation],
        recipients: &RecipientSet,
        revision: Revision,
    ) -> PlanEffects {
        let touched = TouchedEntities::collect(self, mutations);
        if touched.is_empty() {
            return PlanEffects::default();
        }
        let mut scratch = touched.scratch(self);
        for mutation in mutations {
            scratch.apply_mutation(mutation.clone(), revision);
        }
        let durable_writes = touched.writes(self, &scratch);
        let planned = PlannedState {
            current: self,
            copies: &scratch,
            sessions: &touched.sessions,
            accounts: &touched.accounts,
        };
        PlanEffects {
            durable_writes,
            presence_changes: presence_changes(&planned, &presence_subjects(mutations, recipients)),
            mode_changes: self.changed_modes(&scratch, mutations),
        }
    }

    fn changed_modes(&self, after: &Self, mutations: &[Mutation]) -> Vec<ProjectedModeChange> {
        mutations
            .iter()
            .filter_map(|mutation| match mutation {
                Mutation::ApplyModes(channel_id, _)
                | Mutation::ChannelSetting(ChannelCommand::Register(channel_id)) => self
                    .channels
                    .get(channel_id)
                    .zip(after.channels.get(channel_id)),
                _ => None,
            })
            .flat_map(|(before, after)| mode_changes(self, before, after))
            .collect()
    }

    pub(super) fn apply_mutation(&mut self, mutation: Mutation, revision: Revision) {
        match mutation {
            Mutation::InsertAccount(account) => self.apply_account(account, revision),
            Mutation::InsertSession(session) => self.apply_session(session, revision),
            Mutation::ChangeAccount { account_id, change } => {
                self.apply_account_change(account_id, change, revision);
            }
            Mutation::DeleteAccount(account_id) => {
                self.apply_account_deletion(account_id, revision);
            }
            Mutation::Rename { user_id, nickname } => self.apply_nick(user_id, nickname, revision),
            Mutation::SetAway { user_id, away } => self.apply_away(user_id, away, revision),
            Mutation::SetMonitor { user_id, change } => self.apply_monitor(user_id, change),
            Mutation::SetDisplayName {
                user_id,
                display_name,
            } => {
                self.apply_display_name(user_id, display_name, revision);
            }
            Mutation::JoinNew(channel) => self.apply_join_new(channel, revision),
            Mutation::JoinExisting {
                channel_id,
                membership,
                consumed_invite,
            } => {
                self.apply_join_existing(channel_id, membership, consumed_invite, revision);
            }
            Mutation::Part {
                channel_id,
                user_id,
            } => self.apply_part(channel_id, user_id, revision),
            Mutation::CloseSessions(users) => self.apply_close_sessions(&users, revision),
            Mutation::SetTopic { channel_id, topic } => {
                self.apply_topic(channel_id, topic, revision);
            }
            Mutation::ApplyModes(channel_id, batch) => {
                self.apply_modes(channel_id, batch, revision);
            }
            Mutation::ChannelSetting(command) => self.apply_channel_setting(command, revision),
            Mutation::CreateInvite {
                channel_id,
                invite,
                replaced,
            } => {
                self.remove_invites(channel_id, &replaced, revision);
                self.insert_invite(channel_id, invite, revision);
            }
            Mutation::ExpireInvites(channel_id, expired) => {
                self.remove_invites(channel_id, &expired, revision);
            }
            Mutation::EventOnly => {}
        }
    }

    pub(super) fn apply_nick(&mut self, user_id: UserId, nickname: Nickname, revision: Revision) {
        let Some(session) = self.sessions.get_mut(&user_id) else {
            return;
        };
        self.nicknames.remove(&session.nickname);
        self.nicknames.insert(nickname.clone(), user_id);
        session.nickname = nickname;
        session.revision = revision;
    }

    pub(super) fn apply_away(
        &mut self,
        user_id: UserId,
        away: Option<crate::AwayText>,
        revision: Revision,
    ) {
        if let Some(session) = self.sessions.get_mut(&user_id) {
            session.away = away;
            session.revision = revision;
        }
    }

    pub(super) fn apply_monitor(&mut self, user_id: UserId, change: MonitorChange) {
        let Some(session) = self.sessions.get_mut(&user_id) else {
            return;
        };
        match change {
            MonitorChange::Add(targets) => {
                for target in targets {
                    self.watchers.insert(&target, user_id);
                    session.monitored_nicknames.insert(target);
                }
            }
            MonitorChange::Remove(targets) => {
                for target in targets {
                    self.watchers.remove(&target, user_id);
                    session.monitored_nicknames.remove(&target);
                }
            }
            MonitorChange::Clear => {
                for target in std::mem::take(&mut session.monitored_nicknames) {
                    self.watchers.remove(&target, user_id);
                }
            }
        }
    }

    pub(super) fn apply_display_name(
        &mut self,
        user_id: UserId,
        display_name: DisplayName,
        revision: Revision,
    ) {
        if let Some(session) = self.sessions.get_mut(&user_id) {
            session.display_name = display_name;
            session.revision = revision;
        }
    }

    pub(super) fn apply_join_new(&mut self, mut channel: crate::ChannelState, revision: Revision) {
        channel.revision = revision;
        for user_id in channel.memberships.keys() {
            if let Some(session) = self.sessions.get_mut(user_id) {
                session.joined_channels.insert(channel.channel_id);
                session.revision = revision;
            }
        }
        self.insert_channel(channel);
    }

    pub(super) fn apply_join_existing(
        &mut self,
        channel_id: ChannelInstanceId,
        membership: Membership,
        consumed_invite: Option<InviteId>,
        revision: Revision,
    ) {
        if let Some(session) = self.sessions.get_mut(&membership.user_id) {
            session.joined_channels.insert(channel_id);
            session.revision = revision;
        }
        if let Some(channel) = self.channels.get_mut(&channel_id) {
            channel.memberships.insert(membership.user_id, membership);
            channel.revision = revision;
        }
        if let Some(invite_id) = consumed_invite {
            self.remove_invites(channel_id, &[invite_id], revision);
        }
    }

    pub(super) fn apply_part(
        &mut self,
        channel_id: ChannelInstanceId,
        user_id: UserId,
        revision: Revision,
    ) {
        if let Some(session) = self.sessions.get_mut(&user_id) {
            session.joined_channels.remove(&channel_id);
            session.revision = revision;
        }
        let destroy = self.channels.get_mut(&channel_id).is_some_and(|channel| {
            channel.memberships.remove(&user_id);
            channel.revision = revision;
            channel.memberships.is_empty() && channel.persistence == PersistencePolicy::Ephemeral
        });
        if destroy {
            self.remove_channel(channel_id);
        }
    }

    pub(super) fn apply_topic(
        &mut self,
        channel_id: ChannelInstanceId,
        topic: ChannelTopic,
        revision: Revision,
    ) {
        if let Some(channel) = self.channels.get_mut(&channel_id) {
            channel.topic = (!topic.text.is_empty()).then_some(topic);
            channel.revision = revision;
        }
    }
}
