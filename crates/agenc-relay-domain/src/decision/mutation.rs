//! The changes of a plan, what they do to the state, and what has to be stored of it.

use std::collections::BTreeSet;

use agenc_relay_types::{
    AccountId, ChannelInstanceId, ControlPolicy, EntryId, InviteId, Revision, UserId, UtcSecond,
};

use super::accounts::AccountChange;
use super::channel_modes::ModeBatch;
use super::settings::channel_command_id;
use super::{ApplyReceipt, MutationPlan, PlanEffects, RecipientSet};
use crate::federation::record::ProjectedModeChange;
use crate::model::Invite;
use crate::modes::mode_changes;
use crate::persist::{
    DurableAccount, DurableChannel, DurableSession, DurableWrite, duplicate_typed_mask,
};
use crate::presence::{PlannedState, presence_changes};
use crate::{
    AccountState, ChannelCommand, ChannelTopic, DisplayNameValue, DomainError, DomainState,
    Membership, ModeChange, NicknameValue, PersistencePolicy, Principal, SessionState,
};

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
        nickname: NicknameValue,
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
        display_name: DisplayNameValue,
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
    ApplyModes {
        channel_id: ChannelInstanceId,
        setter: Principal,
        changes: Vec<ModeChange>,
        entry_ids: Vec<EntryId>,
        key_verifiers: Vec<crate::ChannelKeyVerifier>,
        created_at: Option<UtcSecond>,
    },
    ChannelSetting(ChannelCommand),
    CreateInvite {
        channel_id: ChannelInstanceId,
        invite: Invite,
        replaced: Vec<InviteId>,
    },
    ExpireInvites(ChannelInstanceId, Vec<InviteId>),
    EventOnly,
}

impl Mutation {
    /// Copies every arm that can change persisted state; process-local arms
    /// become no-ops in the projection scratch state.
    pub(super) fn duplicate_for_projection(&self) -> Result<Self, DomainError> {
        Ok(match self {
            Self::InsertAccount(account) => Self::InsertAccount(account.clone()),
            Self::InsertSession(session) => {
                Self::InsertSession(DurableSession::from_state(session).into_state()?)
            }
            Self::ChangeAccount { account_id, change } => Self::ChangeAccount {
                account_id: *account_id,
                change: change.clone(),
            },
            Self::DeleteAccount(account_id) => Self::DeleteAccount(*account_id),
            Self::Rename { user_id, nickname } => Self::Rename {
                user_id: *user_id,
                nickname: nickname.clone(),
            },
            Self::SetAway { user_id, away } => Self::SetAway {
                user_id: *user_id,
                away: away
                    .as_ref()
                    .map(|away| {
                        crate::AwayText::try_from_str(
                            away.as_str(),
                            ControlPolicy::PermitHorizontalTab,
                        )
                    })
                    .transpose()?,
            },
            Self::SetDisplayName {
                user_id,
                display_name,
            } => Self::SetDisplayName {
                user_id: *user_id,
                display_name: display_name.clone(),
            },
            Self::JoinNew(channel) => Self::JoinNew(channel.duplicate()?),
            Self::JoinExisting {
                channel_id,
                membership,
                consumed_invite,
            } => Self::JoinExisting {
                channel_id: *channel_id,
                membership: *membership,
                consumed_invite: *consumed_invite,
            },
            Self::Part {
                channel_id,
                user_id,
            } => Self::Part {
                channel_id: *channel_id,
                user_id: *user_id,
            },
            Self::CloseSessions(users) => Self::CloseSessions(users.clone()),
            Self::CreateInvite {
                channel_id,
                invite,
                replaced,
            } => Self::CreateInvite {
                channel_id: *channel_id,
                invite: invite.clone(),
                replaced: replaced.clone(),
            },
            Self::SetTopic { channel_id, topic } => Self::SetTopic {
                channel_id: *channel_id,
                topic: topic.duplicate()?,
            },
            Self::ApplyModes {
                channel_id,
                setter,
                changes,
                entry_ids,
                key_verifiers,
                created_at,
            } => Self::ApplyModes {
                channel_id: *channel_id,
                setter: *setter,
                changes: changes
                    .iter()
                    .map(duplicate_mode_change)
                    .collect::<Result<Vec<_>, _>>()?,
                entry_ids: entry_ids.clone(),
                key_verifiers: key_verifiers.clone(),
                created_at: *created_at,
            },
            Self::ChannelSetting(command) => Self::ChannelSetting(*command),
            Self::ExpireInvites(channel_id, expired) => {
                Self::ExpireInvites(*channel_id, expired.clone())
            }
            _ => Self::EventOnly,
        })
    }
}

pub(super) enum MonitorChange {
    Add(Vec<NicknameValue>),
    Remove(Vec<NicknameValue>),
    Clear,
}

/// The persisted entities a mutation list can change.
struct TouchedEntities {
    accounts: BTreeSet<AccountId>,
    sessions: BTreeSet<UserId>,
    channels: BTreeSet<ChannelInstanceId>,
    role_targets: Vec<NicknameValue>,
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
                self.channels
                    .extend(state.channels.values().filter_map(|channel| {
                        (channel.role_grants.contains_key(account_id)
                            || channel
                                .invites
                                .values()
                                .any(|invite| invite.target == Principal::Account(*account_id)))
                        .then_some(channel.channel_id)
                    }));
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
            Mutation::ApplyModes {
                channel_id,
                changes,
                ..
            } => self.note_mode_changes(*channel_id, changes),
            Mutation::ChannelSetting(command) => {
                self.channels.insert(channel_command_id(*command));
            }
            _ => {}
        }
    }

    fn note_closed_sessions(&mut self, state: &DomainState, users: &[UserId]) {
        self.sessions.extend(users);
        let mut guests = BTreeSet::new();
        for session in users.iter().filter_map(|user| state.sessions.get(user)) {
            self.channels.extend(&session.joined_channels);
            if session.account_id.is_none() {
                guests.insert(Principal::Guest(session.user_id));
            }
        }
        if guests.is_empty() {
            return;
        }
        let invites_one = |channel: &&crate::ChannelState| {
            let mut invites = channel.invites.values();
            invites.any(|invite| guests.contains(&invite.target))
        };
        let inviting = state.channels.values().filter(invites_one);
        self.channels
            .extend(inviting.map(|channel| channel.channel_id));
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

    /// Builds a state holding only duplicates of the touched entities and the
    /// nickname index entries the mode arms resolve.
    fn scratch(&self, state: &DomainState) -> Result<DomainState, DomainError> {
        let mut scratch = DomainState::at_revision(state.revision);
        for account_id in &self.accounts {
            if let Some(account) = state.accounts.get(account_id) {
                scratch.insert_account(account.clone());
            }
        }
        for user_id in &self.sessions {
            if let Some(session) = state.sessions.get(user_id) {
                scratch.insert_session(DurableSession::from_state(session).into_state()?);
            }
        }
        for channel_id in &self.channels {
            if let Some(channel) = state.channels.get(channel_id) {
                scratch.insert_channel(channel.duplicate()?);
            }
        }
        for target in &self.role_targets {
            if let Some(user_id) = state.nicknames.get(target) {
                scratch.nicknames.insert(target.clone(), *user_id);
            }
        }
        Ok(scratch)
    }

    fn writes(&self, before: &DomainState, after: &DomainState) -> Vec<DurableWrite> {
        let mut writes = Vec::new();
        for account_id in &self.accounts {
            let previous = before.durable_account(*account_id);
            let next = after.durable_account(*account_id);
            match (previous, next) {
                (previous, Some(next)) if account_differs(previous.as_ref(), &next) => {
                    writes.push(DurableWrite::PutAccount(next));
                }
                (Some(_), None) => writes.push(DurableWrite::DeleteAccount(*account_id)),
                _ => {}
            }
        }
        for user_id in &self.sessions {
            let previous = before.durable_session(*user_id);
            let next = after.durable_session(*user_id);
            match (previous, next) {
                (previous, Some(next)) if session_differs(previous.as_ref(), &next) => {
                    writes.push(DurableWrite::PutSession(next));
                }
                (Some(previous), None) => {
                    writes.push(DurableWrite::DeleteSession(previous.session_id));
                }
                _ => {}
            }
        }
        for channel_id in &self.channels {
            let previous = before.durable_channel(*channel_id);
            let next = after.durable_channel(*channel_id);
            match (previous, next) {
                (previous, Some(next)) if channel_differs(previous.as_ref(), &next) => {
                    writes.push(DurableWrite::PutChannel(next));
                }
                (Some(previous), None) => writes.push(DurableWrite::DeleteChannel {
                    channel_id: *channel_id,
                    name: previous.name,
                }),
                _ => {}
            }
        }
        writes
    }
}

/// The entities a plan writes to storage or retires there.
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

/// The revisions of the entities a plan touches but does not write.
///
/// Such an entity keeps its persisted content, so its live revision must stay
/// the persisted one: an edge that holds it learns of no change and names the
/// revision it holds in its next request.
struct HeldRevisions {
    accounts: Vec<(AccountId, Revision)>,
    sessions: Vec<(UserId, Revision)>,
    channels: Vec<(ChannelInstanceId, Revision)>,
}

fn account_differs(previous: Option<&DurableAccount>, next: &DurableAccount) -> bool {
    previous.is_none_or(|previous| !previous.same_content(next))
}

fn session_differs(previous: Option<&DurableSession>, next: &DurableSession) -> bool {
    previous.is_none_or(|previous| !previous.same_content(next))
}

fn channel_differs(previous: Option<&DurableChannel>, next: &DurableChannel) -> bool {
    previous.is_none_or(|previous| !previous.same_content(next))
}

/// The sessions whose view of others, or others' view of them, a plan can
/// change. An account setting is delivered to every session of the account.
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

fn duplicate_mode_change(change: &ModeChange) -> Result<ModeChange, DomainError> {
    Ok(match change {
        ModeChange::Visibility { operation, mode } => ModeChange::Visibility {
            operation: *operation,
            mode: *mode,
        },
        ModeChange::InviteOnly(value) => ModeChange::InviteOnly(*value),
        ModeChange::Moderated(value) => ModeChange::Moderated(*value),
        ModeChange::TopicProtected(value) => ModeChange::TopicProtected(*value),
        ModeChange::JoinKey(value) => ModeChange::JoinKey(*value),
        ModeChange::MemberLimit(value) => ModeChange::MemberLimit(*value),
        ModeChange::Role {
            operation,
            target,
            role,
        } => ModeChange::Role {
            operation: *operation,
            target: target.clone(),
            role: *role,
        },
        ModeChange::AddMask { list, mask } => ModeChange::AddMask {
            list: *list,
            mask: duplicate_typed_mask(mask)?,
        },
        ModeChange::RemoveMask { list, mask } => ModeChange::RemoveMask {
            list: *list,
            mask: duplicate_typed_mask(mask)?,
        },
    })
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
            failures: plan.failures,
            message_batch: plan.message_batch,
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
                .filter_map(|id| Some((*id, self.durable_channel(*id)?.revision)))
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

    /// Runs the persisted-entity arms of a plan against duplicated entities and
    /// reports every projection that changed, what the watchers of nicknames
    /// learn and what the members of a channel see of its modes.
    pub(super) fn effects_of(
        &self,
        mutations: &[Mutation],
        recipients: &RecipientSet,
        revision: Revision,
    ) -> Result<PlanEffects, DomainError> {
        let touched = TouchedEntities::collect(self, mutations);
        if touched.is_empty() {
            return Ok(PlanEffects::default());
        }
        let mut scratch = touched.scratch(self)?;
        for mutation in mutations {
            scratch.apply_mutation(mutation.duplicate_for_projection()?, revision);
        }
        let durable_writes = touched.writes(self, &scratch);
        let planned = PlannedState {
            current: self,
            copies: &scratch,
            sessions: &touched.sessions,
            accounts: &touched.accounts,
        };
        Ok(PlanEffects {
            durable_writes,
            presence_changes: presence_changes(&planned, &presence_subjects(mutations, recipients)),
            mode_changes: self.changed_modes(&scratch, mutations),
        })
    }

    fn changed_modes(&self, after: &Self, mutations: &[Mutation]) -> Vec<ProjectedModeChange> {
        mutations
            .iter()
            .filter_map(|mutation| match mutation {
                Mutation::ApplyModes { channel_id, .. }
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
            Mutation::SetMonitor { user_id, change } => {
                self.apply_monitor(user_id, change, revision);
            }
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
            Mutation::ApplyModes {
                channel_id,
                setter,
                changes,
                entry_ids,
                key_verifiers,
                created_at,
            } => {
                self.apply_modes(
                    channel_id,
                    ModeBatch {
                        setter,
                        changes,
                        entry_ids,
                        key_verifiers,
                        created_at,
                    },
                    revision,
                );
            }
            Mutation::ChannelSetting(command) => self.apply_channel_setting(command, revision),
            Mutation::CreateInvite {
                channel_id,
                invite,
                replaced,
            } => {
                if let Some(channel) = self.channels.get_mut(&channel_id) {
                    for other in &replaced {
                        channel.invites.remove(other);
                    }
                    channel.invites.insert(invite.invite_id, invite);
                    channel.revision = revision;
                }
            }
            Mutation::ExpireInvites(channel_id, expired) => {
                if let Some(channel) = self.channels.get_mut(&channel_id) {
                    for invite in &expired {
                        channel.invites.remove(invite);
                    }
                    channel.revision = revision;
                }
            }
            Mutation::EventOnly => {}
        }
    }

    pub(super) fn apply_nick(
        &mut self,
        user_id: UserId,
        nickname: NicknameValue,
        revision: Revision,
    ) {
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

    pub(super) fn apply_monitor(
        &mut self,
        user_id: UserId,
        change: MonitorChange,
        _revision: Revision,
    ) {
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
        display_name: DisplayNameValue,
        revision: Revision,
    ) {
        if let Some(session) = self.sessions.get_mut(&user_id) {
            session.display_name = display_name;
            session.revision = revision;
        }
    }

    pub(super) fn apply_join_new(&mut self, mut channel: crate::ChannelState, revision: Revision) {
        channel.revision = revision;
        let channel_id = channel.channel_id;
        let name = channel.name.clone();
        for user_id in channel.memberships.keys() {
            if let Some(session) = self.sessions.get_mut(user_id) {
                session.joined_channels.insert(channel_id);
                session.revision = revision;
            }
        }
        self.channel_names.insert(name, channel_id);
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
            if let Some(invite_id) = consumed_invite {
                channel.invites.remove(&invite_id);
            }
            channel.revision = revision;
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
            self.destroy_channel(channel_id);
        }
    }

    pub(super) fn destroy_channel(&mut self, channel_id: ChannelInstanceId) {
        if let Some(channel) = self.channels.remove(&channel_id) {
            self.channel_names.remove(&channel.name);
            self.count_channel(Some(channel.visibility), None);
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
