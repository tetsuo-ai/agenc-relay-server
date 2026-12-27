//! The modes of a channel: its simple modes, its lists of masks, and the roles of its members.
//!
//! The changes of a line are judged one after the other, each by the state that the ones before it
//! leave. Either all of them happen or none.

use std::cmp;
use std::collections::BTreeMap;

use agenc_relay_types::{
    AccountId, ChannelInstanceId, ChannelName, EntryId, Nickname, Revision, TypedMask, UserId,
    UtcMillisecond, UtcSecond,
};

use super::authority::require_role;
use super::masks::mask_list_mut;
use super::mutation::Mutation;
use super::requests::{ExternalInputs, contains_duplicate};
use super::{DomainEvent, PlanDecision, TargetFailure, rejected_plan};
use crate::command::MaskList;
use crate::model::{ChannelState, MAX_MASK_ENTRIES_PER_LIST, MAX_ROLE_GRANTS_PER_CHANNEL};
use crate::{
    ChannelKeyVerifier, DomainError, DomainState, HistoryPolicy, ListEntry, ModeChange,
    ModeOperation, PersistencePolicy, Principal, Role, Visibility, VisibilityMode,
};

/// The changes of a line, with what the masks and the key in them need from outside.
#[derive(Clone)]
pub(super) struct ModeBatch {
    pub(super) setter: Principal,
    pub(super) changes: Vec<ModeChange>,
    pub(super) entry_ids: Vec<EntryId>,
    pub(super) key_verifiers: Vec<ChannelKeyVerifier>,
    pub(super) created_at: Option<UtcSecond>,
}

/// Who has a role: in a registered channel an account with all its sessions, otherwise a session.
#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
enum RoleHolder {
    Account(AccountId),
    Session(UserId),
}

/// What the changes so far leave of a channel, as far as a line can be refused for it.
struct ModeOutcome<'a> {
    channel: &'a ChannelState,
    visibility: Visibility,
    /// The roles that the changes gave or took.
    roles: BTreeMap<RoleHolder, Role>,
    bans: Vec<&'a TypedMask>,
    exceptions: Vec<&'a TypedMask>,
    invite_exceptions: Vec<&'a TypedMask>,
}

impl<'a> ModeOutcome<'a> {
    fn new(channel: &'a ChannelState) -> Self {
        let masks = |list: &'a [ListEntry]| list.iter().map(|entry| &entry.mask).collect();
        Self {
            channel,
            visibility: channel.visibility,
            roles: BTreeMap::new(),
            bans: masks(&channel.bans),
            exceptions: masks(&channel.exceptions),
            invite_exceptions: masks(&channel.invite_exceptions),
        }
    }

    fn add(&mut self, state: &DomainState, change: &'a ModeChange) -> Result<(), DomainError> {
        match change {
            ModeChange::Visibility { operation, mode } => {
                self.visibility = resulting_visibility(self.visibility, *operation, *mode);
            }
            ModeChange::Role {
                operation,
                target,
                role,
            } => {
                let (holder, present) = role_holder(&state.nicknames, self.channel, target)?;
                let current = self.roles.entry(holder).or_insert(present);
                *current = resulting_role(*current, *operation, *role)?;
            }
            ModeChange::AddMask { list, mask } => {
                let masks = self.masks(*list);
                if !masks.contains(&mask) {
                    masks.push(mask);
                }
            }
            ModeChange::RemoveMask { list, mask } => {
                self.masks(*list).retain(|kept| *kept != mask);
            }
            ModeChange::InviteOnly(_)
            | ModeChange::Moderated(_)
            | ModeChange::TopicProtected(_)
            | ModeChange::JoinKey(_)
            | ModeChange::MemberLimit(_) => {}
        }
        Ok(())
    }

    fn masks(&mut self, list: MaskList) -> &mut Vec<&'a TypedMask> {
        match list {
            MaskList::Ban => &mut self.bans,
            MaskList::Exception => &mut self.exceptions,
            MaskList::InviteException => &mut self.invite_exceptions,
        }
    }

    /// Whether a channel can be like this.
    fn check(&self) -> Result<(), DomainError> {
        let lists = [&self.bans, &self.exceptions, &self.invite_exceptions];
        if lists
            .iter()
            .any(|masks| masks.len() > MAX_MASK_ENTRIES_PER_LIST)
        {
            return Err(DomainError::LimitExceeded);
        }
        if self.channel.history != HistoryPolicy::Off && self.visibility != Visibility::Listed {
            return Err(DomainError::BadState);
        }
        if self.channel.persistence == PersistencePolicy::Registered {
            self.check_roles_of_accounts()?;
        }
        Ok(())
    }

    fn check_roles_of_accounts(&self) -> Result<(), DomainError> {
        let grants = self.channel.role_grants.iter();
        let kept =
            grants.filter(|(account, _)| !self.roles.contains_key(&RoleHolder::Account(**account)));
        let kept = kept.map(|(_, role)| *role);
        let changed = self.roles.iter().filter_map(|(holder, role)| {
            let is_grant = matches!(holder, RoleHolder::Account(_)) && *role > Role::Member;
            is_grant.then_some(*role)
        });
        let roles: Vec<Role> = kept.chain(changed).collect();
        if roles.len() > MAX_ROLE_GRANTS_PER_CHANNEL {
            return Err(DomainError::LimitExceeded);
        }
        if !roles.contains(&Role::Owner) {
            return Err(DomainError::BadState);
        }
        Ok(())
    }
}

fn check_modes(
    state: &DomainState,
    channel: &ChannelState,
    actor: UserId,
    changes: &[ModeChange],
    entry_ids: &[EntryId],
) -> Result<(), DomainError> {
    let actor = channel.membership(actor).ok_or(DomainError::Forbidden)?;
    let lists = [
        &channel.bans,
        &channel.exceptions,
        &channel.invite_exceptions,
    ];
    let mut entries = lists.into_iter().flatten();
    if contains_duplicate(entry_ids) || entries.any(|entry| entry_ids.contains(&entry.entry_id)) {
        return Err(DomainError::ExternalInputMismatch);
    }
    let mut outcome = ModeOutcome::new(channel);
    for change in changes {
        check_authority(actor.effective_role, actor.account_id, change)?;
        outcome.add(state, change)?;
    }
    outcome.check()
}

/// Whether somebody with this role can make the change.
fn check_authority(
    role: Role,
    account: Option<AccountId>,
    change: &ModeChange,
) -> Result<(), DomainError> {
    let required = match change {
        ModeChange::Visibility {
            operation: ModeOperation::Add,
            mode: VisibilityMode::Secret,
        } => {
            if account.is_none() {
                return Err(DomainError::RegistrationRequired);
            }
            Role::Owner
        }
        ModeChange::Visibility { .. }
        | ModeChange::InviteOnly(_)
        | ModeChange::Moderated(_)
        | ModeChange::JoinKey(_)
        | ModeChange::MemberLimit(_) => Role::Operator,
        ModeChange::TopicProtected(_) => Role::HalfOperator,
        ModeChange::Role { role, .. } => cmp::max(*role, Role::HalfOperator),
        ModeChange::AddMask { mask, .. } | ModeChange::RemoveMask { mask, .. } => {
            if mask.is_quiet() {
                Role::Operator
            } else {
                Role::HalfOperator
            }
        }
    };
    require_role(role, required)
}

/// Whose role a change names, and the role that they have now.
fn role_holder(
    nicknames: &BTreeMap<Nickname, UserId>,
    channel: &ChannelState,
    nickname: &Nickname,
) -> Result<(RoleHolder, Role), DomainError> {
    let user_id = nicknames.get(nickname).ok_or(DomainError::NotFound)?;
    let membership = channel.membership(*user_id).ok_or(DomainError::NotFound)?;
    let holder = match membership.account_id {
        Some(account_id) if channel.persistence == PersistencePolicy::Registered => {
            RoleHolder::Account(account_id)
        }
        _ => RoleHolder::Session(*user_id),
    };
    Ok((holder, membership.effective_role))
}

/// To give a role never takes a higher one away. Only the role that somebody has can be taken, and
/// the next lower one is left.
fn resulting_role(
    current: Role,
    operation: ModeOperation,
    requested: Role,
) -> Result<Role, DomainError> {
    match operation {
        ModeOperation::Add => Ok(cmp::max(current, requested)),
        ModeOperation::Remove if requested == current => {
            current.next_lower().ok_or(DomainError::RoleNotHeld)
        }
        ModeOperation::Remove => Err(DomainError::RoleNotHeld),
    }
}

fn resulting_visibility(
    current: Visibility,
    operation: ModeOperation,
    mode: VisibilityMode,
) -> Visibility {
    let named = match mode {
        VisibilityMode::Unlisted => Visibility::Unlisted,
        VisibilityMode::Secret => Visibility::Secret,
    };
    match operation {
        ModeOperation::Add => named,
        ModeOperation::Remove if named == current => Visibility::Listed,
        ModeOperation::Remove => current,
    }
}

fn apply_role_change(
    nicknames: &BTreeMap<Nickname, UserId>,
    channel: &mut ChannelState,
    operation: ModeOperation,
    target: &Nickname,
    role: Role,
) {
    let Ok((holder, current)) = role_holder(nicknames, channel, target) else {
        return;
    };
    let Ok(next) = resulting_role(current, operation, role) else {
        return;
    };
    match holder {
        RoleHolder::Session(user_id) => {
            if let Some(membership) = channel.memberships.get_mut(&user_id) {
                membership.session_role = next;
                membership.effective_role = next;
            }
        }
        RoleHolder::Account(account_id) => {
            if next == Role::Member {
                channel.role_grants.remove(&account_id);
            } else {
                channel.role_grants.insert(account_id, next);
            }
            for membership in channel.memberships.values_mut() {
                if membership.account_id == Some(account_id) {
                    membership.effective_role = next;
                }
            }
        }
    }
}

/// Gives each account the highest role that its sessions have, and each of its sessions this role.
pub(super) fn register_channel_roles(channel: &mut ChannelState) {
    for membership in channel.memberships.values() {
        let role = membership.effective_role;
        if let Some(account_id) = membership.account_id
            && role > Role::Member
        {
            let grant = channel.role_grants.entry(account_id).or_insert(role);
            *grant = cmp::max(*grant, role);
        }
    }
    for membership in channel.memberships.values_mut() {
        if let Some(account_id) = membership.account_id {
            let grant = channel.role_grants.get(&account_id).copied();
            membership.session_role = Role::Member;
            membership.effective_role = grant.unwrap_or(Role::Member);
        }
    }
    channel.persistence = PersistencePolicy::Registered;
}

pub(super) fn unregister_channel_roles(channel: &mut ChannelState) {
    for membership in channel.memberships.values_mut() {
        membership.session_role = membership.effective_role;
    }
    channel.role_grants.clear();
    channel.persistence = PersistencePolicy::Ephemeral;
    // Only a registered channel keeps its messages.
    channel.history = HistoryPolicy::Off;
}

impl DomainState {
    pub(super) fn plan_modes(
        &self,
        user_id: UserId,
        principal: Principal,
        name: ChannelName,
        changes: Vec<ModeChange>,
        inputs: ExternalInputs,
    ) -> Result<PlanDecision, DomainError> {
        let channel_id = self
            .channel_names
            .get(&name)
            .copied()
            .ok_or(DomainError::NotFound)?;
        let channel = self
            .channels
            .get(&channel_id)
            .ok_or(DomainError::InvariantViolation)?;
        match check_modes(self, channel, user_id, &changes, &inputs.entry_ids) {
            Err(DomainError::NotFound) => {
                let absent = self.first_absent(channel, &changes);
                let absent = absent.ok_or(DomainError::InvariantViolation)?.clone();
                let failure = TargetFailure::user(0, absent, DomainError::NotFound)?;
                return rejected_plan(vec![failure]);
            }
            checked => checked?,
        }
        let recipients = self.channel_recipients(channel_id)?;
        let batch = ModeBatch {
            setter: principal,
            changes,
            entry_ids: inputs.entry_ids,
            key_verifiers: inputs.key_verifiers,
            created_at: inputs.utc_now.map(UtcMillisecond::second),
        };
        self.command_plan(
            vec![Mutation::ApplyModes(channel_id, batch)],
            vec![DomainEvent::ChannelModesChanged(channel_id)],
            recipients,
        )
    }

    /// The first nickname in the changes of roles that nobody in the channel has.
    fn first_absent<'a>(
        &self,
        channel: &ChannelState,
        changes: &'a [ModeChange],
    ) -> Option<&'a Nickname> {
        changes.iter().find_map(|change| match change {
            ModeChange::Role { target, .. } => role_holder(&self.nicknames, channel, target)
                .is_err()
                .then_some(target),
            _ => None,
        })
    }

    pub(super) fn apply_modes(
        &mut self,
        channel_id: ChannelInstanceId,
        batch: ModeBatch,
        revision: Revision,
    ) {
        let Some(channel) = self.channels.get_mut(&channel_id) else {
            return;
        };
        let mut entry_ids = batch.entry_ids.into_iter();
        let mut key_verifiers = batch.key_verifiers.into_iter();
        for change in batch.changes {
            match change {
                ModeChange::Visibility { operation, mode } => {
                    channel.visibility = resulting_visibility(channel.visibility, operation, mode);
                }
                ModeChange::InviteOnly(value) => channel.modes.invite_only = value,
                ModeChange::Moderated(value) => channel.modes.moderated = value,
                ModeChange::TopicProtected(value) => channel.modes.topic_protected = value,
                ModeChange::JoinKey(value) => {
                    channel.key_verifier = if value { key_verifiers.next() } else { None };
                    channel.modes.join_key = channel.key_verifier.is_some();
                }
                ModeChange::MemberLimit(value) => channel.member_limit = value,
                ModeChange::Role {
                    operation,
                    target,
                    role,
                } => apply_role_change(&self.nicknames, channel, operation, &target, role),
                ModeChange::AddMask { list, mask } => {
                    let entries = mask_list_mut(channel, list);
                    if let (Some(id), Some(created_at)) = (entry_ids.next(), batch.created_at)
                        && !entries.iter().any(|entry| entry.mask == mask)
                    {
                        entries.push(ListEntry::new(id, mask, batch.setter, created_at));
                    }
                }
                ModeChange::RemoveMask { list, mask } => {
                    mask_list_mut(channel, list).retain(|entry| entry.mask != mask);
                }
            }
        }
        channel.revision = revision;
        let visibility = channel.visibility;
        self.index_visibility(channel_id, visibility);
    }
}
