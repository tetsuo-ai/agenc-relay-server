//! The modes of a channel: its simple modes, its lists of masks, and the roles of its members.
//!
//! The changes of a line are judged one after the other, each by the state that the ones before it
//! leave. Either all of them happen or none.

use std::collections::BTreeMap;

use agenc_relay_types::{
    AccountId, ChannelInstanceId, EntryId, Revision, TypedMask, UserId, UtcMillisecond, UtcSecond,
};

use super::authority::require_role;
use super::masks::{mask_list, mask_list_mut};
use super::mutation::Mutation;
use super::requests::ExternalInputs;
use super::settings::{resulting_visibility, validate_secret_visibility};
use super::{DomainEvent, PlanDecision, TargetFailure};
use crate::command::MaskList;
use crate::{
    ChannelNameValue, DomainCommandKind, DomainError, DomainState, HistoryPolicy, ModeChange,
    ModeOperation, NicknameValue, PersistencePolicy, Principal, Role, Visibility, VisibilityMode,
};

/// One atomic mode vector with the external inputs its mask and key arms consume.
pub(super) struct ModeBatch {
    pub(super) setter: Principal,
    pub(super) changes: Vec<ModeChange>,
    pub(super) entry_ids: Vec<EntryId>,
    pub(super) key_verifiers: Vec<crate::ChannelKeyVerifier>,
    pub(super) created_at: Option<UtcSecond>,
}

pub(super) fn validate_mode_vector(
    state: &DomainState,
    channel: &crate::ChannelState,
    actor: UserId,
    changes: &[ModeChange],
    entry_ids: &[EntryId],
) -> Result<(), DomainError> {
    let actor_role = channel.role_of(actor).ok_or(DomainError::Forbidden)?;
    let actor_account = state
        .sessions
        .get(&actor)
        .ok_or(DomainError::InvariantViolation)?
        .account_id;
    let expected_entries = changes
        .iter()
        .filter(|change| matches!(change, ModeChange::AddMask { .. }))
        .count();
    if expected_entries != entry_ids.len() {
        return Err(DomainError::ExternalInputMismatch);
    }
    for (index, entry_id) in entry_ids.iter().enumerate() {
        if entry_ids
            .iter()
            .take(index)
            .any(|previous| previous == entry_id)
            || channel
                .bans
                .iter()
                .chain(&channel.exceptions)
                .chain(&channel.invite_exceptions)
                .any(|entry| entry.entry_id == *entry_id)
        {
            return Err(DomainError::ExternalInputMismatch);
        }
    }
    let mut validation = ModeValidationState::new(channel, changes.len())?;
    for change in changes {
        validation.validate_and_apply(state, channel, actor_role, actor_account, change)?;
    }
    validation.validate_final(channel)
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum ModeRoleSubject {
    Account(AccountId),
    Session(UserId),
}

struct ModeRoleState {
    subject: ModeRoleSubject,
    role: Role,
    grant_present: bool,
}

pub(super) struct ModeValidationState<'a> {
    visibility: Visibility,
    roles: Vec<ModeRoleState>,
    bans: Vec<&'a TypedMask>,
    exceptions: Vec<&'a TypedMask>,
    invite_exceptions: Vec<&'a TypedMask>,
}

impl<'a> ModeValidationState<'a> {
    pub(super) fn new(
        channel: &'a crate::ChannelState,
        change_count: usize,
    ) -> Result<Self, DomainError> {
        let mut roles = Vec::new();
        roles
            .try_reserve_exact(change_count)
            .map_err(|_| DomainError::AllocationFailed)?;
        let masks = |list| {
            let entries = mask_list(channel, list).iter();
            entries.map(|entry| &entry.mask).collect()
        };
        Ok(Self {
            visibility: channel.visibility,
            roles,
            bans: masks(MaskList::Ban),
            exceptions: masks(MaskList::Exception),
            invite_exceptions: masks(MaskList::InviteException),
        })
    }

    pub(super) fn validate_and_apply(
        &mut self,
        state: &DomainState,
        channel: &'a crate::ChannelState,
        actor_role: Role,
        actor_account: Option<AccountId>,
        change: &'a ModeChange,
    ) -> Result<(), DomainError> {
        validate_mode_authority(actor_role, actor_account, change)?;
        match change {
            ModeChange::Visibility { operation, mode } => {
                self.visibility = resulting_visibility(self.visibility, *operation, *mode);
            }
            ModeChange::Role {
                operation,
                target,
                role,
            } => self.apply_role_change(state, channel, *operation, target, *role)?,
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

    pub(super) fn apply_role_change(
        &mut self,
        state: &DomainState,
        channel: &crate::ChannelState,
        operation: ModeOperation,
        target: &NicknameValue,
        role: Role,
    ) -> Result<(), DomainError> {
        let (subject, initial_role, grant_present) =
            resolve_mode_role_subject(state, channel, target)?;
        let role_state = if let Some(index) = self
            .roles
            .iter()
            .position(|current| current.subject == subject)
        {
            self.roles
                .get_mut(index)
                .ok_or(DomainError::InvariantViolation)?
        } else {
            self.roles.push(ModeRoleState {
                subject,
                role: initial_role,
                grant_present,
            });
            self.roles
                .last_mut()
                .ok_or(DomainError::InvariantViolation)?
        };
        role_state.role = resulting_role(role_state.role, operation, role)?;
        if matches!(subject, ModeRoleSubject::Account(_)) {
            role_state.grant_present = role_state.role != Role::Member;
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

    pub(super) fn validate_final(&self, channel: &crate::ChannelState) -> Result<(), DomainError> {
        let lists = [&self.bans, &self.exceptions, &self.invite_exceptions];
        if lists
            .iter()
            .any(|masks| masks.len() > crate::model::MAX_MASK_ENTRIES_PER_LIST)
        {
            return Err(DomainError::LimitExceeded);
        }
        if channel.history != HistoryPolicy::Off && self.visibility != Visibility::Listed {
            return Err(DomainError::BadState);
        }
        self.validate_registered_roles(channel)
    }

    fn validate_registered_roles(&self, channel: &crate::ChannelState) -> Result<(), DomainError> {
        if channel.persistence != PersistencePolicy::Registered {
            return Ok(());
        }
        let mut grants = channel.role_grants.len();
        let mut owners = channel
            .role_grants
            .values()
            .filter(|role| **role == Role::Owner)
            .count();
        for role_state in &self.roles {
            let ModeRoleSubject::Account(account_id) = role_state.subject else {
                continue;
            };
            let initial = channel.role_grants.get(&account_id).copied();
            match (initial.is_some(), role_state.grant_present) {
                (true, false) => {
                    grants = grants
                        .checked_sub(1)
                        .ok_or(DomainError::InvariantViolation)?;
                }
                (false, true) => {
                    grants = grants.checked_add(1).ok_or(DomainError::Overflow)?;
                }
                (true, true) | (false, false) => {}
            }
            if initial == Some(Role::Owner) {
                owners = owners
                    .checked_sub(1)
                    .ok_or(DomainError::InvariantViolation)?;
            }
            if role_state.grant_present && role_state.role == Role::Owner {
                owners = owners.checked_add(1).ok_or(DomainError::Overflow)?;
            }
        }
        if grants > crate::model::MAX_ROLE_GRANTS_PER_CHANNEL {
            return Err(DomainError::LimitExceeded);
        }
        if owners == 0 {
            return Err(DomainError::BadState);
        }
        Ok(())
    }
}

pub(super) fn validate_mode_authority(
    actor_role: Role,
    actor_account: Option<AccountId>,
    change: &ModeChange,
) -> Result<(), DomainError> {
    match change {
        ModeChange::Visibility {
            operation: ModeOperation::Add,
            mode: VisibilityMode::Secret,
        } => validate_secret_visibility(actor_role, actor_account),
        ModeChange::MemberLimit(Some(0)) => Err(DomainError::InvalidArgument),
        ModeChange::Visibility { .. }
        | ModeChange::InviteOnly(_)
        | ModeChange::Moderated(_)
        | ModeChange::JoinKey(_)
        | ModeChange::MemberLimit(_) => require_role(actor_role, Role::Operator),
        ModeChange::TopicProtected(_) => require_role(actor_role, Role::HalfOperator),
        ModeChange::Role { role, .. } => {
            if *role == Role::Member {
                return Err(DomainError::InvalidArgument);
            }
            if !actor_role.can_grant(*role) {
                return Err(DomainError::Forbidden);
            }
            Ok(())
        }
        ModeChange::AddMask { list, mask } | ModeChange::RemoveMask { list, mask } => {
            if mask.is_quiet() && *list != MaskList::Ban {
                return Err(DomainError::InvalidMask);
            }
            let required = if mask.is_quiet() {
                Role::Operator
            } else {
                Role::HalfOperator
            };
            require_role(actor_role, required)
        }
    }
}

/// The first role change whose nickname has no member in the channel.
fn unresolved_role_target(
    state: &DomainState,
    channel: &crate::ChannelState,
    changes: &[ModeChange],
) -> Result<TargetFailure, DomainError> {
    let target = changes.iter().find_map(|change| match change {
        ModeChange::Role { target, .. } => resolve_mode_role_subject(state, channel, target)
            .is_err_and(|error| error == DomainError::NotFound)
            .then_some(target),
        _ => None,
    });
    let nickname = target.ok_or(DomainError::InvariantViolation)?.clone();
    TargetFailure::user(0, nickname, DomainError::NotFound)
}

pub(super) fn resolve_mode_role_subject(
    state: &DomainState,
    channel: &crate::ChannelState,
    target: &NicknameValue,
) -> Result<(ModeRoleSubject, Role, bool), DomainError> {
    let user_id = state
        .nicknames
        .get(target)
        .copied()
        .ok_or(DomainError::NotFound)?;
    let membership = channel
        .memberships
        .get(&user_id)
        .ok_or(DomainError::NotFound)?;
    let session = state
        .sessions
        .get(&user_id)
        .ok_or(DomainError::InvariantViolation)?;
    if membership.account_id != session.account_id {
        return Err(DomainError::InvariantViolation);
    }
    if channel.persistence == PersistencePolicy::Registered
        && let Some(account_id) = session.account_id
    {
        let grant = channel.role_grants.get(&account_id).copied();
        let role = grant.unwrap_or(Role::Member);
        if membership.session_role != Role::Member || membership.effective_role != role {
            return Err(DomainError::InvariantViolation);
        }
        return Ok((ModeRoleSubject::Account(account_id), role, grant.is_some()));
    }
    Ok((
        ModeRoleSubject::Session(user_id),
        membership.effective_role,
        false,
    ))
}

pub(crate) fn resulting_role(
    current: Role,
    operation: ModeOperation,
    requested: Role,
) -> Result<Role, DomainError> {
    match operation {
        ModeOperation::Add => Ok(std::cmp::max(current, requested)),
        ModeOperation::Remove if requested == current => {
            current.next_lower().ok_or(DomainError::RoleNotHeld)
        }
        ModeOperation::Remove => Err(DomainError::RoleNotHeld),
    }
}

pub(super) fn apply_role_change(
    nicknames: &BTreeMap<NicknameValue, UserId>,
    channel: &mut crate::ChannelState,
    operation: ModeOperation,
    target: &NicknameValue,
    role: Role,
) {
    let Some(user_id) = nicknames.get(target).copied() else {
        return;
    };
    let Some(membership) = channel.memberships.get(&user_id) else {
        return;
    };
    let account_id = membership.account_id;
    if channel.persistence != PersistencePolicy::Registered || account_id.is_none() {
        let current = membership.effective_role;
        let Ok(next) = resulting_role(current, operation, role) else {
            return;
        };
        let Some(membership) = channel.memberships.get_mut(&user_id) else {
            return;
        };
        membership.session_role = next;
        membership.effective_role = next;
        return;
    }
    let Some(account_id) = account_id else {
        return;
    };
    let current = channel
        .role_grants
        .get(&account_id)
        .copied()
        .unwrap_or(Role::Member);
    let Ok(next) = resulting_role(current, operation, role) else {
        return;
    };
    if next == Role::Member {
        channel.role_grants.remove(&account_id);
    } else {
        channel.role_grants.insert(account_id, next);
    }
    for current in channel.memberships.values_mut() {
        if current.account_id == Some(account_id) {
            current.session_role = Role::Member;
            current.effective_role = next;
        }
    }
}

/// Whether sessions of one account have different roles in the channel. When
/// the channel is registered, all sessions of an account get its highest role.
pub(super) fn has_split_roles(channel: &crate::ChannelState) -> bool {
    let mut roles = BTreeMap::new();
    channel.memberships.values().any(|membership| {
        let role = membership.effective_role;
        membership
            .account_id
            .is_some_and(|account_id| *roles.entry(account_id).or_insert(role) != role)
    })
}

/// Gives each account the role its sessions hold. A plain member needs no
/// grant.
pub(super) fn register_channel_roles(channel: &mut crate::ChannelState) {
    let ranked = channel
        .memberships
        .values()
        .filter(|membership| membership.effective_role > Role::Member);
    for membership in ranked {
        let Some(account_id) = membership.account_id else {
            continue;
        };
        channel
            .role_grants
            .entry(account_id)
            .and_modify(|role| *role = std::cmp::max(*role, membership.effective_role))
            .or_insert(membership.effective_role);
    }
    for membership in channel.memberships.values_mut() {
        let grant = membership
            .account_id
            .and_then(|account_id| channel.role_grants.get(&account_id).copied())
            .unwrap_or(Role::Member);
        if membership.account_id.is_some() {
            membership.session_role = Role::Member;
            membership.effective_role = grant;
        }
    }
    channel.persistence = PersistencePolicy::Registered;
}

pub(super) fn unregister_channel_roles(channel: &mut crate::ChannelState) {
    for membership in channel.memberships.values_mut() {
        membership.session_role = membership.effective_role;
    }
    channel.role_grants.clear();
    channel.persistence = PersistencePolicy::Ephemeral;
    // Message history is retained only for registered channels, so an ephemeral
    // channel must not keep a retention policy the invariants forbid.
    channel.history = HistoryPolicy::Off;
}

impl DomainState {
    pub(super) fn plan_modes(
        &self,
        user_id: UserId,
        principal: Principal,
        name: ChannelNameValue,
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
        match validate_mode_vector(self, channel, user_id, &changes, &inputs.entry_ids) {
            Err(DomainError::NotFound) => {
                let failure = unresolved_role_target(self, channel, &changes)?;
                return self.rejected_plan(DomainCommandKind::Mode, vec![failure], false);
            }
            valid => valid?,
        }
        let recipients = self.channel_recipients(channel_id)?;
        self.command_plan(
            vec![Mutation::ApplyModes {
                channel_id,
                setter: principal,
                changes,
                entry_ids: inputs.entry_ids,
                key_verifiers: inputs.key_verifiers,
                created_at: inputs.utc_now.map(UtcMillisecond::second),
            }],
            vec![DomainEvent::ChannelModesChanged(channel_id)],
            recipients,
        )
    }

    pub(super) fn apply_modes(
        &mut self,
        channel_id: ChannelInstanceId,
        batch: ModeBatch,
        revision: Revision,
    ) {
        let ModeBatch {
            setter,
            changes,
            entry_ids,
            key_verifiers,
            created_at,
        } = batch;
        let mut entry_ids = entry_ids.into_iter();
        let mut key_verifiers = key_verifiers.into_iter();
        for change in changes {
            self.apply_mode_change(
                channel_id,
                setter,
                change,
                &mut entry_ids,
                &mut key_verifiers,
                created_at,
            );
        }
        self.recompute_channel_roles(channel_id, revision);
    }

    pub(super) fn apply_mode_change(
        &mut self,
        channel_id: ChannelInstanceId,
        setter: Principal,
        change: ModeChange,
        entry_ids: &mut impl Iterator<Item = EntryId>,
        key_verifiers: &mut impl Iterator<Item = crate::ChannelKeyVerifier>,
        created_at: Option<UtcSecond>,
    ) {
        let Some(channel) = self.channels.get_mut(&channel_id) else {
            return;
        };
        match change {
            ModeChange::Visibility { operation, mode } => {
                let before = channel.visibility;
                let after = resulting_visibility(before, operation, mode);
                channel.visibility = after;
                self.count_channel(Some(before), Some(after));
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
            } => {
                apply_role_change(&self.nicknames, channel, operation, &target, role);
            }
            ModeChange::AddMask { list, mask } => {
                let created_at = created_at.unwrap_or(channel.created_at);
                let entries = mask_list_mut(channel, list);
                if let Some(entry_id) = entry_ids.next()
                    && !entries.iter().any(|entry| entry.mask == mask)
                {
                    // An entry records the principal that created it, the
                    // acting operator, not the channel creator.
                    entries.push(crate::ListEntry::new(entry_id, mask, setter, created_at));
                }
            }
            ModeChange::RemoveMask { list, mask } => {
                mask_list_mut(channel, list).retain(|entry| entry.mask != mask);
            }
        }
    }

    pub(super) fn recompute_channel_roles(
        &mut self,
        channel_id: ChannelInstanceId,
        revision: Revision,
    ) {
        let Some(channel) = self.channels.get_mut(&channel_id) else {
            return;
        };
        for membership in channel.memberships.values_mut() {
            let grant = membership
                .account_id
                .and_then(|account_id| channel.role_grants.get(&account_id).copied())
                .unwrap_or(Role::Member);
            membership.effective_role = std::cmp::max(membership.session_role, grant);
        }
        channel.revision = revision;
    }
}
