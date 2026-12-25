//! What a `MODE` changes, as the members of the channel see it.
//!
//! It is the difference between the channel before and after the command, not
//! what the command says: a mode that is set already does not change, secret
//! takes the place of unlisted, and the role of an account in a registered
//! channel changes on all its sessions there.

use std::cmp::Ordering;

use agenc_relay_types::{ChannelInstanceId, ChannelMode, ModeDirection, UserId};

use crate::federation::record::{
    MembershipRecord, MembershipView, ProjectedModeChange, SourceView,
};
use crate::model::{ChannelState, DomainState, ListEntry, Membership, Role, Visibility};
use crate::persist::typed_mask_text;

/// The changes that turn `before` into `after`. `state` knows the members.
pub(crate) fn mode_changes(
    state: &DomainState,
    before: &ChannelState,
    after: &ChannelState,
) -> Vec<ProjectedModeChange> {
    let mut changes = Vec::new();
    for (mode, before, after) in [
        (ChannelMode::Ban, &before.bans, &after.bans),
        (
            ChannelMode::BanException,
            &before.exceptions,
            &after.exceptions,
        ),
        (
            ChannelMode::InviteException,
            &before.invite_exceptions,
            &after.invite_exceptions,
        ),
    ] {
        changes.extend(list_changes(mode, before, after));
    }
    changes.extend(key_change(before, after));
    changes.extend(limit_change(before, after));
    changes.extend(simple_changes(before, after));
    changes.extend(role_changes(state, before, after));
    changes
}

/// The entries that a list lost and those that it gained.
fn list_changes<'a>(
    mode: ChannelMode,
    before: &'a [ListEntry],
    after: &'a [ListEntry],
) -> impl Iterator<Item = ProjectedModeChange> {
    let lost = only_in(before, after).map(|entry| (ModeDirection::Remove, entry));
    let gained = only_in(after, before).map(|entry| (ModeDirection::Add, entry));
    lost.chain(gained)
        .map(move |(direction, entry)| ProjectedModeChange::List {
            direction,
            mode,
            mask: typed_mask_text(&entry.mask),
        })
}

/// The entries of `list` that `other` does not have.
fn only_in<'a>(
    list: &'a [ListEntry],
    other: &'a [ListEntry],
) -> impl Iterator<Item = &'a ListEntry> {
    list.iter()
        .filter(|entry| !other.iter().any(|kept| kept.entry_id == entry.entry_id))
}

fn key_change(before: &ChannelState, after: &ChannelState) -> Option<ProjectedModeChange> {
    let present = after.key_verifier.is_some();
    (before.key_verifier != after.key_verifier).then(|| ProjectedModeChange::Key {
        direction: direction_of(present),
        present,
    })
}

fn limit_change(before: &ChannelState, after: &ChannelState) -> Option<ProjectedModeChange> {
    (before.member_limit != after.member_limit).then(|| ProjectedModeChange::Limit {
        direction: direction_of(after.member_limit.is_some()),
        limit: after.member_limit.map_or(0, u32::from),
    })
}

fn simple_changes(
    before: &ChannelState,
    after: &ChannelState,
) -> impl Iterator<Item = ProjectedModeChange> {
    simple_modes(before)
        .into_iter()
        .zip(simple_modes(after))
        .filter(|(before, after)| before != after)
        .map(|(_, (mode, is_set))| ProjectedModeChange::Simple {
            direction: direction_of(is_set),
            mode,
        })
}

fn simple_modes(channel: &ChannelState) -> [(ChannelMode, bool); 5] {
    let modes = channel.modes;
    let visibility = channel.visibility;
    [
        (ChannelMode::InviteOnly, modes.invite_only),
        (ChannelMode::Moderated, modes.moderated),
        (ChannelMode::Private, visibility == Visibility::Unlisted),
        (ChannelMode::Secret, visibility == Visibility::Secret),
        (ChannelMode::TopicProtected, modes.topic_protected),
    ]
}

/// One change for each session whose prefix changes.
fn role_changes(
    state: &DomainState,
    before: &ChannelState,
    after: &ChannelState,
) -> impl Iterator<Item = ProjectedModeChange> {
    before.memberships.values().filter_map(|member| {
        let member_after = after.memberships.get(&member.user_id)?;
        let (direction, mode) = prefix_delta(member.effective_role, member_after.effective_role)?;
        Some(ProjectedModeChange::Prefix {
            direction,
            mode,
            view: MembershipView {
                membership: membership_record(after.channel_id, member_after),
                source: source_view(state, member.user_id)?,
            },
        })
    })
}

fn membership_record(channel_id: ChannelInstanceId, member: &Membership) -> MembershipRecord {
    MembershipRecord {
        channel_id,
        user_id: member.user_id,
        role: member.effective_role,
        membership_revision: member.membership_revision,
        joined_at: member.joined_at,
    }
}

fn source_view(state: &DomainState, user_id: UserId) -> Option<SourceView> {
    let session = state.sessions.get(&user_id)?;
    let account = session
        .account_id
        .and_then(|account_id| state.accounts.get(&account_id));
    Some(SourceView {
        user_id,
        nickname: session.nickname.clone(),
        public_cloak: session.public_cloak,
        account_label: account.and_then(|account| account.label.clone()),
    })
}

const fn direction_of(is_set: bool) -> ModeDirection {
    if is_set {
        ModeDirection::Add
    } else {
        ModeDirection::Remove
    }
}

/// The one prefix change that takes a member from one role to another.
fn prefix_delta(before: Role, after: Role) -> Option<(ModeDirection, ChannelMode)> {
    match after.cmp(&before) {
        Ordering::Greater => Some((ModeDirection::Add, prefix_mode(after)?)),
        Ordering::Less => Some((ModeDirection::Remove, prefix_mode(before)?)),
        Ordering::Equal => None,
    }
}

const fn prefix_mode(role: Role) -> Option<ChannelMode> {
    match role {
        Role::Member => None,
        Role::Voice => Some(ChannelMode::Voice),
        Role::HalfOperator => Some(ChannelMode::Halfop),
        Role::Operator => Some(ChannelMode::Operator),
        Role::Administrator => Some(ChannelMode::Admin),
        Role::Owner => Some(ChannelMode::Owner),
    }
}
