//! Roles in registered channels, which belong to accounts, and mode changes
//! that need more than one event.
#![forbid(unsafe_code)]

use super::*;
use crate::federation::record::ProjectedModeChange;
use crate::{ChannelCommand, MaskList, ModeChange, ModeOperation, Role, VisibilityMode};
use agenc_relay_types::{AccountId, ChannelMode, ModeDirection, TypedMask};

/// The registered channel `#roles`: `user1` on edge A owns it, `user2` on
/// edge B and `user3` on edge A are two sessions of one other account.
struct Roles {
    harness: Harness,
    owner: UserId,
    channel: ChannelInstanceId,
    owner_account: AccountId,
}

fn name() -> Result<ChannelName, DomainError> {
    Ok(ChannelName::parse("#roles")?)
}

fn roles() -> Result<Roles, DomainError> {
    let mut harness = Harness::new();
    let (owner, owner_account) = harness.open_registered(1, EDGE_A, 41)?;
    let (first, account) = harness.open_registered(2, EDGE_B, 42)?;
    let (second, _) = harness.open_account(3, EDGE_A, account)?;
    let name = name()?;
    for user in [owner, first, second] {
        let join = || CanonicalCommand::join(vec![ChannelTarget::new(name.clone(), false)]);
        harness.run(user, join, &MutationContext::default())?;
    }
    let channel = harness
        .state
        .resolve_channel(&name)
        .ok_or(DomainError::NotFound)?;
    let register = || Ok(CanonicalCommand::channel(ChannelCommand::Register(channel)));
    harness.run(owner, register, &MutationContext::default())?;
    Ok(Roles {
        harness,
        owner,
        channel,
        owner_account,
    })
}

/// What a mode event says about people: who, in which direction, and which
/// role they have now.
type Seen = Vec<(String, ModeDirection, Role)>;

impl Roles {
    /// Applies `changes` as the owner. Every edge is told the same.
    fn change(
        &mut self,
        changes: impl Fn() -> Result<Vec<ModeChange>, DomainError>,
    ) -> Result<Vec<Vec<ProjectedModeChange>>, DomainError> {
        let name = name()?;
        let build = || CanonicalCommand::mode(name.clone(), changes()?);
        let context = MutationContext {
            actor: Some(self.owner),
            ..MutationContext::default()
        };
        let projection = self.harness.run(self.owner, build, &context)?;
        let told = |edge| -> Result<Vec<Vec<ProjectedModeChange>>, DomainError> {
            events_for(&projection, edge)
                .into_iter()
                .map(|event| match event {
                    ProjectedEvent::ChannelModesChanged { changes, .. } => Ok(changes.clone()),
                    _ => Err(DomainError::InvariantViolation),
                })
                .collect()
        };
        let events = told(EDGE_A)?;
        assert!(events == told(EDGE_B)?, "the edges are told the same");
        Ok(events)
    }

    fn change_role(
        &mut self,
        operation: ModeOperation,
        nickname: &str,
        role: Role,
    ) -> Result<Seen, DomainError> {
        let events = self.change(|| {
            Ok(vec![ModeChange::Role {
                operation,
                target: Nickname::parse(nickname)?,
                role,
            }])
        })?;
        Ok(events.iter().flatten().filter_map(seen).collect())
    }
}

fn seen(change: &ProjectedModeChange) -> Option<(String, ModeDirection, Role)> {
    let ProjectedModeChange::Prefix {
        direction, view, ..
    } = change
    else {
        return None;
    };
    let nickname = view.source.nickname.presentation().to_owned();
    Some((nickname, *direction, view.membership.role))
}

/// Storage refuses a grant to a plain member, and a refused record ends the
/// relay.
#[test]
fn registering_a_channel_grants_nothing_to_a_plain_member() -> Result<(), DomainError> {
    let roles = roles()?;
    let stored = roles
        .harness
        .state
        .durable_channel(roles.channel)
        .ok_or(DomainError::NotFound)?;
    assert_eq!(stored.role_grants, vec![(roles.owner_account, Role::Owner)]);
    Ok(())
}

#[test]
fn the_role_of_an_account_shows_on_each_of_its_sessions() -> Result<(), DomainError> {
    let mut roles = roles()?;
    let both = |direction, role| {
        ["user2", "user3"]
            .map(|nickname| (nickname.to_owned(), direction, role))
            .to_vec()
    };
    assert_eq!(
        roles.change_role(ModeOperation::Add, "user3", Role::Operator)?,
        both(ModeDirection::Add, Role::Operator)
    );
    assert_eq!(
        roles.change_role(ModeOperation::Remove, "user2", Role::Operator)?,
        both(ModeDirection::Remove, Role::HalfOperator)
    );
    Ok(())
}

/// The coordinator keeps the revision of a channel that nothing changed, so
/// an edge that took a new one could change the channel no more.
#[test]
fn a_role_an_account_has_already_reaches_no_edge() -> Result<(), DomainError> {
    let mut roles = roles()?;
    roles.change_role(ModeOperation::Add, "user2", Role::Voice)?;
    assert_eq!(
        roles.change_role(ModeOperation::Add, "user2", Role::Voice)?,
        Vec::new()
    );
    let revision = |roles: &Roles, edge| {
        roles
            .harness
            .replicas
            .get(&edge)
            .and_then(|replica| replica.channel(roles.channel))
            .map(|channel| channel.channel_revision)
    };
    let live = roles
        .harness
        .state
        .channel(roles.channel)
        .map(crate::ChannelState::revision);
    assert!(live.is_some());
    assert_eq!(revision(&roles, EDGE_A), live);
    assert_eq!(revision(&roles, EDGE_B), live);
    Ok(())
}

fn visibility(mode: VisibilityMode) -> ModeChange {
    ModeChange::Visibility {
        operation: ModeOperation::Add,
        mode,
    }
}

#[test]
fn secret_takes_the_place_of_unlisted() -> Result<(), DomainError> {
    let mut roles = roles()?;
    let simple = |direction, mode| ProjectedModeChange::Simple { direction, mode };
    let unlisted = roles.change(|| Ok(vec![visibility(VisibilityMode::Unlisted)]))?;
    assert!(unlisted == [[simple(ModeDirection::Add, ChannelMode::Private)]]);
    let secret = roles.change(|| Ok(vec![visibility(VisibilityMode::Secret)]))?;
    assert!(
        secret
            == [[
                simple(ModeDirection::Remove, ChannelMode::Private),
                simple(ModeDirection::Add, ChannelMode::Secret),
            ]]
    );
    Ok(())
}

/// The new visibility clears the old one, and the role shows on two sessions,
/// so these six changes are eight.
#[test]
fn changes_beyond_the_limit_of_an_event_go_into_another() -> Result<(), DomainError> {
    let mut roles = roles()?;
    roles.change(|| Ok(vec![visibility(VisibilityMode::Unlisted)]))?;
    let events = roles.change(|| {
        Ok(vec![
            visibility(VisibilityMode::Secret),
            ModeChange::InviteOnly(true),
            ModeChange::Moderated(true),
            ModeChange::TopicProtected(false),
            ModeChange::MemberLimit(Some(5)),
            ModeChange::Role {
                operation: ModeOperation::Add,
                target: Nickname::parse("user2")?,
                role: Role::Voice,
            },
        ])
    })?;
    assert_eq!(events.iter().map(Vec::len).collect::<Vec<_>>(), [6, 2]);
    Ok(())
}

/// Here the event that makes the channel unlisted is not the one that says that it is secret no
/// longer. An edge stores the channel after each of them, and could not read it with both modes.
#[test]
fn a_channel_is_never_unlisted_and_secret_between_two_events() -> Result<(), DomainError> {
    let mut roles = roles()?;
    roles.change(|| Ok(vec![visibility(VisibilityMode::Secret)]))?;
    let events = roles.change(|| {
        let mut changes = Vec::new();
        for mask in ["$n:one", "$n:two", "$n:three", "$n:four"] {
            changes.push(ModeChange::AddMask {
                list: MaskList::Ban,
                mask: TypedMask::parse(mask)?,
            });
        }
        changes.push(ModeChange::InviteOnly(true));
        changes.push(visibility(VisibilityMode::Unlisted));
        Ok(changes)
    })?;
    let [_, last] = events.as_slice() else {
        return Err(DomainError::InvariantViolation);
    };
    assert!(
        *last
            == [ProjectedModeChange::Simple {
                direction: ModeDirection::Remove,
                mode: ChannelMode::Secret,
            }]
    );
    Ok(())
}
