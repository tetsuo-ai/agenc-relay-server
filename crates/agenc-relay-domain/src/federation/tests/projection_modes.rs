//! Channel mode changes project as the exact registered mode deltas.
#![forbid(unsafe_code)]

use super::*;
use crate::federation::record::{ModeDirection, ProjectedModeChange};
use crate::modes::{
    MODE_CODE_BAN, MODE_CODE_EXCEPTION, MODE_CODE_INVITE_EXCEPTION, MODE_CODE_INVITE_ONLY,
    MODE_CODE_MODERATED,
};
use crate::{MaskList, ModeChange, ModeOperation, Role, VisibilityMode};
use agenc_relay_types::TypedMask;

/// `alice` on edge A owns `#ops`; `bob` on edge B is a plain member.
struct Ops {
    harness: Harness,
    alice: UserId,
    bob: UserId,
    channel: ChannelInstanceId,
}

fn ops() -> Result<Ops, DomainError> {
    ops_with(false)
}

/// The fixture, with `alice` authenticated to an account before she joins
/// when `registered`.
fn ops_with(registered: bool) -> Result<Ops, DomainError> {
    let mut harness = Harness::new()?;
    let alice = harness.open(1, EDGE_A)?;
    let bob = harness.open(2, EDGE_B)?;
    if registered {
        harness.register(alice, 41)?;
    }
    let name = ChannelNameValue::parse("#ops")?;
    for user in [alice, bob] {
        let join = || CanonicalCommand::join(vec![ChannelTarget::new(name.clone(), false)]);
        harness.run(user, join, &MutationContext::default())?;
    }
    let channel = harness
        .state
        .resolve_channel(&name)
        .ok_or(DomainError::NotFound)?;
    Ok(Ops {
        harness,
        alice,
        bob,
        channel,
    })
}

impl Ops {
    /// Applies `changes` as `alice` and returns the delta edge B observed.
    fn apply(
        &mut self,
        changes: impl Fn() -> Result<Vec<ModeChange>, DomainError>,
    ) -> Result<Vec<ProjectedModeChange>, DomainError> {
        let name = ChannelNameValue::parse("#ops")?;
        let build = || CanonicalCommand::mode(name.clone(), changes()?);
        let context = MutationContext {
            actor: Some(self.alice),
            ..MutationContext::default()
        };
        let projection = self.harness.run(self.alice, build, &context)?;
        let observed = |edge| {
            events_for(&projection, edge)
                .into_iter()
                .find_map(|event| match event {
                    ProjectedEvent::ChannelModesChanged {
                        channel_id,
                        changes,
                        ..
                    } if *channel_id == self.channel => Some(changes.clone()),
                    _ => None,
                })
                .unwrap_or_default()
        };
        assert!(
            observed(EDGE_A) == observed(EDGE_B),
            "every member edge observes the same delta"
        );
        Ok(observed(EDGE_B))
    }

    fn bob_nickname(&self) -> Result<NicknameValue, DomainError> {
        Ok(self
            .harness
            .state
            .session(self.bob)
            .ok_or(DomainError::NotFound)?
            .nickname()
            .clone())
    }
}

fn simple(direction: ModeDirection, mode_code: u16) -> ProjectedModeChange {
    ProjectedModeChange::Simple {
        direction,
        mode_code,
    }
}

#[test]
fn simple_flags_project_their_registered_codes_in_both_directions() -> Result<(), DomainError> {
    let mut ops = ops()?;
    let set = ops.apply(|| {
        Ok(vec![
            ModeChange::InviteOnly(true),
            ModeChange::Moderated(true),
        ])
    })?;
    assert!(
        set == vec![
            simple(ModeDirection::Add, MODE_CODE_INVITE_ONLY),
            simple(ModeDirection::Add, MODE_CODE_MODERATED)
        ]
    );
    let cleared = ops.apply(|| Ok(vec![ModeChange::InviteOnly(false)]))?;
    assert!(cleared == vec![simple(ModeDirection::Remove, MODE_CODE_INVITE_ONLY)]);
    Ok(())
}

#[test]
fn a_visibility_mode_on_an_unregistered_channel_is_refused_before_projection()
-> Result<(), DomainError> {
    let mut ops = ops()?;
    let refused = ops.apply(|| {
        Ok(vec![ModeChange::Visibility {
            operation: ModeOperation::Add,
            mode: VisibilityMode::Secret,
        }])
    });
    assert_eq!(refused.err(), Some(DomainError::RegistrationRequired));
    Ok(())
}

#[test]
fn a_member_limit_projects_its_value_and_zero_when_cleared() -> Result<(), DomainError> {
    let mut ops = ops()?;
    let set = ops.apply(|| Ok(vec![ModeChange::MemberLimit(Some(5))]))?;
    assert!(
        set == vec![ProjectedModeChange::Limit {
            direction: ModeDirection::Add,
            limit: 5
        }]
    );
    let cleared = ops.apply(|| Ok(vec![ModeChange::MemberLimit(None)]))?;
    assert!(
        cleared
            == vec![ProjectedModeChange::Limit {
                direction: ModeDirection::Remove,
                limit: 0
            }]
    );
    Ok(())
}

#[test]
fn a_role_grant_and_its_revocation_project_the_same_prefix_code() -> Result<(), DomainError> {
    let mut ops = ops()?;
    let target = ops.bob_nickname()?;
    let role = |operation| ModeChange::Role {
        operation,
        role: Role::Voice,
        target: target.clone(),
    };
    for (operation, direction) in [
        (ModeOperation::Add, ModeDirection::Add),
        (ModeOperation::Remove, ModeDirection::Remove),
    ] {
        let changes = ops.apply(|| Ok(vec![role(operation)]))?;
        let [
            ProjectedModeChange::Prefix {
                direction: observed,
                mode_code,
                view,
            },
        ] = changes.as_slice()
        else {
            return Err(DomainError::InvariantViolation);
        };
        assert!(*observed == direction);
        assert_eq!(*mode_code, 16);
        assert_eq!(view.source.user_id, ops.bob);
    }
    Ok(())
}

#[test]
fn a_mask_entry_projects_when_added_and_when_removed() -> Result<(), DomainError> {
    let mut ops = ops()?;
    let added = ops.apply(|| {
        Ok(vec![ModeChange::AddMask {
            list: MaskList::Ban,
            mask: TypedMask::parse("$n:blocked")?,
        }])
    })?;
    let [
        ProjectedModeChange::List {
            direction: ModeDirection::Add,
            entry,
        },
    ] = added.as_slice()
    else {
        return Err(DomainError::InvariantViolation);
    };
    assert_eq!(entry.mode_code, MODE_CODE_BAN);
    assert_eq!(entry.channel_id, ops.channel);
    let entry_id = entry.entry_id;
    let removed = ops.apply(|| {
        Ok(vec![ModeChange::RemoveMask {
            list: MaskList::Ban,
            entry_id,
        }])
    })?;
    let [
        ProjectedModeChange::List {
            direction: ModeDirection::Remove,
            entry,
        },
    ] = removed.as_slice()
    else {
        return Err(DomainError::InvariantViolation);
    };
    assert_eq!(entry.entry_id, entry_id);
    Ok(())
}

#[test]
fn exception_lists_project_their_own_mode_codes() -> Result<(), DomainError> {
    let mut ops = ops()?;
    for (list, code) in [
        (MaskList::Exception, MODE_CODE_EXCEPTION),
        (MaskList::InviteException, MODE_CODE_INVITE_EXCEPTION),
    ] {
        let added = ops.apply(|| {
            Ok(vec![ModeChange::AddMask {
                list,
                mask: TypedMask::parse("$n:friend")?,
            }])
        })?;
        let [ProjectedModeChange::List { entry, .. }] = added.as_slice() else {
            return Err(DomainError::InvariantViolation);
        };
        assert_eq!(entry.mode_code, code);
    }
    Ok(())
}

#[test]
fn a_key_shows_only_that_it_is_there() -> Result<(), DomainError> {
    let mut ops = ops()?;
    for (present, direction) in [(true, ModeDirection::Add), (false, ModeDirection::Remove)] {
        let changes = ops.apply(|| Ok(vec![ModeChange::JoinKey(present)]))?;
        assert!(changes == vec![ProjectedModeChange::Key { direction, present }]);
    }
    Ok(())
}
