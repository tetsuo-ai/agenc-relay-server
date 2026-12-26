//! Channels that do not hold together, and who fits an invitation.
#![forbid(unsafe_code)]

use super::*;

fn guest_channel_state(
    seed: u8,
    name: &str,
) -> Result<(DomainState, ChannelInstanceId, UserId), DomainError> {
    let mut state = DomainState::new();
    let mut live = session(seed, None)?;
    let value = channel(seed, name)?;
    let channel_id = value.channel_id;
    let user_id = live.user_id;
    live.joined_channels.insert(channel_id);
    state.insert_session(live);
    state.channel_names.insert(value.name.clone(), channel_id);
    state.insert_channel(value);
    state.validate()?;
    Ok((state, channel_id, user_id))
}

#[test]
fn channel_validation_rejects_each_policy_and_role_invariant() -> Result<(), DomainError> {
    assert_eq!(channel(1, "#valid")?.validate(), Ok(()));

    let mut value = channel(1, "#history")?;
    value.history = HistoryPolicy::OneHour;
    assert_eq!(value.validate(), Err(DomainError::InvariantViolation));
    value.persistence = PersistencePolicy::Registered;
    value.role_grants.insert(account(1), Role::Owner);
    value.visibility = Visibility::Unlisted;
    assert_eq!(value.validate(), Err(DomainError::InvariantViolation));
    value.visibility = Visibility::Listed;
    assert_eq!(value.validate(), Ok(()));

    let mut value = channel(1, "#owner")?;
    value.persistence = PersistencePolicy::Registered;
    assert_eq!(value.validate(), Err(DomainError::InvariantViolation));

    let mut value = channel(1, "#roles")?;
    let membership = value
        .memberships
        .values_mut()
        .next()
        .ok_or(DomainError::InvariantViolation)?;
    membership.effective_role = Role::Member;
    assert_eq!(value.validate(), Err(DomainError::InvariantViolation));

    let mut value = channel(1, "#registered-session-role")?;
    let account_id = account(1);
    value.persistence = PersistencePolicy::Registered;
    value.role_grants.insert(account_id, Role::Owner);
    {
        let membership = value
            .memberships
            .values_mut()
            .next()
            .ok_or(DomainError::InvariantViolation)?;
        membership.account_id = Some(account_id);
        membership.session_role = Role::Owner;
        membership.effective_role = Role::Owner;
    }
    assert_eq!(value.validate(), Err(DomainError::InvariantViolation));
    value
        .memberships
        .values_mut()
        .next()
        .ok_or(DomainError::InvariantViolation)?
        .session_role = Role::Member;
    assert_eq!(value.validate(), Ok(()));
    Ok(())
}

#[test]
fn channel_limits_and_invite_matching_are_bounded() -> Result<(), DomainError> {
    let mut value = channel(2, "#lists")?;
    for seed in 0..=MAX_MASK_ENTRIES_PER_LIST {
        value.bans.push(entry(
            u8::try_from(seed).map_err(|_| DomainError::Overflow)?,
        )?);
    }
    assert!(!value.identities_and_limits_are_valid());

    let mut value = channel(2, "#exceptions")?;
    for seed in 0..=MAX_MASK_ENTRIES_PER_LIST {
        value.exceptions.push(entry(
            u8::try_from(seed).map_err(|_| DomainError::Overflow)?,
        )?);
    }
    assert!(!value.identities_and_limits_are_valid());

    let mut value = channel(2, "#invite-exceptions")?;
    for seed in 0..=MAX_MASK_ENTRIES_PER_LIST {
        value.invite_exceptions.push(entry(
            u8::try_from(seed).map_err(|_| DomainError::Overflow)?,
        )?);
    }
    assert!(!value.identities_and_limits_are_valid());

    let mut value = channel(2, "#invites")?;
    let target = Principal::Guest(UserId::from_bytes(id(90)));
    for index in 0..=MAX_INVITES_PER_CHANNEL {
        let mut bytes = [0_u8; 16];
        bytes[..8].copy_from_slice(
            &u64::try_from(index)
                .map_err(|_| DomainError::Overflow)?
                .to_be_bytes(),
        );
        let invite_id = InviteId::from_bytes(bytes);
        value.invites.insert(
            invite_id,
            Invite {
                invite_id,
                target,
                inviter: UserId::from_bytes(id(1)),
                creation_revision: Revision::new(1),
                expires_at: MonotonicTick::from_ticks(100),
                expires_at_utc: UtcSecond::from_unix_seconds(610),
            },
        );
    }
    assert!(!value.identities_and_limits_are_valid());
    assert_eq!(
        value.matching_invite(target, MonotonicTick::from_ticks(100)),
        None
    );
    assert_eq!(
        value.matching_invite(
            Principal::Guest(UserId::from_bytes(id(91))),
            MonotonicTick::from_ticks(99),
        ),
        None
    );
    assert!(
        value
            .matching_invite(target, MonotonicTick::from_ticks(99))
            .is_some()
    );
    Ok(())
}

#[test]
fn history_and_large_channel_limits_cover_each_short_circuit() -> Result<(), DomainError> {
    let mut value = channel(7, "#history-matrix")?;
    assert!(HistoryPolicy::Off.is_allowed_for(&value));
    assert!(!HistoryPolicy::OneHour.is_allowed_for(&value));
    value.persistence = PersistencePolicy::Registered;
    value.role_grants.insert(account(7), Role::Owner);
    assert!(HistoryPolicy::OneHour.is_allowed_for(&value));
    value.visibility = Visibility::Secret;
    assert!(!HistoryPolicy::TwentyFourHours.is_allowed_for(&value));
    value.visibility = Visibility::Listed;
    assert!(HistoryPolicy::SevenDays.is_allowed_for(&value));

    let mut member_limited = channel(8, "#member-limit")?;
    for index in 0..=MAX_MEMBERS_PER_CHANNEL {
        let user_id = UserId::from_bytes(indexed_id(index)?);
        member_limited
            .memberships
            .insert(user_id, Membership::new(user_id, None, Role::Member));
    }
    assert!(!member_limited.identities_and_limits_are_valid());

    let mut grant_limited = channel(9, "#grant-limit")?;
    for index in 0..=MAX_ROLE_GRANTS_PER_CHANNEL {
        let account_id = AccountId::from_random(AccountRandomId::from_bytes(indexed_id(index)?));
        grant_limited.role_grants.insert(account_id, Role::Voice);
    }
    assert!(!grant_limited.collection_limits_are_valid());
    Ok(())
}

#[test]
fn network_invite_count_rejects_limit_excess_and_arithmetic_overflow() {
    assert_eq!(validate_network_invite_count([]), Ok(()));
    assert_eq!(
        validate_network_invite_count([MAX_INVITES_NETWORK_WIDE]),
        Ok(())
    );
    assert_eq!(
        validate_network_invite_count([MAX_INVITES_NETWORK_WIDE, 1]),
        Err(DomainError::InvariantViolation)
    );
    assert_eq!(
        validate_network_invite_count([1, usize::MAX]),
        Err(DomainError::InvariantViolation)
    );
}

#[test]
fn channel_invites_reject_missing_guest_and_account_targets() -> Result<(), DomainError> {
    let (mut state, channel_id, _) = guest_channel_state(28, "#guest-invite")?;
    let invite_id = InviteId::from_bytes(id(28));
    state
        .channels
        .get_mut(&channel_id)
        .ok_or(DomainError::InvariantViolation)?
        .invites
        .insert(
            invite_id,
            Invite {
                invite_id,
                target: Principal::Guest(UserId::from_bytes(id(250))),
                inviter: UserId::from_bytes(id(28)),
                creation_revision: state.revision,
                expires_at: MonotonicTick::from_ticks(100),
                expires_at_utc: UtcSecond::from_unix_seconds(610),
            },
        );
    assert_eq!(state.validate(), Err(DomainError::InvariantViolation));

    let (mut state, channel_id, user_id) = guest_channel_state(29, "#account-invite")?;
    let invite_id = InviteId::from_bytes(id(29));
    state
        .channels
        .get_mut(&channel_id)
        .ok_or(DomainError::InvariantViolation)?
        .invites
        .insert(
            invite_id,
            Invite {
                invite_id,
                target: Principal::Account(account(250)),
                inviter: user_id,
                creation_revision: state.revision,
                expires_at: MonotonicTick::from_ticks(100),
                expires_at_utc: UtcSecond::from_unix_seconds(610),
            },
        );
    assert_eq!(state.validate(), Err(DomainError::InvariantViolation));
    Ok(())
}
