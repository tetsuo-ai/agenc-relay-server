//! Every index has to agree with what it points to.
#![forbid(unsafe_code)]

use super::*;

#[test]
fn domain_cross_indexes_fail_closed_for_each_mismatch() -> Result<(), DomainError> {
    let valid_session = session(3, None)?;
    let user_id = valid_session.user_id;
    let session_id = valid_session.session_id;
    let nickname = valid_session.nickname.clone();
    let public_cloak = valid_session.public_cloak;

    let mut state = DomainState::new();
    state.sessions.insert(user_id, valid_session);
    assert_eq!(state.validate(), Err(DomainError::InvariantViolation));
    state.session_ids.insert(session_id, user_id);
    assert_eq!(state.validate(), Err(DomainError::InvariantViolation));
    state.nicknames.insert(nickname.clone(), user_id);
    assert_eq!(state.validate(), Err(DomainError::InvariantViolation));
    state.public_cloaks.insert(public_cloak, user_id);
    assert_eq!(state.validate(), Ok(()));
    state
        .session_ids
        .insert(session_id, UserId::from_bytes(id(99)));
    assert_eq!(state.validate(), Err(DomainError::InvariantViolation));
    state.session_ids.insert(session_id, user_id);
    state
        .nicknames
        .insert(nickname.clone(), UserId::from_bytes(id(98)));
    assert_eq!(state.validate(), Err(DomainError::InvariantViolation));
    state.nicknames.insert(nickname, user_id);
    state
        .public_cloaks
        .insert(public_cloak, UserId::from_bytes(id(97)));
    assert_eq!(state.validate(), Err(DomainError::InvariantViolation));

    let mut state = DomainState::new();
    let value = channel(4, "#indexed")?;
    state.insert_channel(value);
    assert_eq!(state.validate(), Err(DomainError::InvariantViolation));

    let mut state = DomainState::new();
    let value = channel(4, "#indexed")?;
    state
        .channel_names
        .insert(value.name.clone(), ChannelInstanceId::from_bytes(id(99)));
    state.insert_channel(value);
    assert_eq!(state.validate(), Err(DomainError::InvariantViolation));

    let mut state = DomainState::new();
    let value = channel(4, "#wrong-channel-key")?;
    let wrong_id = ChannelInstanceId::from_bytes(id(98));
    state.channel_names.insert(value.name.clone(), wrong_id);
    state.index_visibility(value.channel_id, value.visibility);
    state.channels.insert(wrong_id, value);
    assert_eq!(state.validate(), Err(DomainError::InvariantViolation));
    Ok(())
}

#[test]
fn the_listed_channels_are_those_that_are_not_hidden() -> Result<(), DomainError> {
    let mut owner = session(5, None)?;
    let value = channel(5, "#listed")?;
    owner.joined_channels.insert(value.channel_id);
    let mut state = DomainState::new();
    state.insert_session(owner);
    state
        .channel_names
        .insert(value.name.clone(), value.channel_id);
    state.insert_channel(value);
    assert_eq!(state.validate(), Ok(()));
    state.listed_channels.clear();
    assert_eq!(state.validate(), Err(DomainError::InvariantViolation));
    Ok(())
}

#[test]
fn channel_membership_and_account_indexes_reject_each_corrupt_relation() -> Result<(), DomainError>
{
    let mut state = DomainState::new();
    let value = channel(15, "#missing-role-account")?;
    let channel_id = value.channel_id;
    let mut value = value;
    value.role_grants.insert(account(15), Role::Owner);
    value.persistence = PersistencePolicy::Registered;
    state.channel_names.insert(value.name.clone(), channel_id);
    state.insert_channel(value);
    assert_eq!(state.validate(), Err(DomainError::InvariantViolation));

    let mut state = DomainState::new();
    let value = channel(16, "#missing-member-session")?;
    state
        .channel_names
        .insert(value.name.clone(), value.channel_id);
    state.insert_channel(value);
    assert_eq!(state.validate(), Err(DomainError::InvariantViolation));

    let mut state = DomainState::new();
    let live = session(17, None)?;
    let live_user = live.user_id;
    state.insert_session(live);
    let mut value = channel(18, "#member-key")?;
    let existing = value
        .memberships
        .values()
        .next()
        .copied()
        .ok_or(DomainError::InvariantViolation)?;
    value.memberships.clear();
    value.memberships.insert(live_user, existing);
    state
        .channel_names
        .insert(value.name.clone(), value.channel_id);
    state.insert_channel(value);
    assert_eq!(state.validate(), Err(DomainError::InvariantViolation));

    let account_id = account(19);
    let mut state = DomainState::new();
    state.accounts.insert(
        account_id,
        AccountState::new(account_id, [1; 32], Generation::new(1), Revision::new(1)),
    );
    let live = session(19, Some(account_id))?;
    let live_user = live.user_id;
    state.insert_session(live);
    let mut value = channel(20, "#member-account")?;
    value.memberships.clear();
    value
        .memberships
        .insert(live_user, Membership::new(live_user, None, Role::Member));
    state
        .channel_names
        .insert(value.name.clone(), value.channel_id);
    state.insert_channel(value);
    assert_eq!(state.validate(), Err(DomainError::InvariantViolation));

    let mut state = DomainState::new();
    state.accounts.insert(
        account_id,
        AccountState::new(account_id, [1; 32], Generation::new(1), Revision::new(1)),
    );
    let live = session(20, Some(account_id))?;
    let live_user = live.user_id;
    state.insert_session(live);
    let mut value = channel(21, "#reverse-membership")?;
    value.memberships.clear();
    value.memberships.insert(
        live_user,
        Membership::new(live_user, Some(account_id), Role::Member),
    );
    state
        .channel_names
        .insert(value.name.clone(), value.channel_id);
    state.insert_channel(value);
    assert_eq!(state.validate(), Err(DomainError::InvariantViolation));

    // An invite whose guest target has no live session dangles.
    let mut state = DomainState::new();
    let live = session(23, None)?;
    let live_user = live.user_id;
    state.insert_session(live);
    let mut value = channel(23, "#dangling-invite")?;
    value.memberships.clear();
    value
        .memberships
        .insert(live_user, Membership::new(live_user, None, Role::Owner));
    value.invites.insert(
        InviteId::from_bytes(id(23)),
        Invite {
            invite_id: InviteId::from_bytes(id(23)),
            target: Principal::Guest(UserId::from_bytes(id(98))),
            inviter: live_user,
            creation_revision: Revision::new(1),
            expires_at: MonotonicTick::from_ticks(100),
            expires_at_utc: UtcSecond::from_unix_seconds(100),
        },
    );
    state
        .channel_names
        .insert(value.name.clone(), value.channel_id);
    state.insert_channel(value);
    assert_eq!(state.validate(), Err(DomainError::InvariantViolation));

    // A membership stored under one live user but naming another user is
    // rejected by the channel-level identity check before the cross-index
    // relations are examined.
    let mut state = DomainState::new();
    let mut owner = session(24, None)?;
    let owner_user = owner.user_id;
    let mut member = session(25, None)?;
    let member_user = member.user_id;
    let mut value = channel(24, "#member-identity")?;
    owner.joined_channels.insert(value.channel_id);
    member.joined_channels.insert(value.channel_id);
    state.insert_session(owner);
    state.insert_session(member);
    value.memberships.clear();
    value
        .memberships
        .insert(owner_user, Membership::new(owner_user, None, Role::Owner));
    value.memberships.insert(
        member_user,
        Membership::new(UserId::from_bytes(id(99)), None, Role::Member),
    );
    state
        .channel_names
        .insert(value.name.clone(), value.channel_id);
    state.insert_channel(value);
    assert_eq!(state.validate(), Err(DomainError::InvariantViolation));
    Ok(())
}
