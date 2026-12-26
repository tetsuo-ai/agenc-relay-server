//! Sessions, and the indexes that follow from them.
#![forbid(unsafe_code)]

use super::*;

#[test]
fn duplicate_live_public_cloaks_are_rejected_as_corrupt_state() -> Result<(), DomainError> {
    let first = session(5, None)?;
    let mut second = session(6, None)?;
    second.public_cloak = first.public_cloak;

    let mut state = DomainState::new();
    state.insert_session(first);
    state.insert_session(second);

    assert_eq!(state.validate(), Err(DomainError::InvariantViolation));
    Ok(())
}

#[test]
fn the_sessions_of_an_account_are_indexed() -> Result<(), DomainError> {
    let (one, other) = (account(21), account(22));
    let user = |seed: u8| UserId::from_bytes(id(seed + 64));
    let with_accounts = || -> Result<DomainState, DomainError> {
        let mut state = DomainState::new();
        for account in [one, other] {
            state.insert_account(AccountState::new(
                account,
                [1; 32],
                Generation::new(1),
                Revision::new(1),
            ));
        }
        Ok(state)
    };

    let mut state = with_accounts()?;
    for (seed, account) in [(1, Some(one)), (2, None), (3, Some(one)), (4, Some(other))] {
        assert!(state.insert_session(session(seed, account)?));
        assert_eq!(state.validate(), Ok(()));
    }
    assert_eq!(state.users_for_account(one), [user(1), user(3)]);
    assert_eq!(state.users_for_account(other), [user(4)]);
    for seed in 1..=4 {
        assert!(state.remove_session(user(seed)).is_some());
        assert_eq!(state.validate(), Ok(()));
    }
    assert!(state.account_sessions.is_empty());

    // A session that is missing in the index, or stands there under another account.
    let mut state = with_accounts()?;
    state.insert_session(session(1, Some(one))?);
    state.account_sessions.clear();
    assert_eq!(state.validate(), Err(DomainError::InvariantViolation));
    let users = state.account_sessions.entry(other).or_default();
    users.insert(user(1));
    assert_eq!(state.validate(), Err(DomainError::InvariantViolation));
    Ok(())
}

#[test]
fn session_invariants_reject_each_corrupt_identity_and_authority_fence() -> Result<(), DomainError>
{
    let valid = session(10, None)?;
    let mut state = DomainState::new();
    state.session_ids.insert(valid.session_id, valid.user_id);
    state
        .nicknames
        .insert(valid.nickname.clone(), valid.user_id);
    state
        .public_cloaks
        .insert(valid.public_cloak, valid.user_id);
    state.sessions.insert(UserId::from_bytes(id(250)), valid);
    assert_eq!(state.validate(), Err(DomainError::InvariantViolation));

    let mut state = DomainState::new();
    let mut value = session(11, None)?;
    value.account_session_generation = Generation::new(1);
    state.insert_session(value);
    assert_eq!(state.validate(), Err(DomainError::InvariantViolation));

    let registered = account(12);
    let mut state = DomainState::new();
    state.insert_session(session(12, Some(registered))?);
    assert_eq!(state.validate(), Err(DomainError::InvariantViolation));

    let mut state = DomainState::new();
    state.accounts.insert(
        registered,
        AccountState::new(registered, [1; 32], Generation::new(2), Revision::new(1)),
    );
    state.insert_session(session(12, Some(registered))?);
    assert_eq!(state.validate(), Err(DomainError::InvariantViolation));

    let mut state = DomainState::new();
    let mut value = session(13, None)?;
    value
        .joined_channels
        .insert(ChannelInstanceId::from_bytes(id(13)));
    state.insert_session(value);
    assert_eq!(state.validate(), Err(DomainError::InvariantViolation));

    let mut state = DomainState::new();
    let mut value = session(14, None)?;
    for index in 0..=MAX_CHANNELS_PER_SESSION {
        value
            .joined_channels
            .insert(ChannelInstanceId::from_bytes(indexed_id(index)?));
    }
    state.insert_session(value);
    assert_eq!(state.validate(), Err(DomainError::InvariantViolation));
    Ok(())
}

#[test]
fn monitored_nicknames_have_a_limit() -> Result<(), DomainError> {
    let mut monitored = session(26, None)?;
    let mut state = DomainState::new();
    for index in 0..=MAX_MONITORED_NICKNAMES {
        let nickname = NicknameValue::parse(&format!("watch{index}"))?;
        state.watchers.insert(&nickname, monitored.user_id);
        monitored.monitored_nicknames.insert(nickname);
    }
    state.insert_session(monitored);
    assert_eq!(state.validate(), Err(DomainError::InvariantViolation));

    Ok(())
}
