//! Sessions: how they belong to an account, and what they can have.
#![forbid(unsafe_code)]

use super::*;

#[test]
fn a_session_that_does_not_fit_its_account_is_refused() -> Result<(), DomainError> {
    each_is_refused(&[
        ("a guest with a session generation", |state| {
            let guest = state.sessions.get_mut(&user(3))?;
            guest.account_session_generation = Generation::new(1);
            Some(())
        }),
        ("a guest with a device", |state| {
            state.sessions.get_mut(&user(3))?.device = Some(device(1).id());
            Some(())
        }),
        ("a login into no account", |state| {
            let guest = state.sessions.get_mut(&user(3))?;
            guest.account_id = Some(account(4));
            guest.account_session_generation = Generation::new(1);
            state.account_sessions.insert(account(4), [user(3)].into());
            Some(())
        }),
        ("a login with an older password", |state| {
            state.accounts.get_mut(&account(1))?.session_generation = Generation::new(2);
            Some(())
        }),
        ("a device that the account does not have", |state| {
            state.sessions.get_mut(&user(4))?.device = Some(device(3).id());
            Some(())
        }),
        ("a second session of a device", |state| {
            state.sessions.get_mut(&user(4))?.device = Some(device(1).id());
            Some(())
        }),
        ("a nickname that somebody else reserves", |state| {
            let used = Nickname::parse("user2").ok()?;
            let owner = state.accounts.get_mut(&account(1))?;
            owner.reserved_nicknames.insert(used.clone());
            state.reserved_nicknames.insert(used, account(1));
            Some(())
        }),
    ])
}

#[test]
fn an_account_has_each_of_its_sessions_until_it_ends() -> Result<(), DomainError> {
    let (one, other) = (account(1), account(2));
    let mut state = DomainState::new();
    for account_id in [one, other] {
        state.insert_account(new_account(account_id));
    }
    for (seed, account_id) in [(1, Some(one)), (2, None), (3, Some(one)), (4, Some(other))] {
        assert!(state.insert_session(session(seed, account_id)?));
        assert_eq!(state.validate(), Ok(()));
    }
    assert_eq!(state.users_for_account(one), [user(1), user(3)]);
    assert_eq!(state.users_for_account(other), [user(4)]);
    for seed in 1..=4 {
        assert!(state.remove_session(user(seed)).is_some());
        assert_eq!(state.validate(), Ok(()));
    }
    assert!(state.account_sessions.is_empty());
    Ok(())
}

#[test]
fn a_session_is_in_a_limited_number_of_channels() -> Result<(), DomainError> {
    let mut state = DomainState::new();
    assert!(state.insert_session(session(1, None)?));
    for number in 0..=MAX_CHANNELS_PER_SESSION {
        assert_eq!(state.validate(), Ok(()));
        let mut another = channel(1, &format!("#room{number}"))?;
        another.channel_id = ChannelInstanceId::from_bytes(numbered(number));
        let session = state.sessions.get_mut(&user(1));
        let session = session.ok_or(DomainError::NotFound)?;
        session.joined_channels.insert(another.channel_id);
        assert!(state.insert_channel(another));
    }
    assert_eq!(state.validate(), REFUSED);
    Ok(())
}

#[test]
fn a_session_watches_a_limited_number_of_nicknames() -> Result<(), DomainError> {
    let mut state = DomainState::new();
    assert!(state.insert_session(session(1, None)?));
    for number in 0..=MAX_MONITORED_NICKNAMES {
        assert_eq!(state.validate(), Ok(()));
        let nickname = Nickname::parse(&format!("watched{number}"))?;
        state.watchers.insert(&nickname, user(1));
        let session = state.sessions.get_mut(&user(1));
        let session = session.ok_or(DomainError::NotFound)?;
        session.monitored_nicknames.insert(nickname);
    }
    assert_eq!(state.validate(), REFUSED);
    Ok(())
}
