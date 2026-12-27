//! Accounts and what they can have.
#![forbid(unsafe_code)]

use super::*;

#[test]
fn an_account_has_devices_only_from_a_list_with_a_number() -> Result<(), DomainError> {
    for (number, devices, expected) in [
        (0, Vec::new(), Ok(())),
        (1, Vec::new(), Ok(())),
        (1, vec![device(1)], Ok(())),
        (0, vec![device(1)], REFUSED),
    ] {
        let mut value = new_account(account(1));
        value.roster_number = number;
        value.devices = DeviceList::new(devices)?;
        let mut state = DomainState::new();
        state.insert_account(value);
        assert_eq!(state.validate(), expected);
    }
    Ok(())
}

#[test]
fn a_nickname_is_reserved_by_one_account() -> Result<(), DomainError> {
    each_is_refused(&[("a nickname that two accounts reserve", |state| {
        let nickname = Nickname::parse("user1").ok()?;
        let second = state.accounts.get_mut(&account(2))?;
        second.reserved_nicknames.insert(nickname).then_some(())
    })])
}

#[test]
fn an_account_has_a_limited_number_of_contacts_and_reserved_nicknames() -> Result<(), DomainError> {
    let state_of = |value: &AccountState| {
        let mut state = DomainState::new();
        state.insert_account(value.clone());
        state.validate()
    };
    let mut value = new_account(account(1));
    for number in 0..=MAX_CONTACTS_PER_ACCOUNT {
        assert_eq!(state_of(&value), Ok(()));
        let random = AccountRandomId::from_bytes(numbered(number));
        value.contacts.insert(AccountId::from_random(random));
    }
    assert_eq!(state_of(&value), REFUSED);

    let mut value = new_account(account(1));
    for number in 0..=MAX_RESERVED_NICKNAMES {
        assert_eq!(state_of(&value), Ok(()));
        let nickname = Nickname::parse(&format!("reserved{number}"))?;
        value.reserved_nicknames.insert(nickname);
    }
    assert_eq!(state_of(&value), REFUSED);
    Ok(())
}

#[test]
fn an_account_has_a_limited_number_of_sessions_beside_those_of_its_devices()
-> Result<(), DomainError> {
    let mut state = network()?;
    for seed in 10.. {
        let mut session = session(seed, Some(account(1)))?;
        session.nickname = Nickname::parse(&format!("another{seed}"))?;
        let sessions = usize::from(seed) - 9;
        assert!(state.insert_session(session));
        if sessions > MAX_SESSIONS_PER_ACCOUNT {
            break;
        }
        assert_eq!(state.validate(), Ok(()), "{sessions}");
    }
    assert_eq!(state.validate(), REFUSED);
    Ok(())
}
