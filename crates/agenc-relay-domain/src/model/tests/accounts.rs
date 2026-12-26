//! Accounts, their nicknames and their devices.
#![forbid(unsafe_code)]

use super::*;

#[test]
fn account_and_membership_invariants_reject_corrupt_value_state() -> Result<(), DomainError> {
    let account_id = account(5);
    let mut state = DomainState::new();
    state.accounts.insert(
        account(6),
        AccountState::new(account_id, [1; 32], Generation::new(1), Revision::new(1)),
    );
    assert_eq!(state.validate(), Err(DomainError::InvariantViolation));

    let mut state = DomainState::new();
    let mut value = channel(5, "#membership")?;
    let user_id = value
        .memberships
        .keys()
        .next()
        .copied()
        .ok_or(DomainError::InvariantViolation)?;
    value
        .memberships
        .get_mut(&user_id)
        .ok_or(DomainError::InvariantViolation)?
        .account_id = Some(account_id);
    state
        .channel_names
        .insert(value.name.clone(), value.channel_id);
    state.insert_channel(value);
    assert_eq!(state.validate(), Err(DomainError::InvariantViolation));
    Ok(())
}

#[test]
fn account_limits_reject_corrupt_state() -> Result<(), DomainError> {
    let account_id = account(22);
    let mut contact_limited =
        AccountState::new(account_id, [1; 32], Generation::new(1), Revision::new(1));
    for index in 0..=MAX_CONTACTS_PER_ACCOUNT {
        contact_limited
            .contacts
            .insert(AccountId::from_random(AccountRandomId::from_bytes(
                indexed_id(index)?,
            )));
    }
    let mut state = DomainState::new();
    state.accounts.insert(account_id, contact_limited);
    assert_eq!(state.validate(), Err(DomainError::InvariantViolation));

    let mut reservation_limited =
        AccountState::new(account_id, [1; 32], Generation::new(1), Revision::new(1));
    for index in 0..=MAX_RESERVED_NICKNAMES {
        reservation_limited
            .reserved_nicknames
            .insert(NicknameValue::parse(&format!("reserve{index}"))?);
    }
    let mut state = DomainState::new();
    state.insert_account(reservation_limited);
    assert_eq!(state.validate(), Err(DomainError::InvariantViolation));

    let mut state = DomainState::new();
    state.accounts.insert(
        account_id,
        AccountState::new(account_id, [1; 32], Generation::new(1), Revision::new(1)),
    );
    for index in 0..=MAX_SESSIONS_PER_ACCOUNT {
        let value = session(
            u8::try_from(index + 30).map_err(|_| DomainError::Overflow)?,
            Some(account_id),
        )?;
        state.insert_session(value);
    }
    assert_eq!(state.validate(), Err(DomainError::InvariantViolation));

    // The sessions of devices have their own limit, the list of devices.
    state
        .sessions
        .values_mut()
        .next()
        .ok_or(DomainError::InvariantViolation)?
        .device = Some(device(1).id());
    let listed = state
        .accounts
        .get_mut(&account_id)
        .ok_or(DomainError::InvariantViolation)?;
    listed.roster_number = 1;
    listed.devices = DeviceList::new(vec![device(1)])?;
    assert_eq!(state.validate(), Ok(()));
    Ok(())
}

#[test]
fn nickname_reservations_and_their_index_agree() -> Result<(), DomainError> {
    let first = account(23);
    let second = account(24);
    let reserved = NicknameValue::parse("reserved")?;
    let reserving = |account_id| {
        let mut value =
            AccountState::new(account_id, [1; 32], Generation::new(1), Revision::new(1));
        value.reserved_nicknames.insert(reserved.clone());
        Ok::<_, DomainError>(value)
    };
    let valid = || {
        let mut state = DomainState::new();
        state.insert_account(reserving(first)?);
        state.insert_account(AccountState::new(
            second,
            [1; 32],
            Generation::new(1),
            Revision::new(1),
        ));
        Ok::<_, DomainError>(state)
    };
    assert_eq!(valid()?.validate(), Ok(()));
    assert_eq!(valid()?.nickname_reserved_by(&reserved), Some(first));

    // Two accounts reserve the same nickname.
    let mut state = valid()?;
    state.insert_account(reserving(second)?);
    assert_eq!(state.validate(), Err(DomainError::InvariantViolation));

    // The index misses a reservation, names a wrong account, or has one too many.
    let mut state = valid()?;
    state.reserved_nicknames.clear();
    assert_eq!(state.validate(), Err(DomainError::InvariantViolation));
    state.reserved_nicknames.insert(reserved.clone(), second);
    assert_eq!(state.validate(), Err(DomainError::InvariantViolation));
    state.reserved_nicknames.insert(reserved.clone(), first);
    assert_eq!(state.validate(), Ok(()));
    state
        .reserved_nicknames
        .insert(NicknameValue::parse("nobodys")?, first);
    assert_eq!(state.validate(), Err(DomainError::InvariantViolation));

    // Only the account that reserves a nickname may use it.
    for (holder, expected) in [
        (Some(first), Ok(())),
        (Some(second), Err(DomainError::InvariantViolation)),
        (None, Err(DomainError::InvariantViolation)),
    ] {
        let mut state = valid()?;
        let mut live = session(25, holder)?;
        live.nickname = reserved.clone();
        state.insert_session(live);
        assert_eq!(state.validate(), expected);
    }
    Ok(())
}

#[test]
fn devices_and_their_sessions_reject_each_corrupt_relation() -> Result<(), DomainError> {
    let account_id = account(40);
    let with_devices = |number, devices| {
        let mut value =
            AccountState::new(account_id, [1; 32], Generation::new(1), Revision::new(1));
        value.roster_number = number;
        value.devices = DeviceList::new(devices)?;
        let mut state = DomainState::new();
        state.insert_account(value);
        Ok::<_, DomainError>(state)
    };
    let of_device = |seed, device: AccountDevice| {
        let mut value = session(seed, Some(account_id))?;
        value.device = Some(device.id());
        Ok::<_, DomainError>(value)
    };

    // Devices come from a list, and every list has a number above zero.
    assert_eq!(with_devices(1, vec![device(1)])?.validate(), Ok(()));
    assert_eq!(with_devices(1, Vec::new())?.validate(), Ok(()));
    assert_eq!(
        with_devices(0, vec![device(1)])?.validate(),
        Err(DomainError::InvariantViolation)
    );

    let mut state = with_devices(1, vec![device(1), device(2)])?;
    state.insert_session(of_device(41, device(1))?);
    state.insert_session(of_device(42, device(2))?);
    assert_eq!(state.validate(), Ok(()));

    // A second session of the same device.
    state.insert_session(of_device(43, device(1))?);
    assert_eq!(state.validate(), Err(DomainError::InvariantViolation));

    // A session of a device that the account does not list.
    let mut state = with_devices(1, vec![device(1)])?;
    state.insert_session(of_device(44, device(3))?);
    assert_eq!(state.validate(), Err(DomainError::InvariantViolation));

    // A guest with a device.
    let mut state = with_devices(1, vec![device(1)])?;
    let mut guest = session(45, None)?;
    guest.device = Some(device(1).id());
    state.insert_session(guest);
    assert_eq!(state.validate(), Err(DomainError::InvariantViolation));
    Ok(())
}
