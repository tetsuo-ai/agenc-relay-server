//! Ceiling, validation and restore outcomes reached only by one field at a
//! time exceeding its bound, by corrupted rows, and by duplicate rows.
#![forbid(unsafe_code)]

use super::*;

#[test]
fn every_usage_ceiling_is_checked_on_its_own() {
    type Exceed = fn(&mut OperationalUsage);
    let exceed: [Exceed; 8] = [
        |usage| usage.sessions_per_account = usize::MAX,
        |usage| usage.channels_per_session = usize::MAX,
        |usage| usage.members_per_channel = usize::MAX,
        |usage| usage.channels = usize::MAX,
        |usage| usage.invites_per_channel = usize::MAX,
        |usage| usage.invites_per_principal = usize::MAX,
        |usage| usage.invites_global = usize::MAX,
        |usage| usage.contacts_per_account = usize::MAX,
    ];
    assert!(OperationalLimits::HARD_MAX.admits(OperationalUsage::default()));
    for raise in exceed {
        let mut usage = OperationalUsage::default();
        raise(&mut usage);
        assert!(!OperationalLimits::HARD_MAX.admits(usage));
    }
}

#[test]
fn a_stored_empty_topic_is_refused() -> Result<(), DomainError> {
    let mut value = channel(2, "#empty")?;
    value.topic = Some(ChannelTopic {
        text: TopicText::try_from_str("", agenc_relay_types::ControlPolicy::RejectAll)?,
        message_id: MessageId::from_bytes(id(2)),
        setter: UserId::from_bytes(id(66)),
        set_at: UtcSecond::from_unix_seconds(11),
    });
    let row = DurableChannel::from_state(&value);
    assert!(row.topic.is_some());
    assert_eq!(
        row.into_state(
            MonotonicTick::from_ticks(1),
            UtcSecond::from_unix_seconds(12)
        )
        .err(),
        Some(DomainError::InvalidArgument)
    );
    Ok(())
}

#[test]
fn nobody_is_away_without_a_text() -> Result<(), DomainError> {
    let away = |text| {
        let text = AwayText::try_from_str(text, agenc_relay_types::ControlPolicy::RejectAll)?;
        crate::CanonicalCommand::presence(crate::PresenceCommand::Away(Some(text)))
    };
    assert_eq!(away("").err(), Some(DomainError::InvalidArgument));
    assert!(away("lunch").is_ok());
    Ok(())
}

#[test]
fn an_ephemeral_channel_carries_no_role_grants() -> Result<(), DomainError> {
    let mut value = channel(3, "#grants")?;
    value.role_grants.insert(account(3), Role::Owner);
    assert_eq!(value.validate(), Err(DomainError::InvariantViolation));
    Ok(())
}

#[test]
fn role_grants_beyond_the_channel_limit_are_invalid() -> Result<(), DomainError> {
    let mut value = channel(4, "#many")?;
    value.persistence = PersistencePolicy::Registered;
    for index in 0..=MAX_ROLE_GRANTS_PER_CHANNEL {
        let account_id = AccountId::from_random(AccountRandomId::from_bytes(indexed_id(index)?));
        value.role_grants.insert(account_id, Role::Owner);
    }
    assert!(!value.collection_limits_are_valid());
    Ok(())
}

#[test]
fn a_role_grant_to_a_plain_member_is_invalid() -> Result<(), DomainError> {
    let mut value = channel(4, "#plain")?;
    value.persistence = PersistencePolicy::Registered;
    value.memberships.clear();
    value.role_grants.insert(account(3), Role::Owner);
    assert_eq!(value.validate(), Ok(()));
    value.role_grants.insert(account(4), Role::Member);
    assert_eq!(value.validate(), Err(DomainError::InvariantViolation));
    Ok(())
}

#[test]
fn memberships_and_invites_ahead_of_the_channel_or_misfiled_are_invalid() -> Result<(), DomainError>
{
    let mut value = channel(5, "#ahead")?;
    for membership in value.memberships.values_mut() {
        membership.membership_revision = Revision::new(9)?;
    }
    assert!(!value.membership_identities_are_valid());

    let mut value = channel(6, "#misfiled")?;
    value.invites.insert(
        InviteId::from_bytes(id(9)),
        Invite {
            invite_id: InviteId::from_bytes(id(8)),
            target: Principal::Guest(UserId::from_bytes(id(70))),
            inviter: UserId::from_bytes(id(70)),
            creation_revision: Revision::new(1)?,
            expires_at: MonotonicTick::from_ticks(100),
            expires_at_utc: UtcSecond::from_unix_seconds(610),
        },
    );
    assert!(!value.invite_identities_are_valid());
    Ok(())
}

#[test]
fn guest_sessions_count_toward_no_account_ceiling() -> Result<(), DomainError> {
    let mut state = DomainState::new()?;
    let guest = session(7, None)?;
    state.sessions.insert(guest.user_id, guest);
    let usage = state.operational_usage()?;
    assert_eq!(usage.sessions_per_account, 0);
    Ok(())
}

#[test]
fn a_channel_is_quarantined_once() -> Result<(), DomainError> {
    let mut state = DomainState::new()?;
    let mut value = channel(8, "#quarantine")?;
    value.persistence = PersistencePolicy::Registered;
    let channel_id = value.channel_id;
    state.channel_names.insert(value.name.clone(), channel_id);
    state.insert_channel(value);
    state.admin_quarantine_channel(channel_id)?;
    assert_eq!(
        state.admin_quarantine_channel(channel_id),
        Err(DomainError::NotFound)
    );
    Ok(())
}

/// A registered channel row without members, as a pre-cutover restore holds.
fn durable(seed: u8, name: &str) -> Result<DurableChannel, DomainError> {
    let mut value = channel(seed, name)?;
    value.memberships.clear();
    value.persistence = PersistencePolicy::Registered;
    value.role_grants.insert(account(seed), Role::Owner);
    Ok(DurableChannel::from_state(&value))
}

fn account_row(seed: u8) -> Result<DurableAccount, DomainError> {
    Ok(DurableAccount::from_state(&AccountState::new(
        account(seed),
        [1; 32],
        Generation::new(1)?,
        Revision::new(1)?,
    )))
}

#[test]
fn restore_refuses_duplicate_accounts_and_channels() -> Result<(), DomainError> {
    let revision = Revision::new(1)?;
    let accounts = || -> Result<Vec<DurableAccount>, DomainError> {
        Ok(vec![account_row(1)?, account_row(2)?])
    };
    assert_eq!(
        DomainState::restore(
            revision,
            accounts()?,
            Vec::new(),
            vec![durable(1, "#a")?],
            MonotonicTick::from_ticks(1),
            UtcSecond::from_unix_seconds(1)
        )
        .err(),
        None
    );
    assert!(
        DomainState::restore(
            revision,
            vec![account_row(1)?, account_row(1)?],
            Vec::new(),
            Vec::new(),
            MonotonicTick::from_ticks(1),
            UtcSecond::from_unix_seconds(1)
        )
        .is_err()
    );
    assert!(
        DomainState::restore(
            revision,
            accounts()?,
            Vec::new(),
            vec![durable(1, "#a")?, durable(2, "#a")?],
            MonotonicTick::from_ticks(1),
            UtcSecond::from_unix_seconds(1)
        )
        .is_err()
    );
    assert!(
        DomainState::restore(
            revision,
            accounts()?,
            Vec::new(),
            vec![durable(1, "#a")?, durable(1, "#b")?],
            MonotonicTick::from_ticks(1),
            UtcSecond::from_unix_seconds(1)
        )
        .is_err()
    );
    Ok(())
}

#[test]
fn restore_refuses_each_duplicate_session_identity_and_channel_id() -> Result<(), DomainError> {
    let revision = Revision::new(1)?;
    let first = session(1, None)?;
    let mut same_nickname = session(2, None)?;
    same_nickname.nickname = first.nickname.clone();
    let mut same_cloak = session(3, None)?;
    same_cloak.public_cloak = first.public_cloak;
    let mut same_user = session(4, None)?;
    same_user.user_id = first.user_id;
    for other in [same_nickname, same_cloak, same_user] {
        let sessions = vec![
            crate::DurableSession::from_state(&first),
            crate::DurableSession::from_state(&other),
        ];
        assert!(
            DomainState::restore(
                revision,
                Vec::new(),
                sessions,
                Vec::new(),
                MonotonicTick::from_ticks(1),
                UtcSecond::from_unix_seconds(1),
            )
            .is_err()
        );
    }
    assert!(
        DomainState::restore(
            revision,
            vec![account_row(1)?],
            Vec::new(),
            vec![durable(1, "#a")?, durable(1, "#b")?],
            MonotonicTick::from_ticks(1),
            UtcSecond::from_unix_seconds(1),
        )
        .is_err()
    );
    Ok(())
}

/// One account with two devices, and one session of the first device.
fn device_rows() -> Result<(DurableAccount, crate::DurableSession), DomainError> {
    let mut owner = account_row(1)?;
    owner.roster_number = 1;
    owner.devices = DeviceList::new(vec![device(1), device(2)])?;
    let mut live = session(1, Some(account(1)))?;
    live.device = Some(device(1).id());
    Ok((owner, crate::DurableSession::from_state(&live)))
}

fn restore_sessions(
    accounts: Vec<DurableAccount>,
    sessions: Vec<crate::DurableSession>,
) -> Result<DomainState, DomainError> {
    DomainState::restore(
        Revision::new(1)?,
        accounts,
        sessions,
        Vec::new(),
        MonotonicTick::from_ticks(1),
        UtcSecond::from_unix_seconds(1),
    )
}

#[test]
fn restore_refuses_devices_that_do_not_fit_their_account() -> Result<(), DomainError> {
    let (owner, live) = device_rows()?;
    let state = restore_sessions(vec![owner.clone()], vec![live.clone()])?;
    assert!(state.durable_account(account(1)) == Some(owner.clone()));
    assert!(state.durable_session(live.user_id) == Some(live.clone()));

    // The account does not list the device.
    let mut stranger = live.clone();
    stranger.device = Some(device(3).id());
    // A second session of the same device.
    let mut second = crate::DurableSession::from_state(&session(2, Some(account(1)))?);
    second.device = live.device;
    // A list of devices always has a number above zero.
    let mut unnumbered = owner.clone();
    unnumbered.roster_number = 0;
    for (accounts, sessions) in [
        (vec![owner.clone()], vec![stranger]),
        (vec![owner], vec![live, second]),
        (vec![unnumbered], Vec::new()),
    ] {
        assert_eq!(
            restore_sessions(accounts, sessions).err(),
            Some(DomainError::InvariantViolation)
        );
    }
    Ok(())
}

#[test]
fn restore_rebuilds_the_index_of_reserved_nicknames() -> Result<(), DomainError> {
    let nickname = NicknameValue::parse("reserved")?;
    let mut owner = account_row(1)?;
    owner.reserved_nicknames = vec![nickname.clone()];
    let state = restore_sessions(vec![owner.clone(), account_row(2)?], Vec::new())?;
    assert_eq!(state.nickname_reserved_by(&nickname), Some(account(1)));

    // Two accounts cannot reserve the same nickname.
    let mut second = account_row(2)?;
    second.reserved_nicknames = vec![nickname.clone()];
    assert_eq!(
        restore_sessions(vec![owner.clone(), second], Vec::new()).err(),
        Some(DomainError::InvariantViolation)
    );
    // Nobody but the account itself can use it.
    for (holder, expected) in [
        (Some(account(1)), None),
        (Some(account(2)), Some(DomainError::InvariantViolation)),
        (None, Some(DomainError::InvariantViolation)),
    ] {
        let mut live = session(3, holder)?;
        live.nickname = nickname.clone();
        let sessions = vec![crate::DurableSession::from_state(&live)];
        assert_eq!(
            restore_sessions(vec![owner.clone(), account_row(2)?], sessions).err(),
            expected
        );
    }
    Ok(())
}
