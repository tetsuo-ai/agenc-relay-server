//! What a start makes of the stored rows.
#![forbid(unsafe_code)]

use super::*;

fn restore(
    accounts: Vec<DurableAccount>,
    sessions: Vec<DurableSession>,
    channels: Vec<DurableChannel>,
) -> Result<DomainState, DomainError> {
    let tick = MonotonicTick::from_ticks(1);
    let now = UtcSecond::from_unix_seconds(1);
    DomainState::restore(Revision::new(1), accounts, sessions, channels, tick, now)
}

#[test]
fn a_name_or_an_identifier_that_is_stored_twice_is_refused() -> Result<(), DomainError> {
    let accounts = |seeds: &[u8]| -> Vec<_> {
        let accounts = seeds.iter().map(|seed| new_account(account(*seed)));
        accounts
            .map(|value| DurableAccount::from_state(&value))
            .collect()
    };
    assert!(restore(accounts(&[1, 2]), Vec::new(), Vec::new()).is_ok());
    assert!(restore(accounts(&[1, 1]), Vec::new(), Vec::new()).is_err());

    let first = session(1, None)?;
    let second = session(2, None)?;
    let sessions = |change: fn(&mut SessionState, &SessionState)| {
        let mut other = second.clone();
        change(&mut other, &first);
        let rows = [&first, &other].map(DurableSession::from_state);
        restore(Vec::new(), rows.to_vec(), Vec::new())
    };
    assert!(sessions(|_, _| ()).is_ok());
    for change in [
        |other: &mut SessionState, first: &SessionState| other.user_id = first.user_id,
        |other: &mut SessionState, first: &SessionState| other.session_id = first.session_id,
        |other: &mut SessionState, first: &SessionState| {
            other.nickname = first.nickname.clone();
        },
        |other: &mut SessionState, first: &SessionState| other.public_cloak = first.public_cloak,
    ] {
        assert!(sessions(change).is_err());
    }

    let channels = |rows: [(u8, &str); 2]| {
        let rows = rows.map(|(seed, name)| -> Result<_, DomainError> {
            let mut value = channel(seed, name)?;
            value.persistence = PersistencePolicy::Registered;
            value.memberships.clear();
            value.role_grants.insert(account(1), Role::Owner);
            Ok(DurableChannel::from_state(&value))
        });
        let rows = rows.into_iter().collect::<Result<_, _>>()?;
        restore(accounts(&[1]), Vec::new(), rows)
    };
    assert!(channels([(1, "#a"), (2, "#b")]).is_ok());
    assert!(channels([(1, "#a"), (2, "#A")]).is_err());
    assert!(channels([(1, "#a"), (1, "#b")]).is_err());
    Ok(())
}

/// Two values as the database keeps them, the other way round, and one of them twice.
fn orders<T: Clone>(first: T, second: T) -> [(Vec<T>, bool); 3] {
    [
        (vec![first.clone(), second.clone()], true),
        (vec![second, first.clone()], false),
        (vec![first.clone(), first], false),
    ]
}

#[test]
fn a_stored_list_has_its_order_and_nothing_twice() -> Result<(), DomainError> {
    let account_row = DurableAccount::from_state(&new_account(account(1)));
    for (contacts, is_right) in orders(account(2), account(3)) {
        let mut row = account_row.clone();
        row.contacts = contacts;
        assert_eq!(row.into_state().is_ok(), is_right);
    }
    for (nicknames, is_right) in orders(Nickname::parse("ann")?, Nickname::parse("Bob")?) {
        let mut row = account_row.clone();
        row.reserved_nicknames = nicknames;
        assert_eq!(row.into_state().is_ok(), is_right);
    }
    let channels = [1, 2].map(|seed| ChannelInstanceId::from_bytes(id(seed)));
    for (channels, is_right) in orders(channels[0], channels[1]) {
        let mut row = DurableSession::from_state(&session(1, None)?);
        row.joined_channels = channels;
        assert_eq!(row.into_state().is_ok(), is_right);
    }

    let row_with = |seed| {
        let mut value = channel(seed, "#room")?;
        let invite_id = InviteId::from_bytes(id(seed));
        let invite = invitation(invite_id, Principal::Guest(user(9)));
        value.invites.insert(invite_id, invite);
        value.role_grants.insert(account(seed), Role::Voice);
        Ok::<_, DomainError>(DurableChannel::from_state(&value))
    };
    let (first, second) = (row_with(1)?, row_with(2)?);
    let is_restored = |row: DurableChannel| {
        let tick = MonotonicTick::from_ticks(1);
        row.into_state(tick, UtcSecond::from_unix_seconds(1))
            .is_ok()
    };
    for (memberships, is_right) in orders(first.memberships[0], second.memberships[0]) {
        let mut row = first.clone();
        row.memberships = memberships;
        assert_eq!(is_restored(row), is_right);
    }
    for (invites, is_right) in orders(first.invites[0], second.invites[0]) {
        let mut row = first.clone();
        row.invites = invites;
        assert_eq!(is_restored(row), is_right);
    }
    for (roles, is_right) in orders(first.role_grants[0], second.role_grants[0]) {
        let mut row = first.clone();
        row.role_grants = roles;
        assert_eq!(is_restored(row), is_right);
    }
    Ok(())
}

#[test]
fn a_channel_without_a_topic_is_stored_without_one() -> Result<(), DomainError> {
    let restored = |text: &str| {
        let mut value = channel(2, "#room")?;
        value.topic = Some(ChannelTopic {
            text: TopicText::try_from_str(text, agenc_relay_types::ControlPolicy::RejectAll)?,
            message_id: MessageId::from_bytes(id(2)),
            setter: user(2),
            set_at: UtcSecond::from_unix_seconds(11),
        });
        let tick = MonotonicTick::from_ticks(1);
        DurableChannel::from_state(&value).into_state(tick, UtcSecond::from_unix_seconds(12))
    };
    assert!(restored("A topic").is_ok());
    assert_eq!(restored("").err(), Some(DomainError::InvalidArgument));
    Ok(())
}
