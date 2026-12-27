//! Every index has to agree with what it points to, and a channel names only people who exist.
#![forbid(unsafe_code)]

use super::*;

const NO_CHANNEL: ChannelInstanceId = ChannelInstanceId::from_bytes([99; 16]);
const NOBODY: UserId = UserId::from_bytes([99; 16]);

#[test]
fn an_index_that_does_not_fit_is_refused() -> Result<(), DomainError> {
    each_is_refused(&[
        ("a missing session ID", |state| {
            state.session_ids.pop_first().map(|_| ())
        }),
        ("the session ID of nobody", |state| {
            *state.session_ids.values_mut().next()? = NOBODY;
            Some(())
        }),
        ("one session ID too many", |state| {
            let unused = SessionId::from_bytes([99; 16]);
            state.session_ids.insert(unused, user(1));
            Some(())
        }),
        ("a missing nickname", |state| {
            state.nicknames.pop_first().map(|_| ())
        }),
        ("the nickname of nobody", |state| {
            *state.nicknames.values_mut().next()? = NOBODY;
            Some(())
        }),
        ("one nickname too many", |state| {
            let unused = Nickname::parse("unused").ok()?;
            state.nicknames.insert(unused, user(1));
            Some(())
        }),
        ("a missing cloak", |state| {
            state.public_cloaks.pop_first().map(|_| ())
        }),
        ("the cloak of nobody", |state| {
            *state.public_cloaks.values_mut().next()? = NOBODY;
            Some(())
        }),
        ("one cloak too many", |state| {
            state
                .public_cloaks
                .insert(test_public_cloak(99).ok()?, user(1));
            Some(())
        }),
        ("a missing session of an account", |state| {
            state.account_sessions.get_mut(&account(1))?.pop_first()?;
            Some(())
        }),
        ("one session of an account too many", |state| {
            state.account_sessions.insert(account(2), [NOBODY].into());
            Some(())
        }),
        ("the sessions of another account", |state| {
            let sessions = state.account_sessions.remove(&account(1))?;
            state.account_sessions.insert(account(2), sessions);
            Some(())
        }),
        ("a missing watcher", |state| {
            let nickname = Nickname::parse("user1").ok()?;
            state.watchers.remove(&nickname, user(2));
            Some(())
        }),
        ("a watcher who watches nobody", |state| {
            let nickname = Nickname::parse("user3").ok()?;
            state.watchers.insert(&nickname, user(1));
            Some(())
        }),
        ("a watcher of another nickname", |state| {
            let [watched, other] = ["user1", "user3"].map(Nickname::parse);
            state.watchers.remove(&watched.ok()?, user(2));
            state.watchers.insert(&other.ok()?, user(2));
            Some(())
        }),
        ("a missing channel name", |state| {
            state.channel_names.pop_first().map(|_| ())
        }),
        ("the name of no channel", |state| {
            *state.channel_names.values_mut().next()? = NO_CHANNEL;
            Some(())
        }),
        ("a missing listed channel", |state| {
            state.listed_channels.pop_first().map(|_| ())
        }),
        ("a listed channel that does not exist", |state| {
            state.listed_channels.insert(NO_CHANNEL).then_some(())
        }),
        ("a missing invitation", |state| {
            state.invitations.pop_first().map(|_| ())
        }),
        ("an invitation with another end", |state| {
            *state.invitations.values_mut().next()? = MonotonicTick::from_ticks(99);
            Some(())
        }),
        ("an invitation into no channel", |state| {
            let ((target, _, invite), end) = state.invitations.first_key_value()?;
            let key = (*target, NO_CHANNEL, *invite);
            let end = *end;
            state.invitations.insert(key, end);
            Some(())
        }),
        ("a missing reserved nickname", |state| {
            state.reserved_nicknames.pop_first().map(|_| ())
        }),
        ("a nickname reserved by another account", |state| {
            *state.reserved_nicknames.values_mut().next()? = account(2);
            Some(())
        }),
        ("a nickname that nobody reserves", |state| {
            let nickname = Nickname::parse("nobodys").ok()?;
            state.reserved_nicknames.insert(nickname, account(1));
            Some(())
        }),
    ])
}

#[test]
fn a_value_that_is_stored_under_another_key_is_refused() -> Result<(), DomainError> {
    each_is_refused(&[
        ("a session", |state| {
            let (_, session) = state.sessions.pop_first()?;
            state.sessions.insert(NOBODY, session);
            Some(())
        }),
        ("an account", |state| {
            let account = state.accounts.remove(&account(3))?;
            room(state)?.invites.pop_last()?;
            state.invitations.pop_last()?;
            state.accounts.insert(super::account(4), account);
            Some(())
        }),
        ("a channel", |state| {
            let (_, channel) = state.channels.pop_first()?;
            state.channels.insert(NO_CHANNEL, channel);
            Some(())
        }),
    ])
}

#[test]
fn a_channel_that_names_somebody_who_does_not_exist_is_refused() -> Result<(), DomainError> {
    each_is_refused(&[
        ("a role of no account", |state| {
            state.accounts.remove(&account(2)).map(|_| ())
        }),
        ("an invitation of no account", |state| {
            state.accounts.remove(&account(3)).map(|_| ())
        }),
        ("an invitation of a guest who is gone", |state| {
            state.remove_session(user(3)).map(|_| ())
        }),
        ("a member who is gone", |state| {
            state.remove_session(user(2)).map(|_| ())
        }),
        ("a member with another account", |state| {
            room(state)?.memberships.get_mut(&user(2))?.account_id = Some(account(3));
            Some(())
        }),
        ("a member who does not know it", |state| {
            let guest = state.sessions.get_mut(&user(2))?;
            guest.joined_channels.pop_first().map(|_| ())
        }),
        ("somebody who is no member but believes it", |state| {
            let channel_id = room(state)?.channel_id;
            let guest = state.sessions.get_mut(&user(3))?;
            guest.joined_channels.insert(channel_id).then_some(())
        }),
        ("somebody in a channel that does not exist", |state| {
            let guest = state.sessions.get_mut(&user(3))?;
            guest.joined_channels.insert(NO_CHANNEL).then_some(())
        }),
    ])
}
