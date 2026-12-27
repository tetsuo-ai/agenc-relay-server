//! What a channel can be and have.
#![forbid(unsafe_code)]

use super::*;

/// The same channel after it is registered for the account of its owner.
fn registered() -> Result<ChannelState, DomainError> {
    let mut value = channel(1, "#room")?;
    value.persistence = PersistencePolicy::Registered;
    value.role_grants.insert(account(1), Role::Owner);
    let mut membership = Membership::new(user(1), Some(account(1)), Role::Member);
    membership.effective_role = Role::Owner;
    value.memberships.insert(user(1), membership);
    Ok(value)
}

/// Something that spoils a channel.
type Change = fn(&mut ChannelState);

fn each_is_refused(channel: &ChannelState, changes: &[(&str, Change)]) -> Result<(), DomainError> {
    channel.validate()?;
    for (name, change) in changes {
        let mut value = channel.clone();
        change(&mut value);
        assert_eq!(value.validate(), REFUSED, "{name}");
    }
    Ok(())
}

fn owner(channel: &mut ChannelState) -> &mut Membership {
    channel.memberships.values_mut().next().expect("a member")
}

fn invite(channel: &mut ChannelState, revision: u64) {
    let invite_id = InviteId::from_bytes(id(8));
    let mut invite = invitation(invite_id, Principal::Guest(user(2)));
    invite.creation_revision = Revision::new(revision);
    channel.invites.insert(invite_id, invite);
}

#[test]
fn a_channel_that_is_not_registered_lasts_as_long_as_its_members() -> Result<(), DomainError> {
    each_is_refused(
        &channel(1, "#room")?,
        &[
            ("nobody in it", |channel| channel.memberships.clear()),
            ("a role of an account", |channel| {
                channel.role_grants.insert(account(3), Role::Owner);
            }),
            ("messages that are kept", |channel| {
                channel.history = HistoryPolicy::OneHour;
            }),
        ],
    )
}

#[test]
fn a_registered_channel_has_an_owner_and_every_role_from_an_account() -> Result<(), DomainError> {
    let value = registered()?;
    let mut empty = value.clone();
    empty.memberships.clear();
    assert_eq!(empty.validate(), Ok(()));
    each_is_refused(
        &empty,
        &[
            ("no role", |channel| channel.role_grants.clear()),
            ("no owner", |channel| {
                channel.role_grants.insert(account(1), Role::Administrator);
            }),
            ("the role that everybody has", |channel| {
                channel.role_grants.insert(account(3), Role::Member);
            }),
            ("kept messages that nobody can find", |channel| {
                channel.history = HistoryPolicy::OneHour;
                channel.visibility = Visibility::Unlisted;
            }),
        ],
    )?;
    each_is_refused(
        &value,
        &[("a role of the session of an account", |channel| {
            owner(channel).session_role = Role::Owner;
        })],
    )
}

#[test]
fn a_channel_that_contradicts_itself_is_refused() -> Result<(), DomainError> {
    let mut with_key = channel(1, "#room")?;
    with_key.modes.join_key = true;
    with_key.key_verifier = Some(ChannelKeyVerifier::new(id(7), [9; 32]));
    each_is_refused(
        &with_key,
        &[
            ("a key without its mode", |channel| {
                channel.modes.join_key = false;
            }),
            ("the mode without a key", |channel| {
                channel.key_verifier = None;
            }),
            ("a role that is not the highest", |channel| {
                owner(channel).effective_role = Role::Member;
            }),
            ("a member under the ID of somebody else", |channel| {
                owner(channel).user_id = user(2);
            }),
            ("a member from before the network", |channel| {
                owner(channel).membership_revision = Revision::new(0);
            }),
            ("a member from after the last change", |channel| {
                owner(channel).membership_revision = Revision::new(2);
            }),
            ("an invitation under another ID", |channel| {
                invite(channel, 1);
                for invite in channel.invites.values_mut() {
                    invite.invite_id = InviteId::from_bytes(id(9));
                }
            }),
            ("an invitation from before the network", |channel| {
                invite(channel, 0);
            }),
            ("an invitation from after the last change", |channel| {
                invite(channel, 2);
            }),
        ],
    )?;
    let mut invited = with_key;
    invite(&mut invited, 1);
    invited.validate()
}

/// Adds one more of something to a channel. The number is another one each time.
type Add = fn(&mut ChannelState, usize);

fn mask(number: usize) -> ListEntry {
    ListEntry::new(
        EntryId::from_bytes(numbered(number)),
        TypedMask::parse("$n:blocked").expect("a mask"),
        Principal::Guest(user(1)),
        UtcSecond::from_unix_seconds(10),
    )
}

#[test]
fn a_channel_has_a_limited_number_of_everything() -> Result<(), DomainError> {
    let member: Add = |channel, number| {
        let user_id = UserId::from_bytes(numbered(number));
        let member = Membership::new(user_id, None, Role::Member);
        channel.memberships.insert(user_id, member);
    };
    let role: Add = |channel, number| {
        let random = AccountRandomId::from_bytes(numbered(number));
        let account_id = AccountId::from_random(random);
        channel.role_grants.insert(account_id, Role::Voice);
    };
    let invited: Add = |channel, number| {
        let invite_id = InviteId::from_bytes(numbered(number));
        let invite = invitation(invite_id, Principal::Guest(user(2)));
        channel.invites.insert(invite_id, invite);
    };
    // The owner is a member and has a role already.
    for (name, first, limit, add) in [
        ("members", 1, MAX_MEMBERS_PER_CHANNEL, member),
        ("roles", 1, MAX_ROLE_GRANTS_PER_CHANNEL, role),
        ("invitations", 0, MAX_INVITES_PER_CHANNEL, invited),
        ("bans", 0, MAX_MASK_ENTRIES_PER_LIST, |channel, number| {
            channel.bans.push(mask(number));
        }),
        (
            "exceptions",
            0,
            MAX_MASK_ENTRIES_PER_LIST,
            |channel, number| {
                channel.exceptions.push(mask(number));
            },
        ),
        (
            "invited",
            0,
            MAX_MASK_ENTRIES_PER_LIST,
            |channel, number| {
                channel.invite_exceptions.push(mask(number));
            },
        ),
    ] {
        let mut value = registered()?;
        for number in first..limit {
            add(&mut value, number);
        }
        assert_eq!(value.validate(), Ok(()), "{name}");
        add(&mut value, limit);
        assert_eq!(value.validate(), REFUSED, "{name}");
    }
    Ok(())
}
