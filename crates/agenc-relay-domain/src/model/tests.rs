//! Tests of the state, and what they build it from.
#![forbid(unsafe_code)]

use agenc_relay_types::{
    AccountDevice, AccountRandomId, ChannelName, DeviceList, DisplayName, EntryId, Generation,
    InviteId, MessageId, MonotonicTick, Nickname, TypedMask, UtcSecond,
};

use super::account::{AccountState, Principal};
use super::channel::{
    ChannelKeyVerifier, ChannelState, ChannelTopic, HistoryPolicy, Invite, ListEntry, Membership,
    PersistencePolicy, Role, Visibility,
};
use super::limits::{
    MAX_CHANNELS, MAX_CHANNELS_PER_SESSION, MAX_CONTACTS_PER_ACCOUNT, MAX_INVITES_PER_CHANNEL,
    MAX_MASK_ENTRIES_PER_LIST, MAX_MEMBERS_PER_CHANNEL, MAX_MONITORED_NICKNAMES,
    MAX_RESERVED_NICKNAMES, MAX_ROLE_GRANTS_PER_CHANNEL, MAX_SESSIONS_PER_ACCOUNT,
    OperationalLimitValues, OperationalLimits,
};
use super::session::{SessionSeed, SessionState};
use super::*;
use crate::persist::{DurableAccount, DurableChannel, DurableSession};

mod accounts;
mod channels;
mod indexes;
mod limits;
mod sessions;
mod stored;

const REFUSED: Result<(), DomainError> = Err(DomainError::InvariantViolation);

fn id(seed: u8) -> [u8; 16] {
    [seed; 16]
}

/// An identifier for each number, however many a test needs.
fn numbered(number: usize) -> [u8; 16] {
    let mut bytes = [0xff; 16];
    bytes[..8].copy_from_slice(&number.to_be_bytes());
    bytes
}

fn user(seed: u8) -> UserId {
    UserId::from_bytes(id(seed.wrapping_add(64)))
}

fn account(seed: u8) -> AccountId {
    AccountId::from_random(AccountRandomId::from_bytes(id(seed)))
}

fn new_account(account_id: AccountId) -> AccountState {
    AccountState::new(account_id, [1; 32], Generation::new(1), Revision::new(1))
}

fn session(seed: u8, account_id: Option<AccountId>) -> Result<SessionState, DomainError> {
    Ok(SessionState::from_seed(SessionSeed {
        session_id: SessionId::from_bytes(id(seed)),
        user_id: user(seed),
        home_server_id: ServerId::from_bytes(id(240)),
        account_id,
        device: None,
        account_session_generation: Generation::new(u64::from(account_id.is_some())),
        nickname: Nickname::parse(&format!("user{seed}"))?,
        display_name: DisplayName::prepare(&format!("User {seed}"))?,
        public_cloak: test_public_cloak(seed)?,
        created_at_utc: UtcSecond::from_unix_seconds(10),
        revision: Revision::new(1),
    }))
}

fn device(seed: u8) -> AccountDevice {
    AccountDevice {
        leaf_hash: [seed; 32],
        login_hash: [seed.wrapping_add(100); 32],
    }
}

/// A channel in which only the person who has made it is.
fn channel(seed: u8, name: &str) -> Result<ChannelState, DomainError> {
    Ok(ChannelState::new_ephemeral(
        ChannelInstanceId::from_bytes(id(seed)),
        ChannelName::parse(name)?,
        Principal::Guest(user(seed)),
        Membership::new(user(seed), None, Role::Owner),
        UtcSecond::from_unix_seconds(10),
        Revision::new(1),
    ))
}

fn invitation(invite_id: InviteId, target: Principal) -> Invite {
    Invite {
        invite_id,
        target,
        inviter: user(1),
        creation_revision: Revision::new(1),
        expires_at: MonotonicTick::from_ticks(100),
        expires_at_utc: UtcSecond::from_unix_seconds(610),
    }
}

/// A network with the registered channel `#room` and a few people:
///
/// - the owner of the room, with the account 1. Two of its devices are there, `user1` in the room
///   and `user4` outside. The account reserves the nickname `user1`;
/// - the account 2, which has a voice in the room, and the account 3, which is invited. Neither is
///   there;
/// - the guest `user2` in the room, who watches `user1`, and the guest `user3`, who is invited.
fn network() -> Result<DomainState, DomainError> {
    let [owner, voice, invited] = [1, 2, 3].map(account);
    let mut of_owner = new_account(owner);
    of_owner.roster_number = 1;
    of_owner.devices = DeviceList::new(vec![device(1), device(2)])?;
    let owned = Nickname::parse("user1")?;
    of_owner.reserved_nicknames.insert(owned.clone());

    let mut state = DomainState::new();
    for account in [of_owner, new_account(voice), new_account(invited)] {
        state.insert_account(account);
    }
    let mut room = channel(1, "#room")?;
    room.persistence = PersistencePolicy::Registered;
    room.role_grants = BTreeMap::from([(owner, Role::Owner), (voice, Role::Voice)]);
    let mut membership = Membership::new(user(1), Some(owner), Role::Member);
    membership.effective_role = Role::Owner;
    let guest = Membership::new(user(2), None, Role::Member);
    room.memberships = BTreeMap::from([(user(1), membership), (user(2), guest)]);
    let room_id = room.channel_id;
    assert!(state.insert_channel(room));

    for (seed, account_id, of_device) in [
        (1, Some(owner), Some(1)),
        (2, None, None),
        (3, None, None),
        (4, Some(owner), Some(2)),
    ] {
        let mut session = session(seed, account_id)?;
        session.device = of_device.map(|seed| device(seed).id());
        if seed < 3 {
            session.joined_channels.insert(room_id);
        }
        if seed == 2 {
            session.monitored_nicknames.insert(owned.clone());
            state.watchers.insert(&owned, session.user_id);
        }
        assert!(state.insert_session(session));
    }
    for (seed, target) in [
        (1, Principal::Guest(user(3))),
        (2, Principal::Account(invited)),
    ] {
        let invite = invitation(InviteId::from_bytes(id(seed)), target);
        state.insert_invite(room_id, invite, Revision::new(1));
    }
    Ok(state)
}

/// Something that spoils a network. Nothing comes back if there was nothing to spoil.
type Change = fn(&mut DomainState) -> Option<()>;

/// Checks that the network is valid, and that it is not after each of the changes.
fn each_is_refused(changes: &[(&str, Change)]) -> Result<(), DomainError> {
    for (name, change) in changes {
        let mut state = network()?;
        assert_eq!(state.validate(), Ok(()));
        assert!(change(&mut state).is_some(), "{name}: nothing to change");
        assert_eq!(state.validate(), REFUSED, "{name}");
    }
    Ok(())
}

fn room(state: &mut DomainState) -> Option<&mut ChannelState> {
    state.channels.values_mut().next()
}
