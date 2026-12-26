//! Tests of the state, and what they build it from.
#![forbid(unsafe_code)]

use agenc_relay_types::{
    AccountDevice, AccountRandomId, DeviceList, EntryId, Generation, InviteId, MessageId,
    MonotonicTick, TypedMask, UtcSecond,
};

use super::account::{AccountState, Principal};
use super::channel::{
    ChannelKeyVerifier, ChannelState, ChannelTopic, HistoryPolicy, Invite, ListEntry, Membership,
    PersistencePolicy, Role, Visibility,
};
use super::checks::validate_network_invite_count;
use super::limits::{
    MAX_CHANNELS, MAX_CHANNELS_PER_SESSION, MAX_CONTACTS_PER_ACCOUNT, MAX_INVITES_NETWORK_WIDE,
    MAX_INVITES_PER_CHANNEL, MAX_MASK_ENTRIES_PER_LIST, MAX_MEMBERS_PER_CHANNEL,
    MAX_MONITORED_NICKNAMES, MAX_RESERVED_NICKNAMES, MAX_ROLE_GRANTS_PER_CHANNEL,
    MAX_SESSIONS_PER_ACCOUNT, OperationalLimitValues, OperationalLimits,
};
use super::names::{AwayText, ChannelNameValue, DisplayNameValue, NicknameValue, TopicText};
use super::session::{SessionSeed, SessionState};
use super::*;
use crate::persist::{DurableAccount, DurableChannel};

mod accounts;
mod admin_fences;
mod channels;
mod indexes;
mod limits;
mod reach;
mod sessions;

fn id(seed: u8) -> [u8; 16] {
    [seed; 16]
}

fn account(seed: u8) -> AccountId {
    AccountId::from_random(AccountRandomId::from_bytes(id(seed)))
}

fn session(seed: u8, account_id: Option<AccountId>) -> Result<SessionState, DomainError> {
    Ok(SessionState::from_seed(SessionSeed {
        session_id: SessionId::from_bytes(id(seed)),
        user_id: UserId::from_bytes(id(seed.wrapping_add(64))),
        home_server_id: ServerId::from_bytes(id(240)),
        account_id,
        device: None,
        account_session_generation: Generation::new(u64::from(account_id.is_some())),
        nickname: NicknameValue::parse(&format!("user{seed}"))?,
        display_name: DisplayNameValue::prepare(&format!("User {seed}"))?,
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

fn channel(seed: u8, name: &str) -> Result<ChannelState, DomainError> {
    let user_id = UserId::from_bytes(id(seed.wrapping_add(64)));
    Ok(ChannelState::new_ephemeral(
        ChannelInstanceId::from_bytes(id(seed)),
        ChannelNameValue::parse(name)?,
        Principal::Guest(user_id),
        Membership::new(user_id, None, Role::Owner),
        UtcSecond::from_unix_seconds(10),
        Revision::new(1),
    ))
}

fn entry(seed: u8) -> Result<ListEntry, DomainError> {
    Ok(ListEntry::new(
        EntryId::from_bytes(id(seed)),
        TypedMask::parse("$n:blocked")?,
        Principal::Guest(UserId::from_bytes(id(seed))),
        UtcSecond::from_unix_seconds(10),
    ))
}

fn indexed_id(index: usize) -> Result<[u8; 16], DomainError> {
    let mut raw = [0_u8; 16];
    raw[..8].copy_from_slice(
        &u64::try_from(index)
            .map_err(|_| DomainError::Overflow)?
            .to_be_bytes(),
    );
    Ok(raw)
}
