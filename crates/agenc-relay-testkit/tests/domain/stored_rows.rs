//! The rows that the storage holds: a plan writes exactly what it changes, and the rows
//! give the state back after a restart.

use std::collections::BTreeMap;

use agenc_relay_domain::{
    AccountCommand, CanonicalCommand, ChannelCommand, DomainError, DomainState, DurableAccount,
    DurableChannel, DurableListEntry, DurableSession, DurableWrite, HistoryPolicy,
    PersistencePolicy, Principal, Role,
};
use agenc_relay_testkit::{account_id, bytes};
use agenc_relay_types::{
    AccountId, AccountRandomId, ChannelInstanceId, EntryId, MonotonicTick, Revision, SessionId,
};

use crate::commands::nick;
use crate::world::{NOW, TICK, World};

/// What the storage holds.
#[derive(Clone, Eq, PartialEq)]
pub(crate) struct Rows {
    accounts: BTreeMap<AccountId, DurableAccount>,
    sessions: BTreeMap<SessionId, DurableSession>,
    channels: BTreeMap<ChannelInstanceId, DurableChannel>,
}

impl Rows {
    pub(crate) fn of(state: &DomainState) -> Self {
        let accounts = state.durable_accounts();
        let users = state.session_user_ids();
        let sessions = users.map(|user| state.durable_session(user).unwrap());
        let channels = state.durable_channels();
        Self {
            accounts: accounts.map(|row| (row.account_id, row)).collect(),
            sessions: sessions.map(|row| (row.session_id, row)).collect(),
            channels: channels.map(|row| (row.channel_id, row)).collect(),
        }
    }

    /// Carries out the writes of a plan, which leads to this revision. None of them may be without
    /// effect.
    pub(crate) fn write(&mut self, writes: &[DurableWrite], revision: Revision) {
        for write in writes {
            let written = match write {
                DurableWrite::PutAccount(row) => row.revision,
                DurableWrite::PutSession(row) => row.revision,
                DurableWrite::PutChannel(row) => row.revision,
                _ => revision,
            };
            assert_eq!(written, revision, "a change keeps an old revision");
            match write.clone() {
                DurableWrite::PutAccount(row) => {
                    let old = self.accounts.insert(row.account_id, row.clone());
                    assert!(old.is_none_or(|old| !old.same_content(&row)));
                }
                DurableWrite::PutSession(row) => {
                    let old = self.sessions.insert(row.session_id, row.clone());
                    assert!(old.is_none_or(|old| !old.same_content(&row)));
                }
                DurableWrite::PutChannel(row) => {
                    let old = self.channels.insert(row.channel_id, row.clone());
                    assert!(old.is_none_or(|old| !old.same_content(&row)));
                }
                DurableWrite::DeleteAccount(id) => {
                    assert!(self.accounts.remove(&id).is_some());
                }
                DurableWrite::DeleteSession(id) => {
                    assert!(self.sessions.remove(&id).is_some());
                }
                DurableWrite::DeleteChannel { channel_id, name } => {
                    let old = self.channels.remove(&channel_id);
                    assert!(old.is_some_and(|old| old.name == name));
                }
            }
        }
    }

    /// The state that a restart makes of the rows.
    pub(crate) fn restore(&self, revision: Revision) -> Result<DomainState, DomainError> {
        DomainState::restore(
            revision,
            self.accounts.values().cloned().collect(),
            self.sessions.values().cloned().collect(),
            self.channels.values().cloned().collect(),
            MonotonicTick::from_ticks(TICK),
            NOW,
        )
    }

    /// Adds accounts with a voice in a channel until this many have a role there.
    pub(crate) fn fill_with_voices(&mut self, channel: ChannelInstanceId, roles: usize) {
        let account = self.accounts.values().next().unwrap().clone();
        let grants = &mut self.channels.get_mut(&channel).unwrap().role_grants;
        for number in grants.len()..roles {
            let mut random = [0xff; 16];
            random[..8].copy_from_slice(&u64::try_from(number).unwrap().to_be_bytes());
            let account_id = AccountId::from_random(AccountRandomId::from_bytes(random));
            grants.push((account_id, Role::Voice));
            let row = DurableAccount {
                account_id,
                ..account.clone()
            };
            self.accounts.insert(account_id, row);
        }
        grants.sort_unstable();
    }
}

/// A registered channel `#room` with two members, of which one is an operator.
fn room() -> (World, ChannelInstanceId) {
    let mut world = World::new();
    let owner = world.person("Owner");
    let other = world.person("Other");
    world.run(owner, "JOIN #room");
    world.run(other, "JOIN #room");
    world.register(owner, "#room");
    world.run(owner, "MODE #room +o Other");
    let room = world.channel_id("#room");
    (world, room)
}

#[test]
fn a_message_writes_nothing_and_a_departure_writes_both_sides() {
    let (mut world, _) = room();
    let guest = world.guest("Guest");
    world.run(guest, "JOIN #room");
    let writes = |world: &mut World, command: &str| {
        let plan = world.plan(guest, command);
        plan.durable_writes().len()
    };
    assert_eq!(writes(&mut world, "PRIVMSG #room :text"), 0);
    assert_eq!(writes(&mut world, "PART #room"), 2);
}

#[test]
fn the_rows_of_a_deleted_account_go_with_everything_that_named_it() {
    let (mut world, room) = room();
    let other = world.named("Other");
    let (account, generation) = world.account(other);
    let plan = world.state.plan_account_deleted(account, generation);
    let plan = plan.unwrap();
    let [
        DurableWrite::DeleteAccount(deleted),
        DurableWrite::DeleteSession(closed),
        DurableWrite::PutChannel(changed),
    ] = plan.durable_writes()
    else {
        panic!("other rows were written");
    };
    assert_eq!((*deleted, *closed), (account, other.session_id));
    assert_eq!(changed.channel_id, room);
    assert!(changed.role_grants.iter().all(|(id, _)| *id != account));
    world.apply(plan);
}

#[test]
fn settings_of_accounts_and_channels_survive_a_restart() {
    let (mut world, room) = room();
    let owner = world.named("Owner");
    world.run(owner, || {
        CanonicalCommand::account(AccountCommand::NickReserve(nick("Reserved")))
    });
    world.run(owner, || {
        CanonicalCommand::channel(ChannelCommand::History(room, HistoryPolicy::SevenDays))
    });
    world.run(owner, "TOPIC #room :A topic");
    world.run(owner, "MODE #room +m +k +l 10 +b $n:spam*");

    let restored = Rows::of(&world.state).restore(world.state.revision());
    let restored = restored.unwrap();
    assert_eq!(
        restored.nickname_reserved_by(&nick("reserved")),
        owner.account_id
    );
    let channel = restored.channel(room).unwrap();
    assert_eq!(channel.history_policy(), HistoryPolicy::SevenDays);
    assert_eq!(channel.topic().unwrap().text(), "A topic");
    assert!(channel.modes().moderated && channel.modes().join_key);
    assert_eq!(channel.member_limit(), Some(10));
    assert_eq!(channel.member_count(), 2);
}

#[test]
fn rows_that_contradict_each_other_are_refused() {
    let (world, room) = room();
    let rows = Rows::of(&world.state);
    let changed = |change: fn(&mut DurableChannel)| {
        let mut rows = rows.clone();
        change(rows.channels.get_mut(&room).unwrap());
        rows.restore(world.state.revision())
    };
    assert!(changed(|_| ()).is_ok());
    for change in [
        |row: &mut DurableChannel| row.role_grants.clear(),
        |row: &mut DurableChannel| row.role_grants = vec![(account_id(99), Role::Owner)],
        |row: &mut DurableChannel| row.persistence = PersistencePolicy::Ephemeral,
        |row: &mut DurableChannel| {
            row.bans.push(DurableListEntry {
                entry_id: EntryId::from_bytes(bytes(1)),
                mask: "not a mask".to_owned(),
                setter: Principal::Account(account_id(1)),
                created_at: NOW,
            });
        },
    ] {
        assert!(changed(change).is_err());
    }
}
