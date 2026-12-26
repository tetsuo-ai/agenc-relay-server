#![forbid(unsafe_code)]

//! How accounts and sessions begin, change and end: every rule, every refusal
//! and the state, events and stored rows that an accepted plan leaves.

use agenc_relay_types::{AccountDevice, DeviceId, DeviceList, Generation, ServerId, UtcSecond};

use super::*;
use crate::decision::accounts::account_change;
use crate::model::MAX_RESERVED_NICKNAMES;
use crate::{AccountLabelValue, DirectMessagePolicy, GuestDirectMessagePolicy};

const BEFORE: UtcSecond = UtcSecond::from_unix_seconds(99);
const NOW: UtcSecond = UtcSecond::from_unix_seconds(100);

fn device(n: u8) -> AccountDevice {
    AccountDevice {
        leaf_hash: [n; 32],
        login_hash: [n.wrapping_add(100); 32],
    }
}

fn devices(list: impl IntoIterator<Item = u8>) -> Result<DeviceList, DomainError> {
    Ok(DeviceList::new(list.into_iter().map(device).collect())?)
}

/// Applies a plan and checks the state that it leaves.
fn apply(state: &mut DomainState, plan: MutationPlan) -> Result<(), DomainError> {
    state.apply(plan)?;
    state.validate()
}

fn open(state: &mut DomainState, seed: SessionSeed) -> Result<UserId, DomainError> {
    let user_id = seed.user_id;
    let plan = state.plan_session_opened(seed)?;
    apply(state, plan)?;
    Ok(user_id)
}

fn close(state: &mut DomainState, user_id: UserId) -> Result<(), DomainError> {
    let plan = state.plan_session_disconnected(user_id)?;
    apply(state, plan)
}

fn install(
    state: &mut DomainState,
    account_id: AccountId,
    number: u64,
    list: impl IntoIterator<Item = u8>,
) -> Result<Vec<DomainEvent>, DomainError> {
    let plan = state.plan_roster_installed(account_id, number, devices(list)?)?;
    let events = plan.events().to_vec();
    apply(state, plan)?;
    Ok(events)
}

/// A new session of one device of an account.
fn device_seed(seed: u8, account_id: AccountId, n: u8) -> Result<SessionSeed, DomainError> {
    let mut value = session_seed(seed, Some(account_id), 1)?;
    value.device = Some(device(n).id());
    Ok(value)
}

fn join(state: &mut DomainState, f: &Joined, user_id: UserId) {
    state.apply_join_existing(
        f.channel_id,
        Membership::new(user_id, Some(f.account_id), Role::Member),
        None,
        state.revision,
    );
}

struct Joined {
    channel_id: ChannelInstanceId,
    account_id: AccountId,
}

/// The account of the member with two devices: number 5, devices 1 and 2. Both
/// have a session (users of seeds 11 and 12) in the channel of the fixture, in
/// which the member has a password session as well.
fn fixture_with_devices() -> Result<(Fixture, UserId, UserId), DomainError> {
    let mut f = fixture()?;
    install(&mut f.state, f.member_account, 5, [1, 2])?;
    let first = open(&mut f.state, device_seed(11, f.member_account, 1)?)?;
    let second = open(&mut f.state, device_seed(12, f.member_account, 2)?)?;
    let joined = Joined {
        channel_id: f.channel_id,
        account_id: f.member_account,
    };
    join(&mut f.state, &joined, first);
    join(&mut f.state, &joined, second);
    f.state.validate()?;
    Ok((f, first, second))
}

fn account(state: &DomainState, account_id: AccountId) -> Result<&AccountState, DomainError> {
    state.account(account_id).ok_or(DomainError::NotFound)
}

fn account_mut(
    state: &mut DomainState,
    account_id: AccountId,
) -> Result<&mut AccountState, DomainError> {
    state
        .accounts
        .get_mut(&account_id)
        .ok_or(DomainError::NotFound)
}

/// Plans and applies one change that the account of `session` asks for.
fn change(
    state: &mut DomainState,
    session: &SessionState,
    command: AccountCommand,
) -> Result<(), DomainError> {
    let plan = mutation_of(account_command_plan(state, session, command)?)?;
    apply(state, plan)
}

/// Makes the channel of the fixture a registered one with these owners.
fn register_channel(f: &mut Fixture, owners: &[AccountId]) -> Result<(), DomainError> {
    let channel = f
        .state
        .channels
        .get_mut(&f.channel_id)
        .ok_or(DomainError::NotFound)?;
    channel.persistence = PersistencePolicy::Registered;
    for owner in owners {
        channel.role_grants.insert(*owner, Role::Owner);
    }
    for membership in channel.memberships.values_mut() {
        membership.session_role = Role::Member;
        membership.effective_role = membership
            .account_id
            .and_then(|account_id| channel.role_grants.get(&account_id).copied())
            .unwrap_or(Role::Member);
    }
    f.state.validate()
}

#[test]
fn an_account_is_created_once_with_its_root_key_and_without_devices() -> Result<(), DomainError> {
    let mut state = DomainState::new();
    let new = || {
        Ok::<_, DomainError>(AccountState::new(
            account_id(9),
            [7; 32],
            Generation::new(1),
            Revision::new(1),
        ))
    };
    let plan = state.plan_account_created(new()?)?;
    assert_eq!(
        plan.events(),
        [DomainEvent::AccountCreated(account_id(9))].as_slice()
    );
    assert!(matches!(
        plan.durable_writes(),
        [DurableWrite::PutAccount(account)] if account.root == [7; 32]
    ));
    apply(&mut state, plan)?;
    let created = account(&state, account_id(9))?;
    assert_eq!(created.root(), &[7; 32]);
    assert_eq!(created.roster_number(), 0);
    assert!(created.devices().as_slice().is_empty());
    assert_eq!(
        state.plan_account_created(new()?).err(),
        Some(DomainError::BadState)
    );
    Ok(())
}

#[test]
fn a_session_is_stored_when_it_opens_and_retired_when_its_connection_ends()
-> Result<(), DomainError> {
    let mut f = fixture()?;
    let seed = session_seed(40, Some(f.owner_account), 1)?;
    let (user_id, session_id) = (seed.user_id, seed.session_id);
    let plan = f.state.plan_session_opened(seed)?;
    assert_eq!(
        plan.events(),
        [DomainEvent::SessionOpened(user_id)].as_slice()
    );
    assert_eq!(plan.recipients().iter().collect::<Vec<_>>(), vec![user_id]);
    assert!(matches!(
        plan.durable_writes(),
        [DurableWrite::PutSession(session)] if session.session_id == session_id
    ));
    apply(&mut f.state, plan)?;

    let plan = f.state.plan_session_disconnected(user_id)?;
    assert_eq!(
        plan.events(),
        [DomainEvent::SessionHidden(user_id)].as_slice()
    );
    assert!(matches!(
        plan.durable_writes(),
        [DurableWrite::DeleteSession(session)] if *session == session_id
    ));
    apply(&mut f.state, plan)?;
    assert_eq!(
        f.state.plan_session_disconnected(user_id).err(),
        Some(DomainError::NotFound)
    );
    Ok(())
}

#[test]
fn many_sessions_end_in_one_plan() -> Result<(), DomainError> {
    let mut f = fixture()?;
    let (owner, member, guest) = (f.owner.user_id, f.member.user_id, f.outsider.user_id);
    let stranger = open(&mut f.state, session_seed(41, None, 0)?)?;
    for (n, target) in [(1, guest), (2, stranger)] {
        invite_guest(&mut f, n, target)?;
    }

    let plan = f.state.plan_sessions_disconnected([guest, member])?;
    let ended = [guest, member].map(DomainEvent::SessionHidden);
    assert_eq!(plan.events(), ended.as_slice());
    let told: BTreeSet<UserId> = plan.recipients().iter().collect();
    assert_eq!(told, BTreeSet::from([owner, member, guest]));
    apply(&mut f.state, plan)?;

    let left: Vec<UserId> = f.state.session_user_ids().collect();
    assert_eq!(left, [owner, stranger]);
    let channel = f.state.channel(f.channel_id).ok_or(DomainError::NotFound)?;
    assert_eq!(channel.members().collect::<Vec<_>>(), [owner]);
    let invited: Vec<Principal> = channel.invites.values().map(|one| one.target).collect();
    assert_eq!(invited, [Principal::Guest(stranger)]);

    let plan = f.state.plan_sessions_disconnected([owner, stranger])?;
    apply(&mut f.state, plan)?;
    assert!(f.state.channel(f.channel_id).is_none());
    let unknown = f.state.plan_sessions_disconnected([owner]);
    assert_eq!(unknown.err(), Some(DomainError::NotFound));
    Ok(())
}

/// The owner of the channel invites a guest.
fn invite_guest(f: &mut Fixture, n: u8, target: UserId) -> Result<(), DomainError> {
    let channel = f.state.channels.get_mut(&f.channel_id);
    let channel = channel.ok_or(DomainError::NotFound)?;
    let invite_id = InviteId::from_bytes([n; 16]);
    let invite = Invite {
        invite_id,
        target: Principal::Guest(target),
        inviter: f.owner.user_id,
        creation_revision: channel.revision,
        expires_at: agenc_relay_types::MonotonicTick::from_ticks(1_000),
        expires_at_utc: UtcSecond::from_unix_seconds(1_000),
    };
    channel.invites.insert(invite_id, invite);
    f.state.validate()
}

#[test]
fn each_wrong_part_of_a_new_session_is_refused() -> Result<(), DomainError> {
    let f = fixture()?;
    let guest = || session_seed(40, None, 0);
    let with_account = || session_seed(40, Some(f.owner_account), 1);
    assert!(f.state.plan_session_opened(guest()?).is_ok());
    assert!(f.state.plan_session_opened(with_account()?).is_ok());

    type Change<'a> = &'a dyn Fn(&mut SessionSeed) -> Result<(), DomainError>;
    let of_guest: [(&str, Change<'_>, DomainError); 6] = [
        (
            "device",
            &|seed| {
                seed.device = Some(device(1).id());
                Ok(())
            },
            DomainError::InvalidArgument,
        ),
        (
            "generation",
            &|seed| {
                seed.account_session_generation = Generation::new(1);
                Ok(())
            },
            DomainError::InvalidArgument,
        ),
        (
            "used session ID",
            &|seed| {
                seed.session_id = f.outsider.session_id;
                Ok(())
            },
            DomainError::BadState,
        ),
        (
            "used user ID",
            &|seed| {
                seed.user_id = f.outsider.user_id;
                Ok(())
            },
            DomainError::BadState,
        ),
        (
            "used cloak",
            &|seed| {
                seed.public_cloak = f.outsider.public_cloak;
                Ok(())
            },
            DomainError::BadState,
        ),
        (
            "used nickname",
            &|seed| {
                seed.nickname = f.outsider.nickname.clone();
                Ok(())
            },
            DomainError::BadState,
        ),
    ];
    for (name, change, expected) in of_guest {
        let mut seed = guest()?;
        change(&mut seed)?;
        assert_eq!(
            f.state.plan_session_opened(seed).err(),
            Some(expected),
            "{name}"
        );
    }
    let of_account: [(&str, Change<'_>, DomainError); 5] = [
        (
            "unknown account",
            &|seed| {
                seed.account_id = Some(account_id(99));
                Ok(())
            },
            DomainError::NotFound,
        ),
        (
            "device that the account does not list",
            &|seed| {
                seed.device = Some(device(1).id());
                Ok(())
            },
            DomainError::NotFound,
        ),
        (
            "newer generation",
            &|seed| {
                seed.account_session_generation = Generation::new(2);
                Ok(())
            },
            DomainError::StaleGeneration,
        ),
        (
            "no generation",
            &|seed| {
                seed.account_session_generation = Generation::new(0);
                Ok(())
            },
            DomainError::StaleGeneration,
        ),
        (
            "nickname in use by another session of the same account",
            &|seed| {
                seed.nickname = f.owner.nickname.clone();
                Ok(())
            },
            DomainError::BadState,
        ),
    ];
    for (name, change, expected) in of_account {
        let mut seed = with_account()?;
        change(&mut seed)?;
        assert_eq!(
            f.state.plan_session_opened(seed).err(),
            Some(expected),
            "{name}"
        );
    }
    Ok(())
}

/// What a client hears that asks for the nickname before its session opens.
fn is_free(state: &DomainState, nickname: &NicknameValue, seed: &SessionSeed) -> bool {
    state.nickname_is_free(nickname, seed.account_id, seed.device)
}

#[test]
fn a_reserved_nickname_is_for_the_sessions_of_its_account() -> Result<(), DomainError> {
    let mut f = fixture()?;
    let kept = NicknameValue::parse("kept")?;
    let owner_account = f.owner_account;
    install(&mut f.state, owner_account, 1, [1])?;
    change(
        &mut f.state,
        &f.owner,
        AccountCommand::NickReserve(kept.clone()),
    )?;
    let named = |mut seed: SessionSeed| {
        seed.nickname = kept.clone();
        seed
    };
    for stranger in [
        session_seed(40, None, 0)?,
        session_seed(40, Some(f.member_account), 1)?,
    ] {
        assert!(!is_free(&f.state, &kept, &stranger));
        assert_eq!(
            f.state.plan_session_opened(named(stranger)).err(),
            Some(DomainError::BadState)
        );
    }
    for own in [
        session_seed(40, Some(owner_account), 1)?,
        device_seed(40, owner_account, 1)?,
    ] {
        assert!(is_free(&f.state, &kept, &own));
        let user_id = open(&mut f.state, named(own))?;
        // Only one session at a time has it, also within the account.
        assert_eq!(
            f.state
                .plan_session_opened(named(session_seed(41, Some(owner_account), 1)?))
                .err(),
            Some(DomainError::BadState)
        );
        close(&mut f.state, user_id)?;
    }
    // Once it is released, it is a nickname like any other.
    change(
        &mut f.state,
        &f.owner,
        AccountCommand::NickRelease(kept.clone()),
    )?;
    open(&mut f.state, named(session_seed(40, None, 0)?))?;
    Ok(())
}

#[test]
fn only_sessions_without_a_device_count_towards_the_limit() -> Result<(), DomainError> {
    let mut f = fixture()?;
    let owner_account = f.owner_account;
    let mut limits = crate::OperationalLimits::HARD_MAX.values();
    limits.sessions_per_account = 2;
    f.state
        .set_operational_limits(crate::OperationalLimits::new(limits)?);
    install(&mut f.state, owner_account, 1, 1..=16)?;
    // The fixture opened one session of this account.
    for n in 1..=16 {
        open(&mut f.state, device_seed(100 + n, owner_account, n)?)?;
    }
    let second = open(&mut f.state, session_seed(40, Some(owner_account), 1)?)?;
    let third = || session_seed(41, Some(owner_account), 1);
    assert_eq!(
        f.state.plan_session_opened(third()?).err(),
        Some(DomainError::LimitExceeded)
    );
    // A device may still connect again.
    open(&mut f.state, device_seed(42, owner_account, 16)?)?;
    close(&mut f.state, second)?;
    open(&mut f.state, third()?)?;
    let fourth = session_seed(43, Some(owner_account), 1)?;
    assert_eq!(
        f.state.plan_session_opened(fourth).err(),
        Some(DomainError::LimitExceeded)
    );
    Ok(())
}

#[test]
fn an_account_can_have_every_allowed_session_at_once() -> Result<(), DomainError> {
    let mut state = DomainState::new();
    let owner = account_id(1);
    let plan = state.plan_account_created(AccountState::new(
        owner,
        [1; 32],
        Generation::new(1),
        Revision::new(1),
    ))?;
    apply(&mut state, plan)?;
    install(&mut state, owner, 1, 1..=16)?;
    for n in 1..=16 {
        open(&mut state, device_seed(n, owner, n)?)?;
    }
    for n in 1..=32 {
        open(&mut state, session_seed(100 + n, Some(owner), 1)?)?;
    }
    assert_eq!(
        state
            .plan_session_opened(session_seed(133, Some(owner), 1)?)
            .err(),
        Some(DomainError::LimitExceeded)
    );
    assert_eq!(state.session_user_ids().count(), 48);
    Ok(())
}

#[test]
fn a_device_that_connects_again_replaces_its_older_session() -> Result<(), DomainError> {
    let (mut f, first, second) = fixture_with_devices()?;
    let old = f.state.session(first).ok_or(DomainError::NotFound)?;
    let (old_id, old_nickname) = (old.session_id, old.nickname.clone());
    let mut seed = device_seed(21, f.member_account, 1)?;
    // The new session takes the nickname over and may be on another server.
    seed.nickname = old_nickname.clone();
    seed.home_server_id = ServerId::from_bytes(bytes(241));
    let (new, new_id) = (seed.user_id, seed.session_id);
    assert!(is_free(&f.state, &old_nickname, &seed));
    let plan = f.state.plan_session_opened(seed)?;
    assert_eq!(
        plan.events(),
        [
            DomainEvent::SessionHidden(first),
            DomainEvent::SessionOpened(new)
        ]
        .as_slice()
    );
    let mut audience = vec![first, second, new, f.owner.user_id, f.member.user_id];
    audience.sort();
    assert_eq!(plan.recipients().iter().collect::<Vec<_>>(), audience);
    assert!(
        plan.durable_writes().iter().any(
            |write| matches!(write, DurableWrite::DeleteSession(session) if *session == old_id)
        )
    );
    assert!(plan.durable_writes().iter().any(
        |write| matches!(write, DurableWrite::PutSession(session) if session.session_id == new_id)
    ));
    apply(&mut f.state, plan)?;
    assert!(f.state.session(first).is_none());
    assert_eq!(f.state.user_for_session(old_id), None);
    assert_eq!(f.state.resolve_nickname(&old_nickname), Some(new));
    // The channels do not come along, and nobody else lost anything.
    let channel = f.state.channel(f.channel_id).ok_or(DomainError::NotFound)?;
    assert!(!channel.memberships.contains_key(&first));
    assert!(!channel.memberships.contains_key(&new));
    assert!(f.state.session(second).is_some());
    assert!(f.state.session(f.member.user_id).is_some());

    // With another nickname the old one becomes free.
    let newer = open(&mut f.state, device_seed(22, f.member_account, 1)?)?;
    assert!(f.state.session(new).is_none());
    assert_eq!(f.state.resolve_nickname(&old_nickname), None);
    assert!(f.state.session(newer).is_some());
    Ok(())
}

#[test]
fn a_new_session_of_a_device_cannot_take_what_belongs_to_others() -> Result<(), DomainError> {
    let (f, _, second) = fixture_with_devices()?;
    let seed = || device_seed(21, f.member_account, 1);
    let mut other_device = seed()?;
    other_device.nickname = f
        .state
        .session(second)
        .ok_or(DomainError::NotFound)?
        .nickname
        .clone();
    let mut guest = seed()?;
    guest.nickname = f.outsider.nickname.clone();
    for taken in [other_device, guest] {
        assert!(!is_free(&f.state, &taken.nickname, &taken));
        assert_eq!(
            f.state.plan_session_opened(taken).err(),
            Some(DomainError::BadState)
        );
    }
    Ok(())
}

/// The older session may be behind a server that is not reachable at present.
/// It is closed all the same.
#[test]
fn an_unreachable_server_does_not_keep_a_session_alive() -> Result<(), DomainError> {
    type Unreachable = fn(&mut DomainState, ServerId);
    let states: [Unreachable; 2] = [
        DomainState::suspend_federation_peer,
        DomainState::fence_federation_peer,
    ];
    for unreachable in states {
        let (mut f, first, second) = fixture_with_devices()?;
        let away = ServerId::from_bytes(bytes(240));
        unreachable(&mut f.state, away);
        let mut seed = device_seed(21, f.member_account, 1)?;
        seed.home_server_id = ServerId::from_bytes(bytes(241));
        let new = open(&mut f.state, seed)?;
        assert!(!f.state.sessions.contains_key(&first));
        let deletion = f
            .state
            .plan_account_deleted(f.member_account, Generation::new(1))?;
        apply(&mut f.state, deletion)?;
        for user_id in [second, new, f.member.user_id] {
            assert!(!f.state.sessions.contains_key(&user_id));
        }
        assert!(f.state.sessions.contains_key(&f.owner.user_id));
    }
    Ok(())
}

#[test]
fn a_newer_list_of_devices_closes_the_sessions_of_those_that_left() -> Result<(), DomainError> {
    let (mut f, first, second) = fixture_with_devices()?;
    let account_id = f.member_account;
    for (number, expected) in [
        (0, DomainError::StaleRevision),
        (4, DomainError::StaleRevision),
        (5, DomainError::StaleRevision),
    ] {
        assert_eq!(
            install(&mut f.state, account_id, number, [1, 2]).err(),
            Some(expected)
        );
    }
    assert_eq!(
        install(&mut f.state, super::account_id(99), 6, [1]).err(),
        Some(DomainError::NotFound)
    );

    // Device 1 leaves and device 3 is new.
    let plan = f
        .state
        .plan_roster_installed(account_id, 6, devices([2, 3])?)?;
    assert_eq!(
        plan.events(),
        [
            DomainEvent::SessionHidden(first),
            DomainEvent::AccountUpdated(account_id),
            DomainEvent::DeviceDropped(account_id, device(1).id()),
        ]
        .as_slice()
    );
    assert!(plan.durable_writes().iter().any(|write| matches!(
        write,
        DurableWrite::PutAccount(account)
            if account.roster_number == 6 && account.devices == devices([2, 3]).unwrap_or_default()
    )));
    apply(&mut f.state, plan)?;
    assert!(f.state.session(first).is_none());
    assert!(f.state.session(second).is_some());
    assert!(f.state.session(f.member.user_id).is_some());
    assert_eq!(account(&f.state, account_id)?.roster_number(), 6);
    assert_eq!(
        f.state
            .plan_session_opened(device_seed(21, account_id, 1)?)
            .err(),
        Some(DomainError::NotFound)
    );
    open(&mut f.state, device_seed(21, account_id, 3)?)?;

    // An empty list is a list as well. Numbers may have gaps.
    let events = install(&mut f.state, account_id, 1_000, [])?;
    assert_eq!(events.len(), 5);
    assert!(
        f.state
            .sessions
            .values()
            .all(|session| session.device.is_none())
    );
    assert!(f.state.session(f.member.user_id).is_some());
    Ok(())
}

/// A device never changes its keys. An entry with the same leaf key and another
/// login key is therefore not the device that was there before.
#[test]
fn a_device_with_another_login_key_loses_its_session() -> Result<(), DomainError> {
    let (mut f, first, second) = fixture_with_devices()?;
    let account_id = f.member_account;
    let mut changed = device(1);
    changed.login_hash = [200; 32];
    let plan =
        f.state
            .plan_roster_installed(account_id, 6, DeviceList::new(vec![changed, device(2)])?)?;
    assert_eq!(
        plan.events(),
        [
            DomainEvent::SessionHidden(first),
            DomainEvent::AccountUpdated(account_id),
            DomainEvent::DeviceDropped(account_id, device(1).id()),
        ]
        .as_slice()
    );
    apply(&mut f.state, plan)?;
    assert!(f.state.session(second).is_some());
    Ok(())
}

#[test]
fn a_new_root_key_empties_the_list_of_devices_and_keeps_its_number() -> Result<(), DomainError> {
    let (mut f, first, second) = fixture_with_devices()?;
    let account_id = f.member_account;
    let generation = Generation::new(1);
    // The fixture gives every account the root key [1; 32].
    assert!(
        f.state
            .plan_root_replaced(account_id, generation, [1; 32])?
            .is_none()
    );
    assert_eq!(
        f.state
            .plan_root_replaced(account_id, Generation::new(2), [2; 32])
            .err(),
        Some(DomainError::StaleGeneration)
    );
    assert_eq!(
        f.state
            .plan_root_replaced(super::account_id(99), generation, [2; 32])
            .err(),
        Some(DomainError::NotFound)
    );

    let plan = f
        .state
        .plan_root_replaced(account_id, generation, [2; 32])?
        .ok_or(DomainError::InvariantViolation)?;
    let mut closed = vec![f.member.user_id, first, second];
    closed.sort();
    let mut expected: Vec<DomainEvent> = closed
        .iter()
        .copied()
        .map(DomainEvent::SessionHidden)
        .collect();
    expected.extend([
        DomainEvent::AccountRootReplaced(account_id),
        DomainEvent::DeviceDropped(account_id, device(1).id()),
        DomainEvent::DeviceDropped(account_id, device(2).id()),
    ]);
    assert_eq!(plan.events(), expected.as_slice());
    apply(&mut f.state, plan)?;
    for user_id in closed {
        assert!(f.state.session(user_id).is_none());
    }
    let changed = account(&f.state, account_id)?;
    assert_eq!(changed.root(), &[2; 32]);
    assert!(changed.devices().as_slice().is_empty());
    assert_eq!(changed.roster_number(), 5);
    // Nothing else changed, so the password still works.
    assert_eq!(changed.session_generation(), generation);
    open(&mut f.state, session_seed(40, Some(account_id), 1)?)?;
    // A list from before cannot come back.
    assert_eq!(
        install(&mut f.state, account_id, 5, [1, 2]).err(),
        Some(DomainError::StaleRevision)
    );
    assert_eq!(
        install(&mut f.state, account_id, 6, [3])?,
        vec![DomainEvent::AccountUpdated(account_id)]
    );
    Ok(())
}

#[test]
fn a_new_password_closes_every_session_of_the_account() -> Result<(), DomainError> {
    let (mut f, first, second) = fixture_with_devices()?;
    let account_id = f.member_account;
    let generation = Generation::new(1);
    assert_eq!(
        f.state
            .plan_account_credential_replaced(account_id, Generation::new(2))
            .err(),
        Some(DomainError::StaleGeneration)
    );
    assert_eq!(
        f.state
            .plan_account_credential_replaced(super::account_id(99), generation)
            .err(),
        Some(DomainError::NotFound)
    );

    let (plan, next) = f
        .state
        .plan_account_credential_replaced(account_id, generation)?;
    assert_eq!(next, Generation::new(2));
    let mut closed = vec![f.member.user_id, first, second];
    closed.sort();
    let mut expected: Vec<DomainEvent> = closed
        .iter()
        .copied()
        .map(DomainEvent::SessionHidden)
        .collect();
    expected.push(DomainEvent::AccountCredentialReplaced(account_id));
    assert_eq!(plan.events(), expected.as_slice());
    apply(&mut f.state, plan)?;
    for user_id in closed {
        assert!(f.state.session(user_id).is_none());
    }
    // The devices stay. A login with the old password comes too late.
    assert_eq!(account(&f.state, account_id)?.devices().as_slice().len(), 2);
    assert_eq!(
        f.state
            .plan_session_opened(session_seed(40, Some(account_id), 1)?)
            .err(),
        Some(DomainError::StaleGeneration)
    );
    open(&mut f.state, session_seed(40, Some(account_id), 2)?)?;

    // It also works for an account that nobody uses at the moment.
    let user_id = f
        .state
        .resolve_nickname(&NicknameValue::parse("test40")?)
        .ok_or(DomainError::NotFound)?;
    close(&mut f.state, user_id)?;
    let (plan, _) = f
        .state
        .plan_account_credential_replaced(account_id, Generation::new(2))?;
    assert_eq!(
        plan.events(),
        [DomainEvent::AccountCredentialReplaced(account_id)].as_slice()
    );
    Ok(())
}

#[test]
fn a_deleted_account_is_gone_with_everything_that_named_it() -> Result<(), DomainError> {
    let (mut f, first, second) = fixture_with_devices()?;
    let account_id = f.member_account;
    let generation = Generation::new(1);
    let kept = NicknameValue::parse("kept")?;
    let commands = [
        AccountCommand::NickReserve(kept.clone()),
        AccountCommand::Label(Some(AccountLabelValue::parse("Member")?)),
    ];
    for command in commands {
        change(&mut f.state, &f.member, command)?;
    }
    let owner_account = f.owner_account;
    register_channel(&mut f, &[owner_account, account_id])?;
    assert_eq!(
        f.state
            .plan_account_deleted(account_id, Generation::new(2))
            .err(),
        Some(DomainError::StaleGeneration)
    );

    let plan = f.state.plan_account_deleted(account_id, generation)?;
    let mut closed = vec![f.member.user_id, first, second];
    closed.sort();
    let mut expected: Vec<DomainEvent> = closed
        .iter()
        .copied()
        .map(DomainEvent::SessionHidden)
        .collect();
    expected.push(DomainEvent::AccountDeleted(account_id));
    assert_eq!(plan.events(), expected.as_slice());
    assert!(plan.durable_writes().iter().any(
        |write| matches!(write, DurableWrite::DeleteAccount(account) if *account == account_id)
    ));
    apply(&mut f.state, plan)?;
    for user_id in closed {
        assert!(f.state.session(user_id).is_none());
    }
    assert!(f.state.account(account_id).is_none());
    assert_eq!(f.state.nickname_reserved_by(&kept), None);
    let channel = f.state.channel(f.channel_id).ok_or(DomainError::NotFound)?;
    assert!(!channel.role_grants.contains_key(&account_id));
    assert!(channel.role_grants.contains_key(&f.owner_account));
    assert_eq!(channel.memberships.len(), 1);
    // The nickname is free, and the account cannot be deleted twice.
    let mut guest = session_seed(40, None, 0)?;
    guest.nickname = kept;
    open(&mut f.state, guest)?;
    assert_eq!(
        f.state.plan_account_deleted(account_id, generation).err(),
        Some(DomainError::NotFound)
    );
    Ok(())
}

#[test]
fn an_account_without_sessions_can_be_deleted() -> Result<(), DomainError> {
    let mut f = fixture()?;
    close(&mut f.state, f.member.user_id)?;
    let plan = f
        .state
        .plan_account_deleted(f.member_account, Generation::new(1))?;
    assert_eq!(
        plan.events(),
        [DomainEvent::AccountDeleted(f.member_account)].as_slice()
    );
    assert!(plan.recipients().is_empty());
    apply(&mut f.state, plan)
}

#[test]
fn the_only_owner_of_a_registered_channel_cannot_be_deleted() -> Result<(), DomainError> {
    let mut f = fixture()?;
    let (owner_account, member_account) = (f.owner_account, f.member_account);
    let generation = Generation::new(1);
    register_channel(&mut f, &[owner_account])?;
    assert_eq!(
        f.state
            .plan_account_deleted(owner_account, generation)
            .err(),
        Some(DomainError::BadState)
    );
    register_channel(&mut f, &[owner_account, member_account])?;
    let plan = f.state.plan_account_deleted(owner_account, generation)?;
    apply(&mut f.state, plan)
}

#[test]
fn an_account_accepts_whom_its_setting_for_direct_messages_names() -> Result<(), DomainError> {
    let mut f = fixture()?;
    let (caller, target) = (f.owner_account, f.member_account);
    let missing = account_id(99);
    account_mut(&mut f.state, target)?.contacts.insert(caller);
    for (setting, contact, stranger) in [
        (DirectMessagePolicy::Allow, true, true),
        (DirectMessagePolicy::Contacts, true, false),
        (DirectMessagePolicy::Deny, false, false),
    ] {
        account_mut(&mut f.state, target)?.direct_messages = setting;
        assert_eq!(f.state.accepts(target, caller, NOW), contact);
        account_mut(&mut f.state, target)?.contacts.remove(&caller);
        assert_eq!(f.state.accepts(target, caller, NOW), stranger);
        account_mut(&mut f.state, target)?.contacts.insert(caller);
        // Its own sessions and devices never need a permission.
        assert!(f.state.accepts(target, target, NOW));
        assert!(!f.state.accepts(target, missing, NOW));
        // The setting of the caller does not matter.
        assert!(f.state.accepts(caller, target, NOW));
    }
    assert!(!f.state.accepts(missing, caller, NOW));
    assert!(!f.state.accepts(missing, missing, NOW));

    for (setting, accepted) in [
        (GuestDirectMessagePolicy::Allow, true),
        (GuestDirectMessagePolicy::Deny, false),
    ] {
        account_mut(&mut f.state, target)?.guest_direct_messages = setting;
        assert_eq!(f.state.accepts_guests(target, NOW), accepted);
    }
    assert!(!f.state.accepts_guests(missing, NOW));
    Ok(())
}

#[test]
fn a_suspended_account_accepts_nobody_and_is_accepted_by_nobody() -> Result<(), DomainError> {
    let mut f = fixture()?;
    let (suspended, other) = (f.owner_account, f.member_account);
    f.state.admin_suspend_account(suspended, NOW)?;
    // The suspension ends at the second that it names.
    for (now, accepted) in [(BEFORE, false), (NOW, true)] {
        assert_eq!(f.state.accepts(suspended, other, now), accepted);
        assert_eq!(f.state.accepts(other, suspended, now), accepted);
        assert_eq!(f.state.accepts(suspended, suspended, now), accepted);
        assert_eq!(f.state.accepts_guests(suspended, now), accepted);
        assert!(f.state.accepts(other, other, now));
    }
    Ok(())
}

/// Direct messages follow the same rule as encrypted conversations.
#[test]
fn a_direct_message_is_refused_exactly_when_the_target_does_not_accept() -> Result<(), DomainError>
{
    let mut f = fixture()?;
    let target = f.member_account;
    let nickname = f.member.nickname.clone();
    f.state.admin_suspend_account(f.owner_account, NOW)?;
    for now in [BEFORE, NOW] {
        for setting in [
            DirectMessagePolicy::Allow,
            DirectMessagePolicy::Contacts,
            DirectMessagePolicy::Deny,
        ] {
            for guests in [
                GuestDirectMessagePolicy::Allow,
                GuestDirectMessagePolicy::Deny,
            ] {
                let policy = account_mut(&mut f.state, target)?;
                policy.direct_messages = setting;
                policy.guest_direct_messages = guests;
                for (sender, accepted) in [
                    (&f.owner, f.state.accepts(target, f.owner_account, now)),
                    (&f.member, f.state.accepts(target, target, now)),
                    (&f.outsider, f.state.accepts_guests(target, now)),
                ] {
                    let expected = if accepted {
                        Ok(())
                    } else {
                        Err(DomainError::Forbidden)
                    };
                    assert_eq!(
                        f.state.authorize_direct_message(sender, &nickname, now),
                        expected
                    );
                }
            }
        }
    }
    // Guests have no settings.
    assert_eq!(
        f.state
            .authorize_direct_message(&f.owner, &f.outsider.nickname, BEFORE),
        Ok(())
    );
    Ok(())
}

#[test]
fn each_setting_changes_only_the_own_account() -> Result<(), DomainError> {
    let mut f = fixture()?;
    let (own, contact) = (f.owner_account, f.member_account);
    let others = f.state.durable_account(contact);
    let mut before = f.state.durable_account(own).ok_or(DomainError::NotFound)?;
    let kept = NicknameValue::parse("kept")?;
    let label = AccountLabelValue::parse("Owner")?;
    type Expect<'a> = &'a dyn Fn(&mut crate::DurableAccount);
    let steps: [(AccountCommand, Expect<'_>); 9] = [
        (AccountCommand::Label(Some(label.clone())), &|account| {
            account.label = Some(label.clone());
        }),
        (AccountCommand::Label(None), &|account| account.label = None),
        (
            AccountCommand::Presence(PresencePolicy::Public),
            &|account| {
                account.presence = PresencePolicy::Public;
            },
        ),
        (
            AccountCommand::GuestDirectMessages(GuestDirectMessagePolicy::Deny),
            &|account| account.guest_direct_messages = GuestDirectMessagePolicy::Deny,
        ),
        (
            AccountCommand::DirectMessages(DirectMessagePolicy::Contacts),
            &|account| account.direct_messages = DirectMessagePolicy::Contacts,
        ),
        (AccountCommand::ContactAdd(contact), &|account| {
            account.contacts = vec![contact];
        }),
        (AccountCommand::ContactRemove(contact), &|account| {
            account.contacts.clear();
        }),
        (AccountCommand::NickReserve(kept.clone()), &|account| {
            account.reserved_nicknames = vec![kept.clone()];
        }),
        (AccountCommand::NickRelease(kept.clone()), &|account| {
            account.reserved_nicknames.clear();
        }),
    ];
    for (command, expect) in steps {
        // Whoever shares a channel with the account sees its label.
        let mut hear = vec![f.owner.user_id];
        if matches!(command, AccountCommand::Label(_)) {
            hear.push(f.member.user_id);
        }
        let plan = mutation_of(account_command_plan(&f.state, &f.owner, command)?)?;
        assert_eq!(plan.events(), [DomainEvent::AccountUpdated(own)].as_slice());
        assert_eq!(plan.recipients().iter().collect::<Vec<_>>(), hear);
        apply(&mut f.state, plan)?;
        expect(&mut before);
        let after = f.state.durable_account(own).ok_or(DomainError::NotFound)?;
        assert!(after.same_content(&before));
        assert!(f.state.durable_account(contact) == others);
    }
    Ok(())
}

#[test]
fn a_nickname_is_reserved_once_and_only_if_nobody_else_uses_it() -> Result<(), DomainError> {
    let mut f = fixture()?;
    let reserve = |name: &str| NicknameValue::parse(name).map(AccountCommand::NickReserve);
    // Its own nickname is in use by the account itself.
    let own = AccountCommand::NickReserve(f.owner.nickname.clone());
    change(&mut f.state, &f.owner, own)?;
    assert_eq!(
        f.state.nickname_reserved_by(&f.owner.nickname),
        Some(f.owner_account)
    );
    for (session, nickname) in [
        // Reserved by itself already, and by somebody else.
        (&f.owner, &f.owner.nickname),
        (&f.member, &f.owner.nickname),
        // In use by another account or a guest.
        (&f.owner, &f.member.nickname),
        (&f.owner, &f.outsider.nickname),
    ] {
        assert_eq!(
            account_command_plan(
                &f.state,
                session,
                AccountCommand::NickReserve(nickname.clone())
            )
            .err(),
            Some(DomainError::BadState)
        );
    }
    for n in 1..MAX_RESERVED_NICKNAMES {
        change(&mut f.state, &f.owner, reserve(&format!("kept{n}"))?)?;
    }
    assert_eq!(
        account_command_plan(&f.state, &f.owner, reserve("kept9")?).err(),
        Some(DomainError::TooManyNicknames)
    );
    // Nobody releases the nickname of somebody else.
    change(
        &mut f.state,
        &f.member,
        AccountCommand::NickRelease(f.owner.nickname.clone()),
    )?;
    assert_eq!(
        f.state.nickname_reserved_by(&f.owner.nickname),
        Some(f.owner_account)
    );
    Ok(())
}

#[test]
fn contacts_have_a_limit_and_never_name_the_account_itself() -> Result<(), DomainError> {
    let mut f = fixture()?;
    let mut limits = crate::OperationalLimits::HARD_MAX.values();
    limits.contacts_per_account = 1;
    f.state
        .set_operational_limits(crate::OperationalLimits::new(limits)?);
    let add = |state: &DomainState, contact| {
        account_command_plan(state, &f.owner, AccountCommand::ContactAdd(contact)).err()
    };
    let itself = add(&f.state, f.owner_account);
    assert_eq!(itself, Some(DomainError::InvalidArgument));
    assert_eq!(add(&f.state, f.member_account), None);
    change(
        &mut f.state,
        &f.owner,
        AccountCommand::ContactAdd(f.member_account),
    )?;
    let one_more = add(&f.state, account_id(77));
    assert_eq!(one_more, Some(DomainError::TooManyContacts));
    let again = add(&f.state, f.member_account);
    assert_eq!(again, None, "it is there already");
    assert_eq!(
        account_change(&f.state, account_id(99), AccountCommand::Label(None)).err(),
        Some(DomainError::NotFound)
    );
    Ok(())
}

#[test]
fn settings_are_read_back_by_the_own_session_and_refused_to_guests() -> Result<(), DomainError> {
    let mut f = fixture()?;
    let kept = NicknameValue::parse("Kept")?;
    for command in [
        AccountCommand::Label(Some(AccountLabelValue::parse("Owner")?)),
        AccountCommand::Presence(PresencePolicy::Public),
        AccountCommand::GuestDirectMessages(GuestDirectMessagePolicy::Deny),
        AccountCommand::DirectMessages(DirectMessagePolicy::Contacts),
        AccountCommand::ContactAdd(f.member_account),
        AccountCommand::NickReserve(kept.clone()),
    ] {
        change(&mut f.state, &f.owner, command)?;
    }
    let read = |session: &SessionState| {
        f.state
            .authorize(envelope(
                session,
                f.state.revision,
                CanonicalCommand::account_settings(),
            ))
            .map_err(|failure| failure.error())
    };
    let PlanDecision::Query(query) = f.state.plan_authorized(read(&f.owner)?, None)? else {
        return Err(DomainError::InvariantViolation);
    };
    assert_eq!(query.kind(), DomainCommandKind::AcctSettings);
    assert_eq!(query.requester(), f.owner.user_id);
    let settings = f
        .state
        .account(f.owner_account)
        .ok_or(DomainError::NotFound)?;
    assert_eq!(
        settings.label().map(AccountLabelValue::as_str),
        Some("Owner")
    );
    assert_eq!(settings.presence_policy(), PresencePolicy::Public);
    assert_eq!(
        settings.guest_direct_message_policy(),
        GuestDirectMessagePolicy::Deny
    );
    assert_eq!(
        settings.direct_message_policy(),
        DirectMessagePolicy::Contacts
    );
    assert_eq!(
        settings.contacts().collect::<Vec<_>>(),
        vec![f.member_account]
    );
    assert_eq!(
        settings
            .reserved_nicknames()
            .map(NicknameValue::presentation)
            .collect::<Vec<_>>(),
        vec![kept.presentation()]
    );

    assert_eq!(
        read(&f.outsider).err(),
        Some(DomainError::RegistrationRequired)
    );
    Ok(())
}

/// A device ID is the front of the fingerprint of the leaf key.
#[test]
fn a_session_names_its_device() -> Result<(), DomainError> {
    let (f, first, _) = fixture_with_devices()?;
    let named = f
        .state
        .session(first)
        .and_then(SessionState::device)
        .ok_or(DomainError::NotFound)?;
    assert!(named == DeviceId::from_bytes([1; 16]));
    assert!(
        f.state
            .session(f.member.user_id)
            .is_some_and(|session| session.device().is_none())
    );
    Ok(())
}
