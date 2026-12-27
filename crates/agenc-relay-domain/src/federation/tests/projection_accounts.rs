//! What the edges hear when an account or one of its devices loses its
//! sessions, and when a device moves to a new connection.
//!
//! `Harness::commit` checks the rest for every plan in this file: each edge
//! accepts all its events, hears of the end of a session once, can start again
//! after each single event, and in the end holds exactly its snapshot.
#![forbid(unsafe_code)]

use super::*;
use crate::{ChannelCommand, Role};
use agenc_relay_types::{AccountDevice, DeviceList, FederationEventKind as K};

const EDGE_C: ServerId = ServerId::from_bytes([12; 16]);
const EDGES: [ServerId; 3] = [EDGE_A, EDGE_B, EDGE_C];

const PHONE: AccountDevice = AccountDevice {
    leaf_hash: [1; 32],
    login_hash: [101; 32],
};
const LAPTOP: AccountDevice = AccountDevice {
    leaf_hash: [2; 32],
    login_hash: [102; 32],
};

/// An account with a password session and its phone on edge A and its laptop on
/// edge B. All three are in `#room`, which a guest on edge C owns. The account
/// is also invited to `#side`, which a guest on edge A owns.
struct Family {
    harness: Harness,
    account: AccountId,
    password: UserId,
    phone: UserId,
    laptop: UserId,
}

fn join(harness: &mut Harness, user: UserId, name: &str) -> Result<(), DomainError> {
    let name = ChannelName::parse(name)?;
    let join = || CanonicalCommand::join(vec![ChannelTarget::new(name.clone(), false)]);
    harness.run(user, join, &MutationContext::default())?;
    Ok(())
}

fn install_devices(
    harness: &mut Harness,
    account: AccountId,
    number: u64,
    devices: Vec<AccountDevice>,
) -> Result<MutationProjection, DomainError> {
    let plan = harness
        .state
        .plan_roster_installed(account, number, DeviceList::new(devices)?)?;
    harness.commit(plan, &MutationContext::default())
}

fn open_device(
    harness: &mut Harness,
    n: u8,
    home: ServerId,
    account: AccountId,
    device: AccountDevice,
) -> Result<(UserId, MutationProjection), DomainError> {
    let mut seed = harness.seed(n, home)?;
    seed.account_id = Some(account);
    seed.account_session_generation = Generation::new(1);
    seed.device = Some(device.id());
    let user = seed.user_id;
    let plan = harness.state.plan_session_opened(seed)?;
    let projection = harness.commit(plan, &MutationContext::default())?;
    Ok((user, projection))
}

fn family() -> Result<Family, DomainError> {
    let mut harness = Harness::new();
    harness.replicas.insert(EDGE_C, EdgeReplica::new(EDGE_C));
    let owner = harness.open(1, EDGE_C)?;
    let host = harness.open(2, EDGE_A)?;
    let (password, account) = harness.open_registered(3, EDGE_A, 41)?;
    install_devices(&mut harness, account, 1, vec![PHONE, LAPTOP])?;
    let (phone, _) = open_device(&mut harness, 4, EDGE_A, account, PHONE)?;
    let (laptop, _) = open_device(&mut harness, 5, EDGE_B, account, LAPTOP)?;
    for user in [owner, password, phone, laptop] {
        join(&mut harness, user, "#room")?;
    }
    join(&mut harness, host, "#side")?;
    let invite = || {
        Ok(CanonicalCommand::invite(
            Nickname::parse("user3")?,
            ChannelName::parse("#side")?,
        ))
    };
    harness.run(host, invite, &MutationContext::default())?;
    Ok(Family {
        harness,
        account,
        password,
        phone,
        laptop,
    })
}

fn kinds_per_edge(projection: &MutationProjection) -> [Vec<K>; 3] {
    EDGES.map(|edge| kinds(&events_for(projection, edge)))
}

/// Which sessions each edge hears the end of, and why.
fn hidden_per_edge(projection: &MutationProjection) -> [Vec<(UserId, SessionHideKind)>; 3] {
    EDGES.map(|edge| {
        events_for(projection, edge)
            .into_iter()
            .filter_map(|event| match event {
                ProjectedEvent::SessionHidden { source, kind, .. } => Some((source.user_id, *kind)),
                _ => None,
            })
            .collect()
    })
}

#[test]
fn an_edge_learns_an_account_with_its_first_session_there() -> Result<(), DomainError> {
    let mut harness = Harness::new();
    let account = harness.account(41)?;
    let (_, first) = harness.open_account(1, EDGE_A, account)?;
    assert_eq!(
        kinds(&events_for(&first, EDGE_A)),
        vec![K::SessionVisible, K::AccountStateChanged]
    );
    let (_, second) = harness.open_account(2, EDGE_A, account)?;
    assert_eq!(kinds(&events_for(&second, EDGE_A)), vec![K::SessionVisible]);
    let (_, elsewhere) = harness.open_account(3, EDGE_B, account)?;
    assert!(events_for(&elsewhere, EDGE_A).is_empty());
    assert_eq!(
        kinds(&events_for(&elsewhere, EDGE_B)),
        vec![K::SessionVisible, K::AccountStateChanged]
    );
    Ok(())
}

/// The three changes that end every session of an account differ for an edge
/// only in the reason that it gives to its clients.
#[test]
fn each_change_that_closes_an_account_reaches_all_its_sessions_once() -> Result<(), DomainError> {
    type Plan = fn(&Family) -> Result<crate::MutationPlan, DomainError>;
    let changes: [(Plan, SessionHideKind); 3] = [
        (
            |f| {
                let generation = Generation::new(1);
                f.harness.state.plan_account_deleted(f.account, generation)
            },
            SessionHideKind::AccountDeleted,
        ),
        (
            |f| {
                let generation = Generation::new(1);
                let state = &f.harness.state;
                Ok(state
                    .plan_account_credential_replaced(f.account, generation)?
                    .0)
            },
            SessionHideKind::SecurityFenced,
        ),
        (
            |f| {
                let generation = Generation::new(1);
                let state = &f.harness.state;
                state
                    .plan_root_replaced(f.account, generation, [9; 32])?
                    .ok_or(DomainError::InvariantViolation)
            },
            SessionHideKind::SecurityFenced,
        ),
    ];
    for (plan, kind) in changes {
        let mut f = family()?;
        let plan = plan(&f)?;
        // What the caller says about the end of a session does not matter here.
        let context = MutationContext {
            hide_kind: Some(SessionHideKind::ClientQuit),
            ..MutationContext::default()
        };
        let projection = f.harness.commit(plan, &context)?;
        let all = vec![(f.password, kind), (f.phone, kind), (f.laptop, kind)];
        // All three were in `#room`, so all three edges had one of its members.
        assert_eq!(
            hidden_per_edge(&projection),
            [all.clone(), all.clone(), all]
        );
        // Edge A keeps `#side` for its guest. Edge B had it only for the
        // invitation and has no member of `#room` left.
        let [to_a, to_b, to_c] = kinds_per_edge(&projection);
        let mut expected_a = vec![
            K::SessionHidden,
            K::InviteRemoved,
            K::SessionHidden,
            K::SessionHidden,
            K::ChannelHidden,
        ];
        if kind == SessionHideKind::AccountDeleted {
            // `#side` itself loses the invitation as well.
            expected_a.insert(3, K::ChannelPolicyChanged);
        }
        assert_eq!(to_a, expected_a);
        assert_eq!(
            to_b,
            vec![
                K::SessionHidden,
                K::SessionHidden,
                K::SessionHidden,
                K::InviteRemoved,
                K::ChannelHidden,
                K::ChannelHidden
            ]
        );
        assert_eq!(to_c, vec![K::SessionHidden; 3]);
        for edge in EDGES {
            let replica = f.harness.replicas.get(&edge).ok_or(DomainError::NotFound)?;
            assert!(replica.record(&ProjectionKey::Account(f.account)).is_none());
        }
    }
    Ok(())
}

#[test]
fn a_dropped_device_takes_only_its_own_session_along() -> Result<(), DomainError> {
    let mut f = family()?;
    let projection = install_devices(&mut f.harness, f.account, 2, vec![PHONE])?;
    let gone = vec![(f.laptop, SessionHideKind::SecurityFenced)];
    assert_eq!(
        hidden_per_edge(&projection),
        [gone.clone(), gone.clone(), gone]
    );
    assert_eq!(
        kinds_per_edge(&projection),
        [
            vec![K::SessionHidden, K::AccountStateChanged],
            vec![
                K::SessionHidden,
                K::InviteRemoved,
                K::ChannelHidden,
                K::ChannelHidden
            ],
            vec![K::SessionHidden]
        ]
    );
    let replica = f
        .harness
        .replicas
        .get(&EDGE_A)
        .ok_or(DomainError::NotFound)?;
    assert!(replica.session(f.password).is_some());
    assert!(replica.session(f.phone).is_some());
    let replica = f
        .harness
        .replicas
        .get(&EDGE_B)
        .ok_or(DomainError::NotFound)?;
    assert_eq!(replica.entry_count(), 0);
    Ok(())
}

#[test]
fn a_new_list_that_drops_no_connected_device_closes_nothing() -> Result<(), DomainError> {
    let mut f = family()?;
    let tablet = AccountDevice {
        leaf_hash: [3; 32],
        login_hash: [103; 32],
    };
    let projection = install_devices(&mut f.harness, f.account, 2, vec![PHONE, LAPTOP, tablet])?;
    assert_eq!(
        kinds_per_edge(&projection),
        [
            vec![K::AccountStateChanged],
            vec![K::AccountStateChanged],
            Vec::new()
        ]
    );
    // The tablet never connected, so nobody hears that it leaves again.
    let projection = install_devices(&mut f.harness, f.account, 3, vec![PHONE, LAPTOP])?;
    assert_eq!(hidden_per_edge(&projection), [vec![], vec![], vec![]]);
    Ok(())
}

/// In a channel that is not registered each session has a role of its own.
/// Registration gives all sessions of an account the highest of them, and the
/// edges hear that the others changed.
#[test]
fn a_registered_channel_has_one_role_for_all_sessions_of_an_account() -> Result<(), DomainError> {
    let mut harness = Harness::new();
    let (owner, account) = harness.open_registered(1, EDGE_A, 41)?;
    let (second, _) = harness.open_account(2, EDGE_B, account)?;
    let (other, _) = harness.open_registered(3, EDGE_B, 42)?;
    for user in [owner, second, other] {
        join(&mut harness, user, "#room")?;
    }
    let room = harness
        .state
        .resolve_channel(&ChannelName::parse("#room")?)
        .ok_or(DomainError::NotFound)?;
    let role = |harness: &Harness, user| {
        harness
            .replicas
            .get(&EDGE_B)
            .and_then(|replica| replica.membership(room, user))
            .map(|record| record.role)
    };
    assert_eq!(role(&harness, second), Some(Role::Member));
    let register = || Ok(CanonicalCommand::channel(ChannelCommand::Register(room)));
    let projection = harness.run(owner, register, &MutationContext::default())?;
    for edge in [EDGE_A, EDGE_B] {
        assert_eq!(
            kinds(&events_for(&projection, edge)),
            vec![K::ChannelPolicyChanged, K::ChannelModesChanged]
        );
    }
    assert_eq!(role(&harness, second), Some(Role::Owner));
    assert_eq!(role(&harness, other), Some(Role::Member));
    Ok(())
}

/// The connection that a device leaves behind may be on any edge. Every edge
/// that knew the old session hears of its end before it hears of the new one.
#[test]
fn a_device_that_connects_again_replaces_its_session_on_any_edge() -> Result<(), DomainError> {
    let replaced = |user| vec![(user, SessionHideKind::SessionReplaced)];

    // The phone stays on edge A, where the password session keeps the account.
    let mut f = family()?;
    let (phone, projection) = open_device(&mut f.harness, 6, EDGE_A, f.account, PHONE)?;
    assert_eq!(
        hidden_per_edge(&projection),
        [replaced(f.phone), replaced(f.phone), replaced(f.phone)]
    );
    assert_eq!(
        kinds_per_edge(&projection),
        [
            vec![K::SessionHidden, K::SessionVisible],
            vec![K::SessionHidden],
            vec![K::SessionHidden]
        ]
    );
    let replica = f
        .harness
        .replicas
        .get(&EDGE_A)
        .ok_or(DomainError::NotFound)?;
    assert!(replica.session(f.phone).is_none());
    assert!(replica.session(phone).is_some());

    // The laptop moves from edge B, where it was alone, to edge C.
    let (_, projection) = open_device(&mut f.harness, 7, EDGE_C, f.account, LAPTOP)?;
    assert_eq!(
        hidden_per_edge(&projection),
        [replaced(f.laptop), replaced(f.laptop), replaced(f.laptop)]
    );
    assert_eq!(
        kinds_per_edge(&projection),
        [
            vec![K::SessionHidden],
            vec![
                K::SessionHidden,
                K::InviteRemoved,
                K::ChannelHidden,
                K::ChannelHidden
            ],
            vec![
                K::ChannelVisible,
                K::SessionHidden,
                K::SessionVisible,
                K::AccountStateChanged,
                K::Invited
            ]
        ]
    );
    Ok(())
}

/// A device that is the only session of its account on an edge connects again
/// there. The edge forgets the account with the old session and has to learn it
/// again, together with the invitations to it.
#[test]
fn a_device_that_connects_again_keeps_its_account_and_invitations_on_the_edge()
-> Result<(), DomainError> {
    let mut f = family()?;
    let (laptop, projection) = open_device(&mut f.harness, 6, EDGE_B, f.account, LAPTOP)?;
    assert_eq!(
        hidden_per_edge(&projection),
        EDGES.map(|_| vec![(f.laptop, SessionHideKind::SessionReplaced)])
    );
    let replica = f
        .harness
        .replicas
        .get(&EDGE_B)
        .ok_or(DomainError::NotFound)?;
    assert!(replica.session(f.laptop).is_none());
    assert!(replica.session(laptop).is_some());
    assert!(replica.record(&ProjectionKey::Account(f.account)).is_some());
    let side = f
        .harness
        .state
        .resolve_channel(&ChannelName::parse("#side")?)
        .ok_or(DomainError::NotFound)?;
    assert!(replica.channel(side).is_some());
    Ok(())
}
