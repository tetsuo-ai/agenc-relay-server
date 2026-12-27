//! Sessions, their nicknames and what is bound to them.

use agenc_relay_domain::{
    AccountCommand, CanonicalCommand, CommandEnvelope, DomainError, DomainEvent, DurableWrite,
    PresenceCommand, SessionSeed,
};
use agenc_relay_testkit::{bytes, deterministic_cloak};
use agenc_relay_types::{
    DisplayName, Generation, PublicCloak, Revision, ServerId, SessionId, UserId,
};

use crate::commands::nick;
use crate::world::{NOW, World, reasons};

#[test]
fn a_nickname_is_free_again_after_its_session_quits() {
    let mut world = World::new();
    let alice = world.person("Alice");
    let laptop = world.another_session(alice, "AliceLaptop");
    assert_ne!(alice.user_id, laptop.user_id);
    assert_eq!(alice.account_id, laptop.account_id);
    assert_eq!(world.state.session_count(), 2);

    world.run(alice, "NICK AliceNew");
    assert_eq!(
        world.state.resolve_nickname(&nick("alicenew")),
        Some(alice.user_id)
    );
    assert_eq!(world.state.resolve_nickname(&nick("Alice")), None);

    world.disconnect(laptop);
    let replacement = world.guest("AliceLaptop");
    assert_eq!(
        world.state.resolve_nickname(&nick("AliceLaptop")),
        Some(replacement.user_id)
    );
}

#[test]
fn a_user_can_change_the_letter_case_of_the_own_nickname() {
    let mut world = World::new();
    let alice = world.person("alice");
    let other = world.guest("Bob");
    let spell = |world: &mut World, spelling: &str| {
        let plan = world.plan(alice, format!("NICK {spelling}").as_str());
        let [DurableWrite::PutSession(row)] = plan.durable_writes() else {
            panic!("other rows were written");
        };
        assert_eq!(row.nickname.presentation(), spelling);
        assert_eq!(
            world.apply(plan).events(),
            [DomainEvent::NicknameChanged(alice.user_id)]
        );
        assert_eq!(world.session(alice).nickname().presentation(), spelling);
        assert_eq!(
            world.state.resolve_nickname(&nick("aLiCe")),
            Some(alice.user_id)
        );
    };
    spell(&mut world, "Alice");
    world.run(alice, || {
        CanonicalCommand::account(AccountCommand::NickReserve(nick("Alice")))
    });
    spell(&mut world, "ALICE");
    assert_eq!(world.refusal(other, "NICK alice"), DomainError::BadState);
}

#[test]
fn a_session_can_change_its_real_name() {
    let mut world = World::new();
    let alice = world.guest("Alice");
    let name = || DisplayName::prepare("Alice Example").unwrap();
    let changed = world.run(alice, || CanonicalCommand::setname(name()));
    let event = DomainEvent::DisplayNameChanged(alice.user_id);
    assert_eq!(changed.events(), [event]);
    assert!(*world.session(alice).display_name() == name());
}

#[test]
fn nobody_sees_the_modes_of_somebody_else() {
    let mut world = World::new();
    let alice = world.person("Alice");
    world.another_session(alice, "Laptop");
    let modes_of = |name| move || CanonicalCommand::user_mode_query(nick(name));
    assert_eq!(world.refused(alice, modes_of("ALICE")), None);
    for name in ["Laptop", "Nobody"] {
        let refused = world.refused(alice, modes_of(name));
        assert_eq!(refused, Some(DomainError::Forbidden), "{name}");
    }
}

/// The seed of a guest on another relay.
fn seed_elsewhere(world: &World, public_cloak: PublicCloak) -> SessionSeed {
    SessionSeed {
        session_id: SessionId::from_bytes(bytes(100)),
        user_id: UserId::from_bytes(bytes(101)),
        home_server_id: ServerId::from_bytes(bytes(102)),
        account_id: None,
        device: None,
        account_session_generation: Generation::new(0),
        nickname: nick("Elsewhere"),
        display_name: DisplayName::prepare("Elsewhere").unwrap(),
        public_cloak,
        created_at_utc: NOW,
        revision: world.state.revision(),
    }
}

#[test]
fn a_public_cloak_can_be_used_again_after_its_session_closes() {
    let mut world = World::new();
    let first = world.guest("First");
    let public_cloak = world.session(first).public_cloak();
    let open = |world: &World| {
        let seed = seed_elsewhere(world, public_cloak);
        world.state.plan_session_opened(seed)
    };
    assert_eq!(open(&world).err(), Some(DomainError::BadState));

    world.disconnect(first);
    let plan = open(&world).unwrap();
    let second = UserId::from_bytes(bytes(101));
    assert_eq!(
        world.apply(plan).events(),
        [DomainEvent::SessionOpened(second)]
    );
}

#[test]
fn people_on_a_relay_without_a_link_do_nothing_and_get_no_messages() {
    let mut world = World::new();
    let alice = world.guest("Alice");
    let seed = seed_elsewhere(&world, deterministic_cloak(100).unwrap());
    let home = seed.home_server_id;
    let plan = world.state.plan_session_opened(seed).unwrap();
    world.apply(plan);
    let other = world.named("Elsewhere");
    let (to_other, to_alice) = ("PRIVMSG Elsewhere :hello", "PRIVMSG Alice :hello");
    for (is_linked, answers) in [
        (true, [None, None]),
        (
            false,
            [Some(DomainError::NotFound), Some(DomainError::ServerBusy)],
        ),
        (true, [None, None]),
    ] {
        if is_linked {
            world.state.resume_federation_peer(home);
        } else {
            world.state.suspend_federation_peer(home);
        }
        assert_eq!(
            world.state.session_authority_available(other.user_id),
            is_linked
        );
        assert!(world.state.session_authority_available(alice.user_id));
        assert_eq!(world.refused(alice, to_other), answers[0]);
        assert_eq!(world.refused(other, to_alice), answers[1]);
    }
}

#[test]
fn a_command_holds_only_for_its_own_session_and_the_present_state() {
    let mut world = World::new();
    let alice = world.guest("Alice");
    let bob = world.guest("Bob");
    world.disconnect(bob);
    let revision = world.state.revision();
    let authorized = |world: &World, session_id, user_id, revision| {
        let command = CanonicalCommand::part_all();
        let envelope = CommandEnvelope::new(session_id, user_id, revision, command);
        world.state.authorize(envelope)
    };
    for (session, user, revision, refusal) in [
        (
            bob.session_id,
            alice.user_id,
            revision,
            DomainError::StaleGeneration,
        ),
        (bob.session_id, bob.user_id, revision, DomainError::NotFound),
        (
            alice.session_id,
            alice.user_id,
            Revision::new(1),
            DomainError::StaleRevision,
        ),
    ] {
        let refused = authorized(&world, session, user, revision).err();
        assert_eq!(refused, Some(refusal));
    }

    let authorized = authorized(&world, alice.session_id, alice.user_id, revision).unwrap();
    let late = world.plan(alice, "NICK TooLate");
    world.run(alice, "NICK Winner");
    let stale = Some(DomainError::StaleRevision);
    assert_eq!(world.state.plan_authorized(authorized, None).err(), stale);
    assert_eq!(world.state.apply(late).err(), stale);
    assert_eq!(world.session(alice).nickname().presentation(), "Winner");
}

#[test]
fn deleting_an_account_removes_its_invitations_and_no_others() {
    let mut world = World::new();
    let owner = world.person("Owner");
    let invited = world.person("InvitedAccount");
    world.guest("InvitedGuest");
    world.run(owner, "JOIN #room");
    world.run(owner, "INVITE InvitedAccount #room");
    world.run(owner, "INVITE InvitedGuest #room");
    assert_eq!(world.invited("#room").len(), 2);

    let (account, generation) = world.account(invited);
    let plan = world.state.plan_account_deleted(account, generation);
    world.apply(plan.unwrap());
    assert!(world.state.session(invited.user_id).is_none());
    assert_eq!(world.invited("#room").len(), 1);
}

#[test]
fn a_session_watches_a_hundred_nicknames_and_only_those_with_room_are_added() {
    let mut world = World::new();
    let user = world.guest("Watcher");
    let watch = |numbers: std::ops::Range<u32>| {
        move || {
            let names = numbers
                .clone()
                .map(|number| nick(&format!("watch{number:03}")));
            CanonicalCommand::presence(PresenceCommand::MonitorAdd(names.collect())).unwrap()
        }
    };
    let revision = world.session(user).revision();
    for start in (0..80).step_by(20) {
        world.run(user, watch(start..start + 20));
    }
    world.run(user, watch(80..98));
    // 97 is there, 98 and 99 are the last ones for which there is room.
    let plan = world.plan(user, watch(97..102));
    let no_room = |name: &str| (name.to_owned(), DomainError::LimitExceeded);
    let refused = [no_room("watch100"), no_room("watch101")];
    assert_eq!(reasons(plan.failures()), refused);
    // The list ends with the connection, so nobody stores it.
    assert!(plan.durable_writes().is_empty());
    world.apply(plan);
    let watched = |world: &World, name| {
        let mut watched = world.session(user).monitored_nicknames();
        watched.any(|nickname| *nickname == nick(name))
    };
    assert!(watched(&world, "watch099") && !watched(&world, "watch100"));
    assert_eq!(world.session(user).monitored_nicknames().count(), 100);

    assert_eq!(world.refused_targets(user, watch(100..102)), refused);
    assert!(world.plan(user, watch(98..100)).failures().is_empty());

    world.run(user, || {
        let names = vec![nick("watch000"), nick("watch001")];
        CanonicalCommand::presence(PresenceCommand::MonitorRemove(names)).unwrap()
    });
    assert_eq!(world.session(user).monitored_nicknames().count(), 98);
    world.run(user, || {
        CanonicalCommand::presence(PresenceCommand::MonitorClear).unwrap()
    });
    assert_eq!(world.session(user).monitored_nicknames().count(), 0);
    // Nobody else sees anything of it.
    assert_eq!(world.session(user).revision(), revision);
}
