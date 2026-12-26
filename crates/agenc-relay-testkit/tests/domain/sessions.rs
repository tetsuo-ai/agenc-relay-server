//! Sessions, their nicknames and what is bound to them.

use agenc_relay_domain::{
    AccountCommand, CanonicalCommand, DomainError, DomainEvent, DurableWrite, PresenceCommand,
    SessionSeed,
};
use agenc_relay_testkit::bytes;
use agenc_relay_types::{DisplayName, Generation, ServerId, SessionId, UserId};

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
fn a_public_cloak_can_be_used_again_after_its_session_closes() {
    let mut world = World::new();
    let first = world.guest("First");
    let public_cloak = world.session(first).public_cloak();
    let seed = |world: &World| SessionSeed {
        session_id: SessionId::from_bytes(bytes(100)),
        user_id: UserId::from_bytes(bytes(101)),
        home_server_id: ServerId::from_bytes(bytes(102)),
        account_id: None,
        device: None,
        account_session_generation: Generation::new(0),
        nickname: nick("Second"),
        display_name: DisplayName::prepare("Second").unwrap(),
        public_cloak,
        created_at_utc: NOW,
        revision: world.state.revision(),
    };
    assert_eq!(
        world.state.plan_session_opened(seed(&world)).err(),
        Some(DomainError::BadState)
    );

    world.disconnect(first);
    let plan = world.state.plan_session_opened(seed(&world)).unwrap();
    let second = UserId::from_bytes(bytes(101));
    assert_eq!(
        world.apply(plan).events(),
        [DomainEvent::SessionOpened(second)]
    );
}

#[test]
fn a_plan_made_before_another_change_is_refused() {
    let mut world = World::new();
    let alice = world.guest("Alice");
    let late = world.plan(alice, "NICK TooLate");

    world.run(alice, "NICK Winner");
    assert_eq!(
        world.state.apply(late).err(),
        Some(DomainError::StaleRevision)
    );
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
    assert_eq!(world.channel("#room").pending_invites().count(), 2);

    let (account, generation) = world.account(invited);
    let plan = world.state.plan_account_deleted(account, generation);
    world.apply(plan.unwrap());
    assert!(world.state.session(invited.user_id).is_none());
    assert_eq!(world.channel("#room").pending_invites().count(), 1);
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
    let receipt = world.run(user, watch(97..102));
    let no_room = |name: &str| (name.to_owned(), DomainError::LimitExceeded);
    let refused = [no_room("watch100"), no_room("watch101")];
    assert_eq!(reasons(receipt.failures()), refused);
    let watched = |world: &World, name| {
        let mut watched = world.session(user).monitored_nicknames();
        watched.any(|nickname| *nickname == nick(name))
    };
    assert!(watched(&world, "watch099") && !watched(&world, "watch100"));
    assert_eq!(world.session(user).monitored_nicknames().count(), 100);

    assert_eq!(world.refused_targets(user, watch(100..102)), refused);
    let receipt = world.run(user, watch(98..100));
    assert!(receipt.failures().is_empty());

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
