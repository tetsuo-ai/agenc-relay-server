//! Whom a user can see, and what the user sees of them.

use agenc_relay_domain::{AccountCommand, CanonicalCommand, PresencePolicy, SessionProjection};
use agenc_relay_testkit::DomainTestIdentity;
use agenc_relay_types::AccountLabel;

use crate::world::World;

/// What `viewer` sees of `person`.
fn view(
    world: &World,
    viewer: DomainTestIdentity,
    person: DomainTestIdentity,
) -> Option<SessionProjection<'_>> {
    world.state.project_session(viewer.user_id, person.user_id)
}

fn sees(world: &World, viewer: DomainTestIdentity, person: DomainTestIdentity) -> bool {
    view(world, viewer, person).is_some()
}

fn set(world: &mut World, who: DomainTestIdentity, change: impl Fn() -> AccountCommand) {
    world.run(who, || CanonicalCommand::account(change()));
}

#[test]
fn strangers_do_not_see_each_other() {
    let mut world = World::new();
    let ann = world.person("Ann");
    let ben = world.person("Ben");
    let guest = world.guest("Guest");
    let everybody = [ann, ben, guest];
    for viewer in everybody {
        for person in everybody {
            let is_the_same = viewer.user_id == person.user_id;
            assert_eq!(sees(&world, viewer, person), is_the_same);
        }
    }

    world.disconnect(ben);
    assert!(!sees(&world, ben, ben));
    assert!(!sees(&world, ann, ben));
}

#[test]
fn those_in_a_common_channel_see_each_other() {
    let mut world = World::new();
    let ann = world.person("Ann");
    let guest = world.guest("Guest");
    world.run(ann, "JOIN #room,#other");
    world.run(guest, "JOIN #room");
    assert!(sees(&world, ann, guest));
    assert!(sees(&world, guest, ann));

    world.run(guest, "PART #room");
    assert!(!sees(&world, ann, guest));
    assert!(!sees(&world, guest, ann));
}

#[test]
fn contacts_see_each_other_when_both_want_it() {
    let mut world = World::new();
    let ann = world.person("Ann");
    let ben = world.person("Ben");
    let [ann_account, ben_account] = [ann, ben].map(|who| who.account_id.unwrap());
    set(&mut world, ann, || AccountCommand::ContactAdd(ben_account));
    assert!(!sees(&world, ann, ben));
    assert!(!sees(&world, ben, ann));

    set(&mut world, ben, || AccountCommand::ContactAdd(ann_account));
    assert!(sees(&world, ann, ben));
    assert!(sees(&world, ben, ann));
    let elsewhere = world.another_session(ben, "BenElsewhere");
    assert!(sees(&world, ann, elsewhere));
    assert!(sees(&world, elsewhere, ann));

    set(&mut world, ann, || {
        AccountCommand::ContactRemove(ben_account)
    });
    assert!(!sees(&world, ann, ben));
    assert!(!sees(&world, ben, ann));
}

/// This holds for the one direction only.
#[test]
fn everybody_sees_an_account_with_public_presence() {
    let mut world = World::new();
    let ann = world.person("Ann");
    let guest = world.guest("Guest");
    set(&mut world, ann, || {
        AccountCommand::Presence(PresencePolicy::Public)
    });
    assert!(sees(&world, guest, ann));
    assert!(!sees(&world, ann, guest));
}

#[test]
fn only_somebody_in_a_common_channel_sees_why_a_person_is_away() {
    let mut world = World::new();
    let ann = world.person("Ann");
    let ben = world.guest("Ben");
    let guest = world.guest("Guest");
    world.run(ann, "JOIN #room");
    world.run(ben, "JOIN #room");
    world.run(ann, "AWAY :lunch");
    set(&mut world, ann, || {
        AccountCommand::Presence(PresencePolicy::Public)
    });
    set(&mut world, ann, || {
        AccountCommand::Label(Some(AccountLabel::parse("Kestrel").unwrap()))
    });
    for (viewer, away_text) in [(ann, Some("lunch")), (ben, Some("lunch")), (guest, None)] {
        let seen = view(&world, viewer, ann).unwrap();
        assert_eq!(seen.away_text(), away_text);
        assert_eq!(seen.nickname().presentation(), "Ann");
        assert_eq!(seen.account_label().unwrap().as_str(), "Kestrel");
        let session = world.session(ann);
        assert!(seen.display_name() == session.display_name());
        assert!(seen.public_cloak() == session.public_cloak());
    }
    assert!(view(&world, ann, ben).unwrap().account_label().is_none());
}
