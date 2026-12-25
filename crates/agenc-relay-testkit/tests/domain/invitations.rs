//! Invitations: whom they let in, when they end, and how many there can be.

use agenc_relay_domain::{
    DomainError, DomainEvent, OperationalLimitValues, OperationalLimits, Principal,
};
use agenc_relay_testkit::DomainTestIdentity;
use agenc_relay_types::{InviteId, MonotonicTick};

use crate::world::{TICK, World};

/// How long an invitation is valid, in milliseconds.
const LIFETIME: u64 = 10 * 60 * 1_000;

/// A world in which the owner is in some channels, and one more person per name.
fn world_with<const N: usize>(
    channels: &[&str],
    names: [&str; N],
) -> (World, DomainTestIdentity, [DomainTestIdentity; N]) {
    let mut world = World::new();
    let owner = world.person("Owner");
    for channel in channels {
        world.run(owner, format!("JOIN {channel}").as_str());
    }
    let others = names.map(|name| world.guest(name));
    (world, owner, others)
}

/// The identifiers of the invitations into a channel, with the people whom they are for.
fn invited(world: &World, channel: &str) -> Vec<(InviteId, Principal)> {
    world.channel(channel).pending_invites().collect()
}

fn people(world: &World, channel: &str) -> Vec<Principal> {
    let invited = invited(world, channel).into_iter();
    invited.map(|(_, target)| target).collect()
}

/// Lets the relay forget invitations until nothing is left to do, and returns the events of each
/// change.
fn forget(world: &mut World) -> Vec<Vec<DomainEvent>> {
    let mut changes = Vec::new();
    loop {
        let now = MonotonicTick::from_ticks(world.tick);
        let Some(plan) = world.state.plan_expired_invites(now).unwrap() else {
            return changes;
        };
        changes.push(plan.events().to_vec());
        world.apply(plan);
    }
}

fn limit(world: &mut World, change: impl FnOnce(&mut OperationalLimitValues)) {
    let mut limits = OperationalLimits::HARD_MAX.values();
    change(&mut limits);
    world
        .state
        .set_operational_limits(OperationalLimits::new(limits).unwrap());
}

#[test]
fn an_invitation_opens_an_invite_only_channel_once() {
    let (mut world, owner, [guest]) = world_with(&["#room"], ["Guest"]);
    world.run(owner, "MODE #room +i");
    assert_eq!(world.refusal(guest, "JOIN #room"), DomainError::InviteOnly);

    // Whoever is invited twice cannot join twice.
    world.run(owner, "INVITE Guest #room");
    world.run(owner, "INVITE Guest #room");
    world.run(guest, "JOIN #room");
    assert_eq!(world.channel("#room").pending_invites().count(), 0);
    world.run(guest, "PART #room");
    assert_eq!(world.refusal(guest, "JOIN #room"), DomainError::InviteOnly);
}

#[test]
fn another_invitation_starts_the_ten_minutes_again() {
    let (mut world, owner, [guest]) = world_with(&["#room"], ["Guest"]);
    world.run(owner, "MODE #room +i");
    world.run(owner, "INVITE Guest #room");
    let [(first, _)] = invited(&world, "#room")[..] else {
        panic!("one invitation");
    };

    world.tick = TICK + LIFETIME - 1;
    let plan = world.plan(owner, "INVITE Guest #room");
    let room = world.channel_id("#room");
    let events = plan.events().to_vec();
    world.apply(plan);
    let [(second, _)] = invited(&world, "#room")[..] else {
        panic!("one invitation");
    };
    assert_eq!(
        events,
        [
            DomainEvent::InviteExpired(room, first),
            DomainEvent::InviteCreated(room, second)
        ]
    );

    world.tick = TICK + 2 * LIFETIME - 2;
    world.run(guest, "JOIN #room");
}

#[test]
fn an_invitation_ends_after_ten_minutes() {
    let (mut world, owner, [guest]) = world_with(&["#room"], ["Guest"]);
    world.run(owner, "MODE #room +i");
    world.run(owner, "INVITE Guest #room");
    world.tick = TICK + LIFETIME;
    assert_eq!(world.refusal(guest, "JOIN #room"), DomainError::InviteOnly);
}

#[test]
fn invitations_that_have_run_out_are_forgotten_one_channel_at_a_time() {
    let names = ["#one", "#three", "#two"];
    let (mut world, owner, others) = world_with(&names, ["Ann", "Ben"]);
    for invitation in ["Ann #one", "Ben #one", "Ann #two"] {
        world.run(owner, format!("INVITE {invitation}").as_str());
    }
    world.tick += 1;
    world.run(owner, "INVITE Ben #two");
    world.run(owner, "INVITE Ann #three");

    world.tick = TICK + LIFETIME - 1;
    assert_eq!(forget(&mut world), [[]; 0]);

    let [one, two] = ["#one", "#two"].map(|name| world.channel_id(name));
    let ended = |world: &World, name: &str, count: usize| -> Vec<DomainEvent> {
        let channel = world.channel_id(name);
        let invites = invited(world, name).into_iter().take(count);
        invites
            .map(|(invite, _)| DomainEvent::InviteExpired(channel, invite))
            .collect()
    };
    let mut expected = vec![
        (one, ended(&world, "#one", 2)),
        (two, ended(&world, "#two", 1)),
    ];
    expected.sort_by_key(|(channel, _)| *channel);
    let expected: Vec<_> = expected.into_iter().map(|(_, events)| events).collect();
    let before = world.channel("#one").revision();
    world.tick = TICK + LIFETIME;
    assert_eq!(forget(&mut world), expected);
    assert!(world.channel("#one").revision() > before);

    let [ann, ben] = others.map(|who| Principal::Guest(who.user_id));
    assert_eq!(people(&world, "#one"), []);
    assert_eq!(people(&world, "#two"), [ben]);
    assert_eq!(people(&world, "#three"), [ann]);
}

#[test]
fn a_channel_that_is_full_of_invitations_takes_new_ones_when_they_end() {
    let (mut world, owner, [ann, ben, _]) = world_with(&["#room"], ["Ann", "Ben", "Cem"]);
    limit(&mut world, |limits| limits.invites_per_channel = 2);
    world.run(owner, "INVITE Ann #room");
    world.tick += 1;
    world.run(owner, "INVITE Ben #room");
    let full = DomainError::LimitExceeded;
    assert_eq!(world.refusal(owner, "INVITE Cem #room"), full);
    // Whoever has an invitation already needs no more room.
    world.run(owner, "INVITE Ben #room");

    world.tick = TICK + LIFETIME;
    let [(oldest, _), _] = invited(&world, "#room")[..] else {
        panic!("two invitations");
    };
    let plan = world.plan(owner, "INVITE Cem #room");
    let room = world.channel_id("#room");
    assert_eq!(
        plan.events().first(),
        Some(&DomainEvent::InviteExpired(room, oldest))
    );
    world.apply(plan);
    let [ann, ben] = [ann, ben].map(|who| Principal::Guest(who.user_id));
    let people = people(&world, "#room");
    assert_eq!(people.len(), 2);
    assert!(people.contains(&ben) && !people.contains(&ann));
}

#[test]
fn a_person_has_a_limited_number_of_invitations() {
    let names = ["#one", "#two", "#three"];
    let (mut world, owner, _) = world_with(&names, ["Ann", "Ben"]);
    limit(&mut world, |limits| limits.invites_per_principal = 2);
    world.run(owner, "INVITE Ann #one");
    world.tick += 1;
    world.run(owner, "INVITE Ann #two");
    let full = DomainError::LimitExceeded;
    assert_eq!(world.refusal(owner, "INVITE Ann #three"), full);
    world.run(owner, "INVITE Ann #two");
    world.run(owner, "INVITE Ben #three");

    // The first one has run out, even if the relay has not forgotten it yet.
    world.tick = TICK + LIFETIME;
    world.run(owner, "INVITE Ann #three");
}

#[test]
fn the_network_has_a_limited_number_of_invitations() {
    let (mut world, owner, _) = world_with(&["#one", "#two"], ["Ann", "Ben", "Cem"]);
    limit(&mut world, |limits| limits.invites_global = 2);
    world.run(owner, "INVITE Ann #one");
    world.run(owner, "INVITE Ben #two");
    let full = DomainError::LimitExceeded;
    assert_eq!(world.refusal(owner, "INVITE Cem #two"), full);
    world.run(owner, "INVITE Ben #two");

    world.tick = TICK + LIFETIME;
    forget(&mut world);
    world.run(owner, "INVITE Cem #two");
}
