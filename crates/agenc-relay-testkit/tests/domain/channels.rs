//! Joining and leaving, roles, topics and the settings of a channel.

use agenc_relay_domain::{
    CanonicalCommand, ChannelCommand, DomainError, DomainEvent, HistoryPolicy,
    MAX_CHANNELS_PER_SESSION, PersistencePolicy, Role, Visibility,
};
use agenc_relay_testkit::DomainTestIdentity;

use crate::commands::channel;
use crate::world::{World, reasons};

fn register(world: &World, name: &str) -> impl Fn() -> CanonicalCommand + use<> {
    let id = world.channel_id(name);
    move || CanonicalCommand::channel(ChannelCommand::Register(id))
}

fn history(
    world: &World,
    name: &str,
    policy: HistoryPolicy,
) -> impl Fn() -> CanonicalCommand + use<> {
    let id = world.channel_id(name);
    move || CanonicalCommand::channel(ChannelCommand::History(id, policy))
}

#[test]
fn a_channel_ends_with_its_last_member_and_its_name_makes_another_one() {
    let mut world = World::new();
    let owner = world.person("Owner");
    let member = world.guest("Member");
    let made = world.run(owner, "JOIN #room");
    let first = world.channel_id("#room");
    let joined = |who: DomainTestIdentity| DomainEvent::Joined(first, who.user_id);
    let events = [DomainEvent::ChannelCreated(first), joined(owner)];
    assert_eq!(made.events(), events);
    let entered = world.run(member, "JOIN #room");
    assert_eq!(entered.events(), [joined(member)]);
    assert_eq!(world.role("#room", owner), Some(Role::Owner));
    assert_eq!(world.role("#room", member), Some(Role::Member));

    let parted = |who: DomainTestIdentity| DomainEvent::Parted(first, who.user_id);
    let left = world.run(owner, "PART #room");
    assert_eq!(left.events(), [parted(owner)]);
    let ended = world.run(member, "PART #room");
    let events = [parted(member), DomainEvent::ChannelDestroyed(first)];
    assert_eq!(ended.events(), events);
    assert!(world.state.resolve_channel(&channel("#room")).is_none());
    assert!(world.state.channel(first).is_none());

    world.run(member, "JOIN #room");
    assert_ne!(world.channel_id("#room"), first);
    assert_eq!(world.role("#room", member), Some(Role::Owner));
}

#[test]
fn a_name_that_an_encrypted_channel_has_makes_no_other_channel() {
    let mut world = World::new();
    let owner = world.person("Owner");
    world.encrypted_channels.insert(channel("#secret"));
    for command in ["JOIN #secret", "JOIN #Secret", "JOIN #secret key"] {
        let error = world.refusal(owner, command);
        assert_eq!(error, DomainError::EncryptedChannel, "{command}");
    }
    assert!(world.state.resolve_channel(&channel("#secret")).is_none());

    // The other channels of the same line are joined.
    let plan = world.plan(owner, "JOIN #first,#secret,#last");
    assert_eq!(
        reasons(plan.failures()),
        [("#secret".to_owned(), DomainError::EncryptedChannel)]
    );
    world.apply(plan);
    for name in ["#first", "#last"] {
        assert_eq!(world.role(name, owner), Some(Role::Owner), "{name}");
    }
}

#[test]
fn a_channel_is_registered_once_and_given_up_once() {
    let mut world = World::new();
    let owner = world.person("Owner");
    world.run(owner, "JOIN #room");
    let room = world.channel_id("#room");
    let register = register(&world, "#room");
    let give_up = || CanonicalCommand::channel(ChannelCommand::Unregister(room));
    assert_eq!(world.refusal(owner, give_up), DomainError::BadState);
    let registered = world.run(owner, &register);
    let (settings, modes) = (
        DomainEvent::ChannelPolicyChanged(room),
        DomainEvent::ChannelModesChanged(room),
    );
    // All sessions of an account get its highest role, so roles can change.
    assert_eq!(registered.events(), [settings, modes]);
    assert_eq!(world.refusal(owner, &register), DomainError::BadState);
    let given_up = world.run(owner, give_up);
    assert_eq!(given_up.events(), [settings]);
    assert_eq!(world.refusal(owner, give_up), DomainError::BadState);
    world.run(owner, &register);
}

#[test]
fn a_registered_channel_stays_without_members() {
    let mut world = World::new();
    let owner = world.person("Owner");
    world.run(owner, "JOIN #room");
    let first = world.channel_id("#room");
    world.register(owner, "#room");

    let left = world.run(owner, "PART #room");
    assert_eq!(left.events(), [DomainEvent::Parted(first, owner.user_id)]);
    let room = world.channel("#room");
    assert_eq!(room.channel_id(), first);
    assert_eq!(room.persistence_policy(), PersistencePolicy::Registered);
    assert_eq!(room.member_count(), 0);

    world.run(owner, "JOIN #room");
    assert_eq!(world.role("#room", owner), Some(Role::Owner));
}

#[test]
fn only_the_account_that_made_a_channel_registers_it() {
    let mut world = World::new();
    let maker = world.person("Maker");
    let other = world.person("Other");
    for who in [maker, other] {
        world.run(who, "JOIN #room");
    }
    let command = register(&world, "#room");
    assert_eq!(world.refusal(other, &command), DomainError::Forbidden);
    world.run(maker, "MODE #room +q Other");
    assert_eq!(world.refusal(other, &command), DomainError::BadState);
    world.run(maker, &command);
}

#[test]
fn history_needs_a_registered_channel_in_the_list() {
    let mut world = World::new();
    let owner = world.person("Owner");
    world.run(owner, "JOIN #room");
    let on = history(&world, "#room", HistoryPolicy::OneHour);
    let off = history(&world, "#room", HistoryPolicy::Off);
    assert_eq!(world.refusal(owner, &on), DomainError::BadState);
    world.run(owner, &off);

    let command = register(&world, "#room");
    world.run(owner, command);
    world.run(owner, "MODE #room +p");
    assert_eq!(world.refusal(owner, &on), DomainError::BadState);
    world.run(owner, &off);
    world.run(owner, "MODE #room -p");
    world.run(owner, &on);
    let policy = world.channel("#room").history_policy();
    assert_eq!(policy, HistoryPolicy::OneHour);
    assert_eq!(world.refusal(owner, "MODE #room +p"), DomainError::BadState);
    world.run(owner, &off);
    world.run(owner, "MODE #room +p");
}

#[test]
fn a_topic_is_shown_to_everybody_who_may_see_the_channel() {
    let mut world = World::new();
    let owner = world.person("Owner");
    let member = world.guest("Member");
    let outsider = world.guest("Outsider");
    world.run(owner, "JOIN #room");
    world.run(member, "JOIN #room");
    assert_eq!(
        world.refusal(member, "TOPIC #room :mine"),
        DomainError::Forbidden
    );
    world.run(owner, "MODE #room -t");
    world.run(member, "TOPIC #room :Visible topic");

    let id = world.channel_id("#room");
    let seen = world.state.channel_seen_by(outsider.user_id, id).unwrap();
    assert_eq!(seen.topic().unwrap().text(), "Visible topic");
    world.run(owner, "MODE #room +s");
    assert!(world.state.channel_seen_by(member.user_id, id).is_some());
    assert!(world.state.channel_seen_by(outsider.user_id, id).is_none());
}

#[test]
fn a_kick_takes_out_those_who_are_there_and_names_the_others() {
    let mut world = World::new();
    let owner = world.person("Owner");
    let zulu = world.guest("Zulu");
    let alpha = world.guest("Alpha");
    for who in [owner, zulu, alpha] {
        world.run(who, "JOIN #room");
    }
    let plan = world.plan(owner, "KICK #room Zulu,Missing,Alpha,Owner");
    assert_eq!(
        reasons(plan.failures()),
        [
            ("Missing".to_owned(), DomainError::NotFound),
            ("Owner".to_owned(), DomainError::Forbidden),
        ]
    );
    world.apply(plan);
    assert_eq!(world.channel("#room").member_count(), 1);
}

#[test]
fn somebody_who_left_can_neither_leave_again_nor_be_kicked() {
    let mut world = World::new();
    let owner = world.person("Owner");
    let member = world.guest("Member");
    world.run(owner, "JOIN #room");
    world.run(member, "JOIN #room");
    world.run(member, "PART #room");
    assert_eq!(world.refusal(member, "PART #room"), DomainError::Forbidden);
    assert_eq!(
        world.refusal(owner, "KICK #room Member"),
        DomainError::NotFound
    );
}

#[test]
fn a_join_and_a_part_do_what_they_can_and_name_the_rest() {
    let mut world = World::new();
    let owner = world.person("Owner");
    let guest = world.guest("Guest");
    world.run(owner, "JOIN #secret");
    world.run(owner, "MODE #secret +s");
    let plan = world.plan(guest, "JOIN #new,#secret");
    assert_eq!(
        reasons(plan.failures()),
        [("#secret".to_owned(), DomainError::SecretUnavailable)]
    );
    world.apply(plan);
    let joined: Vec<_> = world.session(guest).joined_channels().collect();
    assert_eq!(joined, [world.channel_id("#new")]);

    let plan = world.plan(guest, "PART #new,#absent");
    assert_eq!(
        reasons(plan.failures()),
        [("#absent".to_owned(), DomainError::SecretUnavailable)]
    );
    world.apply(plan);
    assert_eq!(world.session(guest).joined_channels().count(), 0);
}

#[test]
fn leaving_every_channel_is_one_command() {
    let mut world = World::new();
    let guest = world.guest("Guest");
    world.run(guest, "JOIN #one,#two");
    world.run(guest, CanonicalCommand::part_all);
    assert_eq!(world.session(guest).joined_channels().count(), 0);
    assert_eq!(world.state.channel_count(), 0);
}

/// The person who wants to join gets the reasons one after the other, as each of them is removed.
#[test]
fn a_join_is_refused_for_the_first_of_the_documented_reasons() {
    let mut world = World::new();
    let owner = world.person("Owner");
    let person = world.person("Person");
    world.run(owner, "JOIN #room");
    world.run(owner, "MODE #room +s +b $n:person +i +k +l 1");
    world.limit(|limits| limits.channels_per_session = 1);
    world.run(person, "JOIN #other");
    world.key_verdict = Some(false);
    for (reason, who, remedy) in [
        (DomainError::TooManyChannels, person, "PART #other"),
        (DomainError::SecretUnavailable, owner, "MODE #room -s"),
        (DomainError::Banned, owner, "MODE #room -b $n:person"),
        (DomainError::InviteOnly, owner, "MODE #room -i"),
        (DomainError::WrongKey, owner, "MODE #room -k"),
        (DomainError::ChannelFull, owner, "MODE #room -l"),
    ] {
        assert_eq!(world.refusal(person, "JOIN #room key"), reason);
        world.run(who, remedy);
    }
    world.run(person, "JOIN #room key");
    world.limit(|_| ());
    let again = world.refusal(person, "JOIN #room");
    assert_eq!(again, DomainError::BadState);
}

#[test]
fn the_network_has_a_limited_number_of_channels() {
    let mut world = World::new();
    let guest = world.guest("Guest");
    world.limit(|limits| limits.channels = 2);
    let plan = world.plan(guest, "JOIN #one,#two,#three");
    let no_room = |name: &str| [(name.to_owned(), DomainError::LimitExceeded)];
    assert_eq!(reasons(plan.failures()), no_room("#two"));
    world.apply(plan);
    let other = world.guest("Other");
    let refused = world.refused_targets(other, "JOIN #two");
    assert_eq!(refused, no_room("#two"));
    world.run(other, "JOIN #one,#three");
}

#[test]
fn a_session_is_in_a_limited_number_of_channels() {
    let mut world = World::new();
    let guest = world.guest("Guest");
    for index in 0..MAX_CHANNELS_PER_SESSION {
        world.run(guest, format!("JOIN #room{index}").as_str());
    }
    assert_eq!(world.state.channel_count(), MAX_CHANNELS_PER_SESSION);
    assert_eq!(
        world.refusal(guest, "JOIN #one-more"),
        DomainError::TooManyChannels
    );
}

#[test]
fn a_member_limit_is_set_by_an_operator_and_keeps_the_next_one_out() {
    let mut world = World::new();
    let owner = world.person("Owner");
    let member = world.guest("Member");
    let third = world.guest("Third");
    world.run(owner, "JOIN #room");
    world.run(member, "JOIN #room");
    for role in ["v", "h"] {
        assert_eq!(
            world.refusal(member, "MODE #room +l 2"),
            DomainError::Forbidden
        );
        world.run(owner, format!("MODE #room +{role} Member").as_str());
    }
    assert_eq!(
        world.refusal(member, "MODE #room +l 2"),
        DomainError::Forbidden
    );
    world.run(owner, "MODE #room +o Member");
    world.run(member, "MODE #room +l 2");
    assert_eq!(world.refusal(third, "JOIN #room"), DomainError::ChannelFull);
    world.run(member, "MODE #room -l");
    world.run(third, "JOIN #room");
}

#[test]
fn a_mode_can_be_set_and_taken_back_in_one_command() {
    let mut world = World::new();
    let owner = world.person("Owner");
    world.run(owner, "JOIN #room");
    world.run(owner, "MODE #room +p -p +m");
    let room = world.channel("#room");
    assert_eq!(room.visibility(), Visibility::Listed);
    assert!(room.modes().moderated);
}
