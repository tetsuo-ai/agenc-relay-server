//! Joining and leaving, roles, topics and the settings of a channel.

use agenc_relay_domain::{
    CanonicalCommand, ChannelCommand, DomainError, HistoryPolicy, MAX_CHANNELS_PER_SESSION,
    PersistencePolicy, ProjectionDecision, Role, Visibility,
};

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
    world.run(owner, "JOIN #room");
    world.run(member, "JOIN #room");
    assert_eq!(world.role("#room", owner), Some(Role::Owner));
    assert_eq!(world.role("#room", member), Some(Role::Member));
    let first = world.channel_id("#room");

    world.run(owner, "PART #room");
    world.run(member, "PART #room");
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
fn a_registered_channel_stays_without_members() {
    let mut world = World::new();
    let owner = world.person("Owner");
    world.run(owner, "JOIN #room");
    let first = world.channel_id("#room");
    let command = register(&world, "#room");
    world.run(owner, &command);
    assert_eq!(world.refusal(owner, &command), DomainError::BadState);

    world.run(owner, "PART #room");
    let room = world.channel("#room");
    assert_eq!(room.channel_id(), first);
    assert_eq!(room.persistence_policy(), PersistencePolicy::Registered);
    assert_eq!(room.member_count(), 0);

    world.run(owner, "JOIN #room");
    assert_eq!(world.role("#room", owner), Some(Role::Owner));
}

#[test]
fn a_role_of_an_account_holds_for_every_session_in_a_registered_channel() {
    let mut world = World::new();
    let owner = world.person("Owner");
    let desk = world.person("Desk");
    let phone = world.another_session(desk, "Phone");
    for who in [owner, desk, phone] {
        world.run(who, "JOIN #room");
    }
    let command = register(&world, "#room");
    world.run(owner, command);
    world.run(owner, "MODE #room +o Desk");
    assert_eq!(world.role("#room", phone), Some(Role::Operator));

    // Taking a role away leaves the next lower one.
    world.run(desk, "MODE #room -o Phone");
    assert_eq!(world.role("#room", desk), Some(Role::HalfOperator));
}

#[test]
fn history_needs_a_registered_channel_in_the_list() {
    let mut world = World::new();
    let owner = world.person("Owner");
    world.run(owner, "JOIN #room");
    let command = history(&world, "#room", HistoryPolicy::OneHour);
    assert_eq!(world.refusal(owner, command), DomainError::BadState);

    let command = register(&world, "#room");
    world.run(owner, command);
    for policy in [HistoryPolicy::OneHour, HistoryPolicy::Off] {
        let command = history(&world, "#room", policy);
        world.run(owner, command);
        assert_eq!(world.channel("#room").history_policy(), policy);
    }

    let command = history(&world, "#room", HistoryPolicy::OneHour);
    world.run(owner, command);
    assert_eq!(world.refusal(owner, "MODE #room +p"), DomainError::BadState);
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
    let view = world.state.project_channel(outsider.user_id, id).unwrap();
    let ProjectionDecision::Visible(view) = view else {
        panic!("a listed channel is hidden");
    };
    assert_eq!(view.name().presentation(), "#room");
    assert_eq!(view.visibility(), Visibility::Listed);
    assert_eq!(view.topic(), Some("Visible topic"));
    let members = view.members().iter();
    assert_eq!(
        members.map(|member| member.role()).collect::<Vec<_>>(),
        [Role::Owner, Role::Member]
    );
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
    let receipt = world.run(owner, "KICK #room Zulu,Missing,Alpha,Owner");
    assert_eq!(
        reasons(receipt.failures()),
        [
            ("Missing".to_owned(), DomainError::NotFound),
            ("Owner".to_owned(), DomainError::Forbidden),
        ]
    );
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
    let receipt = world.run(guest, "JOIN #new,#secret");
    assert_eq!(
        reasons(receipt.failures()),
        [("#secret".to_owned(), DomainError::SecretUnavailable)]
    );
    let joined: Vec<_> = world.session(guest).joined_channels().collect();
    assert_eq!(joined, [world.channel_id("#new")]);

    let receipt = world.run(guest, "PART #new,#absent");
    assert_eq!(
        reasons(receipt.failures()),
        [("#absent".to_owned(), DomainError::SecretUnavailable)]
    );
    assert_eq!(world.session(guest).joined_channels().count(), 0);
}

#[test]
fn leaving_every_channel_is_one_command() {
    let mut world = World::new();
    let guest = world.guest("Guest");
    world.run(guest, "JOIN #one,#two");
    world.run(guest, CanonicalCommand::part_all);
    assert_eq!(world.session(guest).joined_channels().count(), 0);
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
fn a_role_change_names_the_nickname_that_is_not_in_the_channel() {
    let mut world = World::new();
    let owner = world.person("Owner");
    world.guest("Elsewhere");
    world.run(owner, "JOIN #room");
    for nickname in ["Elsewhere", "Nobody"] {
        assert_eq!(
            world.refused_targets(owner, format!("MODE #room +m +v {nickname}").as_str()),
            [(nickname.to_owned(), DomainError::NotFound)]
        );
    }
    assert!(!world.channel("#room").modes().moderated);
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
