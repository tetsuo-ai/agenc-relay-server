//! Roles: what each of them allows, and how they are given and taken.

use agenc_relay_domain::{CanonicalCommand, ChannelCommand, DomainError, HistoryPolicy, Role};
use agenc_relay_testkit::DomainTestIdentity;

use crate::stored_rows::Rows;
use crate::world::World;

const FORBIDDEN: Option<DomainError> = Some(DomainError::Forbidden);

/// The members of `#room`. Each has another role.
const MEMBERS: [(&str, Role); 6] = [
    ("Owner", Role::Owner),
    ("Admin", Role::Administrator),
    ("Operator", Role::Operator),
    ("Halfop", Role::HalfOperator),
    ("Voice", Role::Voice),
    ("Member", Role::Member),
];

/// A world with the channel `#room`, in which there is somebody with each role, and its owner.
fn room() -> (World, DomainTestIdentity) {
    let mut world = World::new();
    let owner = world.person("Owner");
    world.run(owner, "JOIN #room");
    for name in ["Admin", "Operator", "Halfop", "Voice", "Member"] {
        let member = world.person(name);
        world.run(member, "JOIN #room");
    }
    world.run(owner, "MODE #room +a Admin +o Operator +h Halfop +v Voice");
    (world, owner)
}

/// Checks that a command is allowed from this role on.
fn check_required(world: &mut World, command: &str, required: Role) {
    for (name, role) in MEMBERS {
        let refused = world.refused(world.named(name), command);
        let expected = if role < required { FORBIDDEN } else { None };
        assert_eq!(refused, expected, "{name}: {command}");
    }
}

#[test]
fn a_change_of_a_channel_needs_a_role_that_is_high_enough() {
    let (mut world, _) = room();
    world.guest("Outsider");
    for (required, modes) in [
        (
            Role::HalfOperator,
            &[
                "+t",
                "-t",
                "+b $n:spam",
                "-b $n:spam",
                "+e $n:spam",
                "-I $n:spam",
                "+v Member",
                "-v Voice",
                "+h Member",
                "-h Halfop",
            ][..],
        ),
        (
            Role::Operator,
            &[
                "+i",
                "-i",
                "+m",
                "-m",
                "+k",
                "-k",
                "+l 9",
                "-l",
                "+p",
                "-p",
                "-s",
                "+b $q:$n:spam",
                "-b $q:$n:spam",
                "+o Member",
                "-o Operator",
            ],
        ),
        (Role::Administrator, &["+a Member", "-a Admin"]),
        (Role::Owner, &["+s", "+q Member", "-q Owner"]),
    ] {
        for modes in modes {
            check_required(&mut world, &format!("MODE #room {modes}"), required);
        }
    }
    check_required(&mut world, "TOPIC #room :words", Role::HalfOperator);
    check_required(&mut world, "INVITE Outsider #room", Role::Operator);
}

#[test]
fn only_an_owner_decides_about_the_channel_itself() {
    let (mut world, owner) = room();
    let room = world.channel_id("#room");
    let check = |world: &mut World, setting| {
        for (name, role) in MEMBERS {
            let refused = world.refused(world.named(name), || CanonicalCommand::channel(setting));
            let expected = if role == Role::Owner { None } else { FORBIDDEN };
            assert_eq!(refused, expected, "{name}");
        }
    };
    check(&mut world, ChannelCommand::Register(room));
    world.register(owner, "#room");
    let history = ChannelCommand::History(room, HistoryPolicy::OneHour);
    check(&mut world, history);
    check(&mut world, ChannelCommand::Unregister(room));
}

#[test]
fn a_kick_takes_a_half_operator_and_a_higher_role_than_that_of_the_target() {
    let (mut world, _) = room();
    for (name, role) in MEMBERS {
        for (target, other) in MEMBERS {
            let command = format!("KICK #room {target}");
            let refused = world.refused(world.named(name), command.as_str());
            let is_allowed = role >= Role::HalfOperator && role > other;
            let expected = if is_allowed { None } else { FORBIDDEN };
            assert_eq!(refused, expected, "{name}: {command}");
        }
    }
}

#[test]
fn the_changes_of_one_line_follow_each_other() {
    for (changes, name, role) in [
        // A lower role takes nothing away.
        ("+o Member +v Member", "Member", Role::Operator),
        ("+v Admin", "Admin", Role::Administrator),
        // What is taken away leaves the next lower role.
        ("-v Voice", "Voice", Role::Member),
        ("+o Member -o Member", "Member", Role::HalfOperator),
        ("-o Operator -h Operator", "Operator", Role::Voice),
        ("-v Voice +v Voice", "Voice", Role::Voice),
    ] {
        for is_registered in [false, true] {
            let (mut world, owner) = room();
            if is_registered {
                world.register(owner, "#room");
            }
            world.run(owner, format!("MODE #room {changes}").as_str());
            let role = Some(role);
            assert_eq!(world.role("#room", world.named(name)), role, "{changes}");
        }
    }
}

#[test]
fn only_the_role_that_somebody_has_can_be_taken_away() {
    let (mut world, owner) = room();
    for modes in ["-v Operator", "-a Operator", "-v Member", "+m -o Admin"] {
        assert_eq!(
            world.refusal(owner, format!("MODE #room {modes}").as_str()),
            DomainError::RoleNotHeld,
            "{modes}"
        );
    }
}

#[test]
fn a_registered_channel_keeps_an_owner() {
    let (mut world, owner) = room();
    // In others the last owner can give the role up.
    assert_eq!(world.refused(owner, "MODE #room -q Owner"), None);

    world.register(owner, "#room");
    let error = world.refusal(owner, "MODE #room -q Owner");
    assert_eq!(error, DomainError::BadState);
    world.run(owner, "MODE #room -q Owner +q Member");
    let member = world.named("Member");
    assert_eq!(world.role("#room", owner), Some(Role::Administrator));
    assert_eq!(world.role("#room", member), Some(Role::Owner));

    // An owner who is not there counts as well.
    world.run(member, "MODE #room +q Owner");
    world.run(member, "PART #room");
    world.run(owner, "MODE #room -q Owner");
}

#[test]
fn a_role_in_a_registered_channel_belongs_to_the_account() {
    let mut world = World::new();
    let owner = world.person("Owner");
    let desk = world.person("Desk");
    let phone = world.another_session(desk, "Phone");
    let guest = world.guest("Guest");
    let everybody = [desk, phone, guest];
    let roles = |world: &World| everybody.map(|who| world.role("#room", who).unwrap());
    world.run(owner, "JOIN #room");
    for who in everybody {
        world.run(who, "JOIN #room");
    }
    world.run(owner, "MODE #room +o Desk +v Phone +v Guest");
    assert_eq!(roles(&world), [Role::Operator, Role::Voice, Role::Voice]);

    // All sessions of an account get its highest role, and those who are there see it.
    let room = world.channel_id("#room");
    let register = || CanonicalCommand::channel(ChannelCommand::Register(room));
    let plan = world.plan(owner, register);
    assert_eq!(plan.mode_changes().len(), 1);
    world.apply(plan);
    assert_eq!(roles(&world), [Role::Operator, Role::Operator, Role::Voice]);

    world.run(desk, "MODE #room -o Phone");
    let left = [Role::HalfOperator, Role::HalfOperator, Role::Voice];
    assert_eq!(roles(&world), left);
    for who in everybody {
        world.run(who, "PART #room");
        world.run(who, "JOIN #room");
    }
    let left = [Role::HalfOperator, Role::HalfOperator, Role::Member];
    assert_eq!(roles(&world), left);

    // Whoever is there keeps the role when the channel is no longer registered.
    world.run(owner, || {
        CanonicalCommand::channel(ChannelCommand::Unregister(room))
    });
    assert_eq!(roles(&world), left);
    world.run(phone, "PART #room");
    world.run(phone, "JOIN #room");
    assert_eq!(world.role("#room", phone), Some(Role::Member));
}

#[test]
fn a_role_change_names_the_nickname_that_is_not_in_the_channel() {
    let mut world = World::new();
    let owner = world.person("Owner");
    let member = world.guest("Member");
    world.guest("Elsewhere");
    world.run(owner, "JOIN #room");
    world.run(member, "JOIN #room");
    for nickname in ["Elsewhere", "Nobody"] {
        let command = format!("MODE #room +m +v Member +v {nickname}");
        assert_eq!(
            world.refused_targets(owner, command.as_str()),
            [(nickname.to_owned(), DomainError::NotFound)]
        );
    }
}

#[test]
fn a_registered_channel_has_a_role_for_65535_accounts() {
    let (mut world, owner) = room();
    world.register(owner, "#room");
    let mut rows = Rows::of(&world.state);
    rows.fill_with_voices(world.channel_id("#room"), 65_535);
    world.state = rows.restore(world.state.revision()).unwrap();
    for (modes, refused) in [
        ("+v Member", Some(DomainError::LimitExceeded)),
        ("+o Voice", None),
        ("+v Member -v Voice", None),
    ] {
        let command = format!("MODE #room {modes}");
        assert_eq!(world.refused(owner, command.as_str()), refused, "{modes}");
    }
}
