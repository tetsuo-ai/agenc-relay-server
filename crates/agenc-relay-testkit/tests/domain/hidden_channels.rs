//! A secret or unlisted channel does not betray that it exists.

use agenc_relay_domain::{DomainError, Role, Visibility};
use agenc_relay_testkit::{DomainTestIdentity, channel_id};

use crate::world::World;

/// The owner of the secret channel `#secret`, the unlisted channel `#unlisted` and the
/// ordinary channel `#open`, and an account and a guest that are in none of them.
struct Hidden {
    world: World,
    owner: DomainTestIdentity,
    visitor: DomainTestIdentity,
    guest: DomainTestIdentity,
}

const HIDDEN: [&str; 2] = ["#secret", "#unlisted"];

impl Hidden {
    fn new() -> Self {
        let mut world = World::new();
        let owner = world.person("Owner");
        world.run(owner, "JOIN #secret,#unlisted,#open");
        world.run(owner, "MODE #secret +s");
        world.run(owner, "MODE #unlisted +p");
        let visitor = world.person("Visitor");
        let guest = world.guest("Guest");
        Self {
            world,
            owner,
            visitor,
            guest,
        }
    }

    /// Checks that nobody from outside can join, or learn why not.
    fn check_unavailable(&mut self, name: &str) {
        for who in [self.visitor, self.guest] {
            assert_eq!(
                self.world.refusal(who, format!("JOIN {name}").as_str()),
                DomainError::SecretUnavailable
            );
        }
    }
}

#[test]
fn a_hidden_channel_is_not_counted() {
    let Hidden {
        mut world, owner, ..
    } = Hidden::new();
    assert_eq!(world.state.listed_channel_count(), 1);
    world.run(owner, "MODE #secret -s");
    assert_eq!(world.state.listed_channel_count(), 2);
    world.run(owner, "MODE #secret +p");
    world.run(owner, "MODE #secret +s");
    assert_eq!(world.state.listed_channel_count(), 1);
    world.run(owner, "PART #secret");
    assert_eq!(world.state.listed_channel_count(), 1);
    world.run(owner, "PART #open");
    assert_eq!(world.state.listed_channel_count(), 0);
    assert_eq!(world.state.channel_count(), 1);
}

#[test]
fn a_channel_is_hidden_in_one_way_at_a_time() {
    for (modes, visibility) in [
        ("+p", Visibility::Unlisted),
        ("+p +s", Visibility::Secret),
        ("+s +p", Visibility::Unlisted),
        // Only the mode that is on can be taken away.
        ("+s -p", Visibility::Secret),
        ("+p -s", Visibility::Unlisted),
        ("+s -s", Visibility::Listed),
        ("+p -p", Visibility::Listed),
    ] {
        let mut world = World::new();
        let owner = world.person("Owner");
        world.run(owner, "JOIN #room");
        for mode in modes.split(' ') {
            world.run(owner, format!("MODE #room {mode}").as_str());
        }
        assert_eq!(world.channel("#room").visibility(), visibility, "{modes}");
    }
}

#[test]
fn a_hidden_channel_admits_only_whom_it_expects() {
    let mut hidden = Hidden::new();
    for name in HIDDEN {
        hidden.check_unavailable(name);
    }
    let Hidden {
        world,
        owner,
        visitor,
        ..
    } = &mut hidden;
    world.run(*owner, "INVITE Visitor #secret");
    world.run(*visitor, "JOIN #secret");
    world.run(*owner, "MODE #unlisted +I $n:visitor");
    world.run(*visitor, "JOIN #unlisted");
    for name in HIDDEN {
        assert_eq!(world.role(name, *visitor), Some(Role::Member));
    }
}

#[test]
fn a_full_hidden_channel_is_full_only_for_those_who_know_it() {
    let mut hidden = Hidden::new();
    hidden.world.limit(|limits| limits.members_per_channel = 1);
    for name in HIDDEN {
        hidden.check_unavailable(name);
    }
    let Hidden {
        world,
        owner,
        visitor,
        ..
    } = &mut hidden;
    assert_eq!(
        world.refusal(*visitor, "JOIN #open"),
        DomainError::ChannelFull
    );
    world.run(*owner, "INVITE Visitor #secret");
    assert_eq!(
        world.refusal(*visitor, "JOIN #secret"),
        DomainError::ChannelFull
    );
    world.limit(|limits| limits.members_per_channel = 2);
    world.run(*visitor, "JOIN #secret");
}

#[test]
fn a_ban_or_an_invite_only_mode_does_not_betray_a_hidden_channel() {
    let mut hidden = Hidden::new();
    let owner = hidden.owner;
    hidden.world.run(owner, "MODE #secret +i");
    hidden.world.run(owner, "MODE #open +i");
    hidden.world.run(owner, "MODE #unlisted +b $n:visitor");
    for name in HIDDEN {
        hidden.check_unavailable(name);
    }
    let Hidden { world, visitor, .. } = &mut hidden;
    assert_eq!(
        world.refusal(*visitor, "JOIN #open"),
        DomainError::InviteOnly
    );

    // Somebody who is invited learns that a ban stands in the way.
    world.run(owner, "INVITE Visitor #unlisted");
    assert_eq!(
        world.refusal(*visitor, "JOIN #unlisted"),
        DomainError::Banned
    );
}

#[test]
fn the_right_key_opens_a_hidden_channel_and_a_wrong_one_is_told_nothing() {
    let mut hidden = Hidden::new();
    let Hidden {
        world,
        owner,
        visitor,
        ..
    } = &mut hidden;
    let unavailable = DomainError::SecretUnavailable;
    assert_eq!(world.refusal(*visitor, "JOIN #secret key"), unavailable);
    world.run(*owner, "MODE #secret +k");
    assert_eq!(world.refusal(*visitor, "JOIN #secret"), unavailable);
    world.key_verdict = Some(false);
    assert_eq!(world.refusal(*visitor, "JOIN #secret key"), unavailable);
    world.key_verdict = Some(true);
    world.run(*visitor, "JOIN #secret key");
}

#[test]
fn every_command_answers_for_a_secret_channel_as_for_an_absent_one() {
    let mut hidden = Hidden::new();
    let Hidden { world, guest, .. } = &mut hidden;
    for name in ["#secret", "#absent"] {
        for command in [
            format!("MODE {name} +m"),
            format!("TOPIC {name} :text"),
            format!("INVITE Owner {name}"),
            format!("KICK {name} Owner"),
            format!("PRIVMSG {name} :text"),
            format!("PART {name}"),
        ] {
            assert_eq!(
                world.refusal(*guest, command.as_str()),
                DomainError::SecretUnavailable,
                "{command}"
            );
        }
        // The answer to a question about several channels names the first hidden one.
        assert_eq!(
            world.refused_targets(*guest, format!("NAMES #open,{name}").as_str()),
            [(name.to_owned(), DomainError::SecretUnavailable)]
        );
    }
    assert_eq!(world.refusal(*guest, "PART #open"), DomainError::Forbidden);
}

#[test]
fn a_hidden_channel_that_an_operator_has_closed_stays_hidden() {
    let Hidden {
        mut world,
        owner,
        guest,
        ..
    } = Hidden::new();
    world.register(owner, "#secret");
    let secret = world.channel_id("#secret");
    world.state.admin_quarantine_channel(secret).unwrap();
    let message = "PRIVMSG #secret :text";
    assert_eq!(world.refusal(owner, message), DomainError::Forbidden);
    assert_eq!(
        world.refusal(guest, message),
        DomainError::SecretUnavailable
    );
}

#[test]
fn a_secret_channel_and_its_members_are_visible_only_from_inside() {
    let mut world = World::new();
    let owner = world.person("Owner");
    let member = world.guest("Member");
    let outsider = world.guest("Outsider");
    world.run(owner, "JOIN #secret");
    world.run(member, "JOIN #secret");
    world.run(owner, "MODE #secret +s");
    let secret = world.channel_id("#secret");

    let state = &world.state;
    for channel in [secret, channel_id(99)] {
        assert!(state.channel_seen_by(outsider.user_id, channel).is_none());
    }
    assert!(state.select_channel_list(&[]).is_empty());
    let seen = state.channel_seen_by(member.user_id, secret).unwrap();
    assert_eq!(seen.member_count(), 2);
    let sees_owner = |who: DomainTestIdentity| {
        let seen = state.project_session(who.user_id, owner.user_id);
        seen.is_some()
    };
    assert_eq!([member, outsider].map(sees_owner), [true, false]);
}

#[test]
fn a_guest_cannot_be_invited_where_no_guest_can_join() {
    let mut hidden = Hidden::new();
    let Hidden { world, owner, .. } = &mut hidden;
    for name in HIDDEN {
        assert_eq!(
            world.refused_targets(*owner, format!("INVITE Guest {name}").as_str()),
            [("Guest".to_owned(), DomainError::RegistrationRequired)]
        );
        world.run(*owner, format!("INVITE Visitor {name}").as_str());
    }
    world.run(*owner, "INVITE Guest #open");
}
