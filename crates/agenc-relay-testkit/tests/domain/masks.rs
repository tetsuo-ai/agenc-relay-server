//! Bans, mutes and exceptions.

use agenc_relay_domain::{DomainError, MAX_MASK_ENTRIES_PER_LIST, MaskList};
use agenc_relay_types::TypedMask;

use crate::world::{NOW, World};

#[test]
fn a_ban_is_lifted_by_an_exception_that_names_somebody_as_exactly() {
    let mut world = World::new();
    let owner = world.person("Owner");
    let guest = world.guest("Guest");
    let exact = format!("$u:{}", guest.user_id.to_base64url());
    world.run(owner, "JOIN #room");
    world.run(owner, format!("MODE #room +b {exact}").as_str());
    assert_eq!(world.refusal(guest, "JOIN #room"), DomainError::Banned);
    world.run(owner, "MODE #room +e $n:guest");
    assert_eq!(world.refusal(guest, "JOIN #room"), DomainError::Banned);
    world.run(owner, format!("MODE #room +e {exact}").as_str());
    world.run(guest, "JOIN #room");
}

#[test]
fn an_invite_exception_replaces_the_invitation() {
    let mut world = World::new();
    let owner = world.person("Owner");
    let guest = world.guest("Guest");
    world.run(owner, "JOIN #room");
    world.run(owner, "MODE #room +i +I $n:guest");
    world.run(guest, "JOIN #room");
}

#[test]
fn a_mute_stops_messages_topics_and_invitations_of_an_operator() {
    let mut world = World::new();
    let owner = world.person("Owner");
    let operator = world.person("Operator");
    world.guest("Outsider");
    world.run(owner, "JOIN #room");
    world.run(operator, "JOIN #room");
    world.run(owner, "MODE #room +o Operator");
    let mute = format!("$q:$a:{}", operator.account_id.unwrap().to_text());
    world.run(owner, format!("MODE #room +b {mute}").as_str());
    for command in [
        "PRIVMSG #room :hello",
        "TOPIC #room :hello",
        "INVITE Outsider #room",
    ] {
        assert_eq!(world.refusal(operator, command), DomainError::Forbidden);
    }

    world.run(owner, format!("MODE #room -b {mute}").as_str());
    world.run(operator, "INVITE Outsider #room");
}

#[test]
fn an_outsider_learns_nothing_about_the_masks_of_a_hidden_channel() {
    let mut world = World::new();
    let owner = world.person("Owner");
    let outsider = world.guest("Outsider");
    world.run(owner, "JOIN #hidden");
    world.run(owner, "MODE #hidden +s +b $n:listed");
    for name in ["#hidden", "#absent"] {
        for mask in ["$n:listed", "$n:missing"] {
            assert_eq!(
                world.refusal(outsider, format!("MODE {name} -b {mask}").as_str()),
                DomainError::SecretUnavailable
            );
        }
    }
}

#[test]
fn only_an_operator_learns_whether_a_mute_is_in_the_list() {
    let mut world = World::new();
    let owner = world.person("Owner");
    let half = world.guest("Half");
    world.run(owner, "JOIN #room");
    world.run(half, "JOIN #room");
    world.run(owner, "MODE #room +h Half +b $q:$n:listed");
    for mask in ["$q:$n:listed", "$q:$n:missing"] {
        assert_eq!(
            world.refusal(half, format!("MODE #room -b {mask}").as_str()),
            DomainError::Forbidden
        );
    }
    world.run(owner, "MODE #room -b $q:$n:listed");
    assert!(world.channel("#room").mask_list(MaskList::Ban).is_empty());
}

#[test]
fn one_command_adds_and_removes_masks_in_its_order() {
    let mut world = World::new();
    let owner = world.person("Owner");
    world.run(owner, "JOIN #room");
    world.run(owner, "MODE #room +b $n:one -b $n:one");
    assert!(world.channel("#room").mask_list(MaskList::Ban).is_empty());

    world.run(owner, "MODE #room +e $n:one +b $n:two +b $n:one -b $n:one");
    for (list, mask) in [(MaskList::Ban, "$n:two"), (MaskList::Exception, "$n:one")] {
        let [entry] = world.channel("#room").mask_list(list) else {
            panic!("one mask was left in each list");
        };
        assert!(*entry.mask() == TypedMask::parse(mask).unwrap());
    }
}

#[test]
fn an_entry_that_is_there_or_not_there_does_not_stop_the_other_changes() {
    let mut world = World::new();
    let owner = world.person("Owner");
    world.run(owner, "JOIN #room");
    world.run(owner, "MODE #room +b $n:one");
    let first = world.channel("#room").mask_list(MaskList::Ban)[0].entry_id();

    world.run(owner, "MODE #room +b $n:ONE -b $n:missing -e $n:one +m");
    let channel = world.channel("#room");
    assert!(channel.modes().moderated);
    let [entry] = channel.mask_list(MaskList::Ban) else {
        panic!("the mask is in the list once");
    };
    assert_eq!(entry.entry_id(), first, "the entry is not replaced");

    world.run(owner, "MODE #room +b $n:two +b $n:two");
    assert_eq!(world.channel("#room").mask_list(MaskList::Ban).len(), 2);
}

#[test]
fn an_entry_names_who_made_it_and_when() {
    let mut world = World::new();
    let owner = world.person("Owner");
    let operator = world.person("Operator");
    world.run(owner, "JOIN #room");
    world.run(operator, "JOIN #room");
    world.run(owner, "MODE #room +o Operator +b $n:first");
    world.run(operator, "MODE #room +b $n:second +b $n:first");
    let channel = world.state.durable_channel(world.channel_id("#room"));
    let entries: Vec<_> = channel
        .unwrap()
        .bans
        .into_iter()
        .map(|entry| (entry.mask, entry.setter, entry.created_at))
        .collect();
    let [owner, operator] = [owner, operator].map(|who| world.session(who).principal());
    let first = ("$n:first".to_owned(), owner, NOW);
    let second = ("$n:second".to_owned(), operator, NOW);
    assert!(entries == [first, second]);
}

#[test]
fn a_list_that_is_full_takes_only_entries_for_which_there_is_room() {
    let mut world = World::new();
    let owner = world.person("Owner");
    world.run(owner, "JOIN #room");
    for list in ["b", "e", "I"] {
        for number in 0..MAX_MASK_ENTRIES_PER_LIST {
            world.run(
                owner,
                format!("MODE #room +{list} $n:guest{number}").as_str(),
            );
        }
        let full = Some(DomainError::LimitExceeded);
        for (changes, refused) in [
            ("+LIST $n:guest7", None),
            ("+LIST $n:another", full),
            ("-LIST $n:missing +LIST $n:another", full),
            ("+LIST $n:another -LIST $n:guest7", None),
        ] {
            let command = format!("MODE #room {}", changes.replace("LIST", list));
            assert_eq!(world.refused(owner, command.as_str()), refused, "{command}");
        }
    }
}
