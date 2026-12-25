//! What people do with their conversations. Everything is done once with each library, in a group
//! that has both.

use agenc_relay_conversations::identity::ConversationId;
use agenc_relay_conversations::message::Comparison;
use agenc_relay_conversations::policy::{
    ConversationPolicy, JoinRule, PostingRule, Role, Visibility,
};
use agenc_relay_conversations::service::{Event, Failure, Leave};
use agenc_relay_interop::Plan;
use agenc_relay_testkit::chats::{Heard, name_as, open_channel};

use crate::town::Library::{Second, Usual};
use crate::town::{LIBRARIES, NETWORK, TestResult, Town};

/// Four people in an open channel. Ann created it, the others came by themselves.
fn a_channel(town: &mut Town) -> TestResult<ConversationId> {
    let channel = open_channel("#talk", &[town.principal(0)]);
    let id = town.create(0, &ConversationPolicy::channel(NETWORK, channel))?;
    for device in 1..4 {
        town.join(device, id)?;
    }
    Ok(id)
}

/// Runs `scene` in a channel of four people with one device each, for whom the libraries take
/// turns. Every person has each of the libraries twice.
fn in_a_channel(scene: impl Fn(&mut Town, ConversationId) -> TestResult) -> TestResult {
    for libraries in [
        [Usual, Second, Usual, Second],
        [Second, Usual, Second, Usual],
        [Usual, Second, Second, Usual],
        [Second, Usual, Usual, Second],
    ] {
        let mut town = Town::with_devices(&libraries)?;
        let id = a_channel(&mut town)?;
        scene(&mut town, id).map_err(|error| format!("{libraries:?}: {error}"))?;
        town.talk(id)?;
    }
    Ok(())
}

#[test]
fn a_direct_conversation_works_with_every_pair_of_libraries() -> TestResult {
    for ann in LIBRARIES {
        for bob in LIBRARIES {
            let mut town = Town::with_devices(&[ann, bob])?;
            let talk = ConversationPolicy::direct(NETWORK, town.principal(0), town.principal(1));
            let id = town.create(0, &talk)?;
            town.add(0, id, 1)?;
            town.talk(id)?;
        }
    }
    Ok(())
}

#[test]
fn everybody_enters_an_open_channel() -> TestResult {
    in_a_channel(|town, id| {
        town.talk(id)?;
        for library in LIBRARIES {
            let person = town.add_person()?;
            let device = town.add_device(person, library)?;
            town.join(device, id)?;
            town.talk(id)?;
        }
        Ok(())
    })
}

#[test]
fn an_admin_adds_and_removes_people() -> TestResult {
    in_a_channel(|town, id| {
        let erin = town.add_person()?;
        for library in LIBRARIES {
            town.add_device(erin, library)?;
        }
        town.add(0, id, erin)?;
        town.talk(id)?;

        let banned = [town.principal(1).account, town.principal(erin).account];
        town.change(0, id, |channel| {
            channel.banned = banned.into();
            let participants = &mut channel.participants;
            participants.retain(|one| !banned.contains(&one.principal.account));
        })?;
        assert_eq!(town.members(id), [0, 2, 3]);
        town.talk(id)
    })
}

#[test]
fn whoever_is_removed_learns_of_it() -> TestResult {
    in_a_channel(|town, id| {
        let devices = [town.device(1), town.device(2)];
        for (number, device) in [1, 2].into_iter().zip(devices) {
            town.unlink(number)?;
            let account = town.principal(number).account;
            let heard = town.catch_up(0, id)?;
            assert_eq!(heard.last(), Some(&Heard::Directory(account)));
            let plan = Plan {
                remove: vec![device],
                ..Plan::default()
            };
            // The relay does not let the device read any more, but others may show it the log.
            let first = town.party(number).position(id) + 1;
            town.commit(0, id, &plan)?;
            let log = town.relay.conversations[&id].log.clone();
            let entries = log.iter().filter(|entry| entry.sequence >= first);
            let heard = entries.map(|entry| town.party(number).read(id, entry));
            let heard = heard.collect::<Result<Vec<_>, _>>()?;
            assert_eq!(heard.last(), Some(&Heard::Removed));
            assert!(!town.party(number).is_in(id));
        }
        Ok(())
    })
}

#[test]
fn a_person_adds_devices_and_removes_one() -> TestResult {
    in_a_channel(|town, id| {
        for person in [1, 2] {
            let tablet = town.add_device(person, Usual)?;
            let laptop = town.add_device(person, Second)?;
            town.add(person, id, person)?;
            town.talk(id)?;
            for device in [tablet, laptop] {
                let plan = Plan {
                    remove: vec![town.device(device)],
                    ..Plan::default()
                };
                town.commit(person, id, &plan)?;
                town.talk(id)?;
            }
        }
        Ok(())
    })
}

#[test]
fn everybody_renews_their_keys() -> TestResult {
    in_a_channel(|town, id| {
        for device in 0..4 {
            town.commit(device, id, &Plan::default())?;
            town.talk(id)?;
        }
        Ok(())
    })
}

#[test]
fn an_admin_changes_what_a_channel_is() -> TestResult {
    in_a_channel(|town, id| {
        let everybody: Vec<_> = (0..4).map(|person| town.principal(person)).collect();
        town.change(0, id, |channel| {
            channel.topic = "\u{4f60}\u{597d}".to_owned();
            channel.visibility = Visibility::Unlisted;
        })?;
        town.talk(id)?;
        town.change(0, id, |channel| {
            channel.join = JoinRule::Invited;
            for principal in &everybody {
                name_as(channel, *principal, Role::Admin);
            }
        })?;
        town.talk(id)?;
        // The others are admins now, too.
        for device in 1..4 {
            let topic = format!("the topic of {device}");
            town.change(device, id, |channel| channel.topic = topic)?;
            town.talk(id)?;
        }
        Ok(())
    })
}

#[test]
fn where_only_admins_write_nobody_shows_what_others_write() -> TestResult {
    in_a_channel(|town, id| {
        town.change(0, id, |channel| channel.posting = PostingRule::Admins)?;
        for device in 1..4 {
            town.catch_up(device, id)?;
        }
        for speaker in 0..4 {
            // The relay would not take it from most of them. It may not know whose message it is.
            let now = town.relay.now;
            let message = town.party(speaker).say(id, "Hello", now)?.message;
            town.relay.append(id, Event::Message(message), &[]);
            let device = town.device(speaker);
            for member in 0..4 {
                let expected = match speaker {
                    _ if member == speaker => Heard::Own,
                    0 => Heard::Text(device, "Hello".to_owned(), Comparison::Same),
                    _ => Heard::NotPermitted(device),
                };
                assert_eq!(town.catch_up(member, id)?, [expected]);
            }
        }
        Ok(())
    })
}

#[test]
fn a_device_that_lost_its_state_returns() -> TestResult {
    in_a_channel(|town, id| {
        for device in 0..4 {
            town.party(device).forget(id);
            town.join(device, id)?;
            town.talk(id)?;
        }
        Ok(())
    })
}

/// The device uses the private keys of the same package in every conversation.
#[test]
fn a_package_for_the_last_resort_can_be_used_again() -> TestResult {
    for ann in LIBRARIES {
        for bob in LIBRARIES {
            let mut town = Town::with_devices(&[ann, bob])?;
            town.publish(1, 0)?;
            let account = town.principal(1).account;
            let packages = &mut town.relay.accounts.get_mut(&account).ok_or("bob")?.packages;
            for package in packages.values_mut() {
                package.one_time.clear();
            }
            for name in ["#one", "#two", "#three"] {
                let channel = open_channel(name, &[town.principal(0)]);
                let id = town.create(0, &ConversationPolicy::channel(NETWORK, channel))?;
                town.add(0, id, 1)?;
                town.talk(id)?;
            }
        }
    }
    Ok(())
}

#[test]
fn a_member_reads_many_changes_late() -> TestResult {
    in_a_channel(|town, id| {
        for late in [2, 3] {
            town.commit(0, id, &Plan::default())?;
            town.say(0, id, "Is anybody there?")?;
            town.catch_up(1, id)?;
            town.add_device(1, Second)?;
            town.add(1, id, 1)?;
            town.say(1, id, "I am.")?;
            town.commit(1, id, &Plan::default())?;
            town.catch_up(0, id)?;
            town.change(0, id, |channel| channel.topic = format!("without {late}"))?;
            town.say(0, id, "Where is everybody else?")?;

            let heard = town.catch_up(late, id)?;
            let texts = heard.iter().filter_map(|heard| match heard {
                Heard::Text(_, text, Comparison::Same) => Some(text.as_str()),
                _ => None,
            });
            let expected = ["Is anybody there?", "I am.", "Where is everybody else?"];
            assert_eq!(texts.collect::<Vec<_>>(), expected);
            town.talk(id)?;
        }
        Ok(())
    })
}

/// Of two commits for the same epoch the relay takes the first one.
#[test]
fn who_comes_too_late_with_a_commit_makes_a_new_one() -> TestResult {
    in_a_channel(|town, id| {
        for (first, other) in [(1, 2), (2, 1), (3, 0), (0, 3)] {
            town.catch_up(first, id)?;
            town.catch_up(other, id)?;
            let now = town.relay.now;
            let late = town.party(other).commit(id, &Plan::default(), now)?;
            town.commit(first, id, &Plan::default())?;
            let answer = town.ask(other, &late)?;
            assert!(matches!(answer, Err(Failure::Stale { .. })), "{answer:?}");
            // The commit that waits is dropped with the first one that counts.
            assert_eq!(town.catch_up(other, id)?, [Heard::Changed]);
            town.commit(other, id, &Plan::default())?;
            town.talk(id)?;
        }
        Ok(())
    })
}

/// Not even who was in the group at that time. The relay refuses the message.
#[test]
fn nobody_reads_a_message_of_an_epoch_that_is_gone() -> TestResult {
    in_a_channel(|town, id| {
        town.talk(id)?;
        for speaker in 0..4 {
            let now = town.relay.now;
            let old = town.party(speaker).say(id, "Hello", now)?;
            town.commit((speaker + 1) % 4, id, &Plan::default())?;
            for member in 0..4 {
                town.catch_up(member, id)?;
            }
            let answer = town.ask(speaker, &old)?;
            assert!(matches!(answer, Err(Failure::Stale { .. })), "{answer:?}");

            town.relay.append(id, Event::Message(old.message), &[]);
            for member in 0..4 {
                let expected = if member == speaker {
                    Heard::Own
                } else {
                    Heard::Unreadable
                };
                assert_eq!(town.catch_up(member, id)?, [expected]);
            }
        }
        Ok(())
    })
}

/// Their keys are skipped, but only so many in a row.
#[test]
fn a_reader_skips_1000_messages_that_never_reached_the_log() -> TestResult {
    let mut town = Town::with_devices(&[Usual, Second, Usual, Second])?;
    let id = a_channel(&mut town)?;
    for speaker in [0, 1] {
        for (lost, is_heard) in [(1_000, true), (1_001, false)] {
            town.commit(speaker, id, &Plan::default())?;
            let now = town.relay.now;
            for _ in 0..lost {
                town.party(speaker).say(id, "lost", now)?;
            }
            let message = town.party(speaker).say(id, "Hello", now)?;
            town.ask(speaker, &message)??;
            for reader in 0..4 {
                let expected = match is_heard {
                    _ if reader == speaker => Heard::Own,
                    true => {
                        let hello = "Hello".to_owned();
                        Heard::Text(town.device(speaker), hello, Comparison::Same)
                    }
                    false => Heard::Unreadable,
                };
                let heard = town.catch_up(reader, id)?;
                assert_eq!(heard.last(), Some(&expected), "{reader}: {lost} lost");
            }
        }
    }
    // A new epoch has new keys.
    town.commit(0, id, &Plan::default())?;
    town.talk(id)
}

#[test]
fn who_leaves_is_removed_by_the_others() -> TestResult {
    in_a_channel(|town, id| {
        for (leaver, remover) in [(1, 2), (2, 3)] {
            town.ask(leaver, &Leave { conversation: id })??;
            let account = town.principal(leaver).account;
            let heard = town.catch_up(remover, id)?;
            assert_eq!(heard.last(), Some(&Heard::Left(account)));
            let plan = Plan {
                remove: vec![town.device(leaver)],
                ..Plan::default()
            };
            town.commit(remover, id, &plan)?;
            town.talk(id)?;
        }
        Ok(())
    })
}
