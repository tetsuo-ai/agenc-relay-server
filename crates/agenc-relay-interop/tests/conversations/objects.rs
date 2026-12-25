//! What one client makes, the relay and the other client take.

use agenc_relay_conversations::check::Checker;
use agenc_relay_conversations::identity::ConversationId;
use agenc_relay_conversations::message::Comparison;
use agenc_relay_conversations::policy::{ConversationPolicy, Kind, Role};
use agenc_relay_conversations::service::{Claimed, Event, Package};
use agenc_relay_interop::Plan;
use agenc_relay_testkit::chats::{Heard, name_as, open_channel};
use mls_rs::MlsMessage;
use mls_rs::group::{LeafNode, LeafNodeSource};
use mls_rs::mls_rs_codec::{MlsDecode as _, byte_vec};

use crate::town::Library::{Second, Usual};
use crate::town::{LIBRARIES, Library, NETWORK, TestResult, Town};

/// A key package is valid so long, from an hour before it is made.
const LIFETIME: u64 = 84 * 24 * 60 * 60 * 1_000;
const HOUR: u64 = 60 * 60 * 1_000;

/// What a commit changes besides the keys of its author. It may do all of it at once.
#[derive(Clone, Copy, Debug)]
struct Change {
    /// It adds the device of the person with the number 4.
    adds: bool,
    /// It removes the device with the number 3.
    removes: bool,
    /// It names the person with the number 4 as a member.
    names: bool,
}

impl Change {
    /// Every kind of commit.
    fn all() -> impl Iterator<Item = Self> {
        (0..8).map(|kind| Self {
            adds: kind & 1 != 0,
            removes: kind & 2 != 0,
            names: kind & 4 != 0,
        })
    }

    /// Whether the author may leave out the path with new keys. The usual client does so.
    fn needs_no_path(self) -> bool {
        self.adds && !self.removes && !self.names
    }
}

/// An open channel of Ann with a second member of each library. The device with the number 3 is
/// Ann's too, so that she may remove it, and the person with the number 4 is not there yet.
fn a_channel(ann: Library, newcomer: Library) -> TestResult<(Town, ConversationId)> {
    let mut town = Town::with_devices(&[ann, Usual, Second])?;
    town.add_device(0, newcomer)?;
    town.add_person()?;
    town.add_person()?;
    town.add_device(4, newcomer)?;
    let channel = open_channel("#talk", &[town.principal(0)]);
    let id = town.create(0, &ConversationPolicy::channel(NETWORK, channel))?;
    for device in 1..4 {
        town.join(device, id)?;
    }
    Ok((town, id))
}

#[test]
fn every_kind_of_commit_is_taken_by_the_relay_and_by_both_libraries() -> TestResult {
    for ann in LIBRARIES {
        for newcomer in LIBRARIES {
            for change in Change::all() {
                let made = make_commit(ann, newcomer, change);
                made.map_err(|error| format!("{ann:?}, {newcomer:?}, {change:?}: {error}"))?;
            }
        }
    }
    Ok(())
}

fn make_commit(ann: Library, newcomer: Library, change: Change) -> TestResult {
    let (mut town, id) = a_channel(ann, newcomer)?;
    town.catch_up(0, id)?;
    let policy = town.party(0).policy(id).ok_or("no policy")?;
    let Kind::Channel(mut channel) = policy.kind else {
        return Err("not a channel".into());
    };
    name_as(&mut channel, town.principal(4), Role::Member);
    let claimed = town.claim(0, id, 4)?;
    let roster = town.roster(4)?;
    let mut plan = Plan::default();
    if change.adds {
        plan.add = claimed.iter().map(|package| (package, &roster)).collect();
    }
    if change.removes {
        plan.remove = vec![town.device(3)];
    }
    if change.names {
        plan.policy = Some(ConversationPolicy::channel(NETWORK, channel));
    }
    town.commit(0, id, &plan)?;

    let conversation = &town.relay.conversations[&id];
    let Some(Event::Commit(commit)) = conversation.log.last().map(|entry| &entry.event) else {
        return Err("the commit is not in the log".into());
    };
    let has_path = MlsMessage::from_bytes(commit)?
        .commit_path_leaf_node()
        .is_some();
    assert_eq!(has_path, ann == Second || !change.needs_no_path());
    town.talk(id)
}

#[test]
fn a_key_package_is_valid_for_84_days_from_an_hour_before_it_is_made() -> TestResult {
    let checker = Checker::new(NETWORK)?;
    for maker in LIBRARIES {
        let mut town = Town::with_devices(&[maker, Usual, Second])?;
        let made = town.relay.now;
        let package = town.party(0).packages(1, false, made)?.one_time.remove(0);
        let device = town.device(0);
        let first = made - HOUR;
        let last = first + LIFETIME;
        for (time, is_valid) in [
            (first - 1_000, false),
            (first, true),
            (last - 1_000, true),
            (last, false),
        ] {
            let taken = checker.key_package(&package.0, &device, time);
            assert_eq!(
                taken.is_ok(),
                is_valid,
                "{maker:?}, the relay, {}",
                time - made
            );
            if let Ok(until) = taken {
                assert_eq!(until, last / 1_000);
            }
            for adder in [1, 2] {
                let taken = adds(&mut town, adder, &package, time)?;
                assert_eq!(taken, is_valid, "{maker:?}, {adder}, {}", time - made);
            }
        }
    }
    Ok(())
}

/// Nobody checks this one.
#[test]
fn the_first_leaf_of_a_group_is_valid_as_long_as_a_key_package() -> TestResult {
    for creator in LIBRARIES {
        let mut town = Town::with_devices(&[creator, Usual])?;
        let made = town.relay.now;
        let talk = ConversationPolicy::direct(NETWORK, town.principal(0), town.principal(1));
        let (_, create) = town.party(0).create(&talk, made)?;
        let tree: Vec<u8> = byte_vec::mls_decode(&mut create.ratchet_tree.as_slice())?;
        // The first node is there, and it is a leaf.
        let mut leaf = tree.strip_prefix(&[1, 1]).ok_or("no leaf")?;
        let leaf = LeafNode::mls_decode(&mut leaf)?;
        let LeafNodeSource::KeyPackage(lifetime) = leaf.leaf_node_source else {
            return Err("the leaf has no lifetime".into());
        };
        let first = made - HOUR;
        assert_eq!(lifetime.not_before.seconds_since_epoch(), first / 1_000);
        let last = first + LIFETIME;
        assert_eq!(lifetime.not_after.seconds_since_epoch(), last / 1_000);
    }
    Ok(())
}

/// Whether a device can add the first one with its key package at a time.
fn adds(town: &mut Town, adder: usize, package: &Package, time: u64) -> TestResult<bool> {
    let (person, device) = (town.principal(adder), town.device(0));
    let talk = ConversationPolicy::direct(NETWORK, person, device.principal);
    let (id, _) = town.party(adder).create(&talk, time)?;
    let claimed = Claimed {
        device: device.id(),
        package: package.clone(),
    };
    let roster = town.roster(0)?;
    let plan = Plan {
        add: vec![(&claimed, &roster)],
        ..Plan::default()
    };
    Ok(town.party(adder).commit(id, &plan, time).is_ok())
}

/// The relay refuses a message whose ciphertext does not have a multiple of 256 bytes.
#[test]
fn a_message_of_any_length_is_padded_and_read() -> TestResult {
    let mut town = Town::with_devices(&[Usual, Second])?;
    let talk = ConversationPolicy::direct(NETWORK, town.principal(0), town.principal(1));
    let id = town.create(0, &talk)?;
    town.add(0, id, 1)?;
    let lengths = (1..=300).chain([8_191, 16_383, 16_384]);
    for (length, speaker) in lengths.zip([0, 1].into_iter().cycle()) {
        let text = "a".repeat(length);
        town.say(speaker, id, &text)?;
        let expected = Heard::Text(town.device(speaker), text, Comparison::Same);
        assert_eq!(town.catch_up(1 - speaker, id)?.last(), Some(&expected));
    }
    Ok(())
}

/// The device enters at the epoch of its Welcome and reads what came after it.
#[test]
fn a_welcome_can_be_used_when_the_group_has_gone_on() -> TestResult {
    for ann in LIBRARIES {
        for bob in LIBRARIES {
            let mut town = Town::with_devices(&[ann, bob])?;
            let talk = ConversationPolicy::direct(NETWORK, town.principal(0), town.principal(1));
            let id = town.create(0, &talk)?;
            town.add(0, id, 1)?;
            town.say(0, id, "Hello")?;
            town.commit(0, id, &Plan::default())?;
            town.say(0, id, "Bob?")?;
            let hello = Heard::Text(town.device(0), "Hello".to_owned(), Comparison::Same);
            let bob = Heard::Text(town.device(0), "Bob?".to_owned(), Comparison::Same);
            assert_eq!(town.catch_up(1, id)?, [hello, Heard::Changed, bob]);
            town.talk(id)?;
        }
    }
    Ok(())
}
