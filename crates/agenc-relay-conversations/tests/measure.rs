#![forbid(unsafe_code)]
#![allow(clippy::indexing_slicing, clippy::panic, clippy::unwrap_used)]

//! Sizes and times. The ignored tests print tables:
//!
//! ```text
//! cargo test --release -p agenc-relay-conversations --test measure -- \
//!     --ignored --nocapture --test-threads=1
//! ```

mod common;

use std::time::{Duration, Instant};

use agenc_relay_conversations::Encoded as _;
use agenc_relay_conversations::client::Edit;
use agenc_relay_conversations::limits::{MAX_ADDED_DEVICES, MAX_OBJECT_BYTES, MAX_TOPIC_BYTES};
use agenc_relay_conversations::policy::{Channel, JoinRule};
use agenc_relay_conversations::service::{Commit, Request};
use common::*;

/// A channel with one device of each participant. Only the first device has entered.
///
/// Either the first device adds the others, who never send anything: their parent nodes are empty,
/// and the first device has to encrypt to each of them. Or they join one after the other, which
/// fills all nodes.
fn group(rules: &Channel, filled: bool) -> (Relay, Vec<Phone>) {
    let rosters = Rosters::default();
    let mut phones: Vec<_> = rules
        .participants
        .iter()
        .map(|participant| Phone::new(participant.principal, &rosters))
        .collect();
    let (first, others) = phones.split_at_mut(1);
    let first = &mut first[0];
    let mut relay = first.create(&policy(rules.clone()), &rosters);
    if filled {
        for phone in others {
            phone.join(&mut relay).unwrap();
        }
    } else {
        for some in others.chunks(MAX_ADDED_DEVICES) {
            let add = some.iter().map(|phone| first.check(&relay, phone));
            let edit = Edit {
                add: add.collect(),
                ..Edit::default()
            };
            first.commit(&mut relay, edit);
        }
    }
    first.sync(&relay);
    (relay, phones)
}

fn people(count: u16) -> Channel {
    channel(&(0..count).map(person).collect::<Vec<_>>(), JoinRule::Open)
}

/// An edit that adds this many devices of one new person.
fn add(relay: &Relay, first: &Phone, count: usize) -> Edit {
    let checked =
        (0..count).map(|_| first.check(relay, &Phone::new(person(1_000), &relay.rosters)));
    Edit {
        add: checked.collect(),
        ..Edit::default()
    }
}

/// Lengths of the commit, the group information and the Welcome.
fn lengths(commit: &Commit) -> (usize, usize, usize) {
    (
        commit.commit.len(),
        commit.group_info.len(),
        commit.welcome.len(),
    )
}

/// The worst case for a commit: 240 devices that never sent anything, the longest policy, and an
/// account with 16 devices to add.
#[test]
fn one_account_always_fits() {
    let mut rules = people(240);
    rules.name = format!("#{}", "x".repeat(63));
    let (mut relay, mut phones) = group(&rules, false);
    rules.participants = people(255).participants;
    rules
        .participants
        .extend(channel(&[person(1_000)], JoinRule::Open).participants);
    rules.topic = "x".repeat(MAX_TOPIC_BYTES);
    rules.banned = (2_000..2_256).map(account).collect();
    let rules = policy(rules);
    assert_eq!(rules.encode().unwrap().len(), 17_139);

    let edit = Edit {
        policy: Some(rules),
        ..add(&relay, &phones[0], MAX_ADDED_DEVICES)
    };
    let commit = phones[0].prepare(edit).unwrap();
    let length = Request::from(commit.clone()).encode().unwrap().len();
    println!(
        "{:?}, in all {length} of {MAX_OBJECT_BYTES}",
        lengths(&commit)
    );
    let change = relay.commit(&phones[0].device, &commit).unwrap();
    assert_eq!(change.added.len(), 16);
    assert_eq!(relay.members.len(), 256);
    // What the relay hands out of a full group.
    println!("group {}", relay.group.encode().unwrap().len());
}

#[test]
#[ignore = "prints a table"]
fn sizes() {
    let (relay, mut phones) = group(&people(2), false);
    let package = phones[0].package().package.0.len();
    println!("key package {package}");
    for length in [1, 200, 16_384] {
        let message = phones[0].encrypt(&"x".repeat(length)).message.len();
        println!("message with a text of {length} bytes: {message}");
    }
    drop(relay);

    println!("each commit: commit, group information, Welcome");
    println!(
        "devices filled | tree | adds one device | fresh keys | a new device | one comes back"
    );
    for size in [2, 8, 32, 128, 255] {
        for filled in [false, true] {
            let (relay, mut phones) = group(&people(size), filled);
            let adding = add(&relay, &phones[0], 1);
            let adding = phones[0].prepare(adding).unwrap();
            relay.check(&phones[0].device, &adding).unwrap();
            phones[0].discard();
            let fresh = phones[0].prepare(Edit::default()).unwrap();
            relay.check(&phones[0].device, &fresh).unwrap();
            phones[0].discard();
            let join = |phone: &Phone| {
                let (_, commit) = phone.client().join(CONVERSATION, &relay.group, 0).unwrap();
                relay.check(&phone.device, &commit).unwrap();
                lengths(&commit)
            };
            println!(
                "{size:4} {filled:5} | {} | {:?} | {:?} | {:?} | {:?}",
                relay.group.ratchet_tree.len(),
                lengths(&adding),
                lengths(&fresh),
                join(&Phone::new(person(1), &relay.rosters)),
                join(&phones[1]),
            );
        }
    }
}

/// Nobody but its author can process a commit in a large group. All others join again, one after
/// the other.
#[test]
#[ignore = "prints a table and takes a while"]
fn everybody_joins_again() {
    println!("devices filled | commits: first last longest all | relay | clients");
    for (size, filled) in [
        (32, false),
        (32, true),
        (128, false),
        (128, true),
        (255, true),
    ] {
        let (mut relay, mut phones) = group(&people(size), filled);
        let after = phones[0].position;
        let (client, group) = phones[0].both();
        let bad = client
            .provider
            .cheat(
                |attack| &attack.garble_ciphertexts,
                || client.commit(group, Edit::default(), after, NOW),
            )
            .unwrap();
        relay.commit(&phones[0].device, &bad).unwrap();
        phones[0].sync(&relay);

        let mut lengths = Vec::new();
        let (mut at_relay, mut at_clients) = (Duration::ZERO, Duration::ZERO);
        for phone in &mut phones[1..] {
            let start = Instant::now();
            let (group, commit) = phone.client().join(CONVERSATION, &relay.group, 0).unwrap();
            at_clients += start.elapsed();
            let start = Instant::now();
            relay.commit(&phone.device, &commit).unwrap();
            at_relay += start.elapsed();
            phone.start(group, relay.head());
            lengths.push(commit.commit.len());
        }
        println!(
            "{size:4} {filled:5} | {} {} {} {} | {at_relay:.1?} | {at_clients:.1?}",
            lengths[0],
            lengths[lengths.len() - 1],
            lengths.iter().max().unwrap(),
            lengths.iter().sum::<usize>(),
        );

        // The one that caused it, the first and the last can talk again.
        let last = phones.len() - 1;
        let some = phones.iter_mut().enumerate();
        let some = some.filter(|(number, _)| [0, 1, last].contains(number));
        assert_talk(
            &mut relay,
            &mut some.map(|(_, phone)| phone).collect::<Vec<_>>(),
        );
    }
}

/// The median of several runs.
fn median(mut step: impl FnMut() -> Duration) -> Duration {
    let mut times: Vec<_> = (0..15).map(|_| step()).collect();
    times.sort_unstable();
    times[times.len() / 2]
}

fn time<T>(step: impl FnOnce() -> T) -> Duration {
    let start = Instant::now();
    step();
    start.elapsed()
}

/// The storage of the tests writes JSON and is slower than a database would be.
#[test]
#[ignore = "prints a table and takes a while"]
fn times() {
    println!("devices filled | the relay checks: adding, fresh keys, joining");
    println!("               | a client: prepares fresh keys, reads them, names their author,");
    println!("               | joins, sends, reads");
    for size in [2, 32, 128, 254] {
        for filled in [false, true] {
            let (mut relay, mut phones) = group(&people(size), filled);
            let sender = phones[0].device;
            let edit = add(&relay, &phones[0], 1);
            let adding = phones[0].prepare(edit).unwrap();
            let check_adding = median(|| time(|| relay.check(&sender, &adding).unwrap()));
            phones[0].discard();
            let prepare = median(|| {
                let took = time(|| phones[0].prepare(Edit::default()).unwrap());
                phones[0].discard();
                took
            });
            let fresh = phones[0].prepare(Edit::default()).unwrap();
            phones[0].discard();
            let check_fresh = median(|| time(|| relay.check(&sender, &fresh).unwrap()));

            let mut reader = Phone::new(person(1), &relay.rosters);
            let join = || {
                reader
                    .client()
                    .join(CONVERSATION, &relay.group, 0)
                    .unwrap()
                    .1
            };
            let joining = join();
            let join = median(|| time(join));
            let check_joining = median(|| time(|| relay.check(&reader.device, &joining).unwrap()));

            // The reader reads the same commit again and again.
            reader.join(&mut relay).unwrap();
            let rows = reader.kit.snapshot();
            phones[0].refresh(&mut relay);
            let author = median(|| time(|| reader.next_author(&relay).unwrap()));
            let read = median(|| {
                reader.kit.restore(rows.clone());
                reader.load();
                reader.position = relay.head() - 1;
                time(|| reader.sync(&relay))
            });
            let send = median(|| time(|| phones[0].encrypt("text")));
            let read_text = median(|| {
                phones[0].say(&mut relay, "text");
                time(|| reader.sync(&relay))
            });
            println!(
                "{size:4} {filled:5} | {check_adding:.1?}, {check_fresh:.1?}, {check_joining:.1?} \
                 | {prepare:.1?}, {read:.1?}, {author:.1?}, {join:.1?}, {send:.1?}, \
                 {read_text:.1?}"
            );
        }
    }
    let (relay, phones) = group(&people(1), false);
    let package = phones[0].package().package.0;
    let check = || relay.checker.key_package(&package, &phones[0].device, NOW);
    let check = median(|| time(|| check().unwrap()));
    println!("the relay checks a key package: {check:.1?}");
}
