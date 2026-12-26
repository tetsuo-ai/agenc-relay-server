#![forbid(unsafe_code)]
#![allow(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::unwrap_used
)]

//! Long random lives of a channel in which members cheat in every way that the relay cannot see.
//! The devices follow one rule: whoever cannot process a commit that the rules allow joins again.
//! The channel always comes back.

mod common;

use agenc_relay_conversations::client::Edit;
use agenc_relay_conversations::identity::Device;
use agenc_relay_conversations::policy::JoinRule;
use agenc_relay_conversations::rules::SUITE;
use agenc_relay_conversations::service::Failure;
use common::kit::{Backend, Rows};
use common::*;
use openmls_traits::crypto::OpenMlsCrypto as _;

const PEOPLE: u16 = 6;

#[derive(Debug, Default)]
struct Count {
    commits: usize,
    attacks: usize,
    rejoins: usize,
    most_rounds: usize,
}

/// Everybody reads to the end. Whoever cannot joins again, which the others have to read in turn.
fn settle(relay: &mut Relay, phones: &mut [Phone], count: &mut Count) {
    let mut rounds = 0;
    loop {
        let mut quiet = true;
        for phone in phones.iter_mut() {
            if phone.catch_up(relay).is_err() {
                let author = relay.authors[&(phone.position + 1)];
                assert_eq!(phone.next_author(relay), Some(author));
                phone.join(relay).expect("the relay refuses the rejoin");
                count.rejoins += 1;
                quiet = false;
            }
        }
        rounds += 1;
        if quiet {
            break;
        }
        assert!(rounds < 5, "the group does not settle");
    }
    count.most_rounds = count.most_rounds.max(rounds);
}

/// Somebody removes the leaves that have to go. Then nobody misses the devices any more.
fn clean_up(relay: &mut Relay, phone: &mut Phone, count: &mut Count) {
    let has_to_go = |device: &Device| {
        !relay.rosters.certifies(device) || relay.left.contains(&device.principal.account)
    };
    let remove: Vec<Device> = phone.leaves().into_values().filter(has_to_go).collect();
    if !remove.is_empty() {
        phone.remove(relay, &remove);
        for device in remove {
            relay.rosters.unlink(&device);
        }
        count.commits += 1;
    }
}

fn life(seed: u64, steps: usize) -> Count {
    let mut dice = Dice(seed);
    let mut count = Count::default();
    let rosters = Rosters::default();
    let people: Vec<_> = (1..=PEOPLE).map(person).collect();
    let backend = |dice: &mut Dice| [Backend::Libcrux, Backend::Rust][dice.roll(2)];
    let mut phones: Vec<_> = people
        .iter()
        .map(|person| Phone::with(backend(&mut dice), *person, &rosters))
        .collect();
    let rules = policy(channel(&people, JoinRule::Open));
    let mut relay = phones[0].create(&rules, &rosters);
    let (first, others) = phones.split_at_mut(1);
    first[0].add(&mut relay, &mut others.iter_mut().collect::<Vec<_>>());

    for step in 0..steps {
        settle(&mut relay, &mut phones, &mut count);
        let who = dice.roll(phones.len());
        let somebody = people[dice.roll(people.len())];
        match dice.roll(13) {
            // Fresh keys.
            0 | 1 => {
                phones[who].refresh(&mut relay);
                count.commits += 1;
            }
            // A new device joins, or is added.
            2 if phones.len() < 14 => {
                let mut new = Phone::with(backend(&mut dice), somebody, &rosters);
                new.join(&mut relay).unwrap();
                phones.push(new);
                count.commits += 1;
            }
            3 if phones.len() < 14 => {
                let mut new = Phone::with(backend(&mut dice), somebody, &rosters);
                phones[who].add(&mut relay, &mut [&mut new]);
                phones.push(new);
                count.commits += 1;
            }
            // A device is unlinked.
            4 if phones.len() > 3 && who > 0 => {
                let gone = phones.remove(who);
                relay.unlink(&gone.device);
            }
            // A person leaves with all devices.
            5 if phones.len() > 3 => {
                let device = phones[who].device;
                let account = device.principal.account;
                if relay.leave(&device).is_ok() {
                    phones.retain(|phone| phone.device.principal.account != account);
                } else {
                    assert_eq!(relay.leave(&device), Err(Failure::Forbidden));
                    assert_eq!(device.principal, person(1), "only the admin has to stay");
                }
            }
            // Somebody removes the leaves that have to go.
            6 => clean_up(&mut relay, &mut phones[who], &mut count),
            // A device loses its state.
            7 => {
                phones[who].kit.restore(Rows::default());
                phones[who].join(&mut relay).unwrap();
                count.commits += 1;
            }
            // A commit that nobody else can process.
            8 | 9 => {
                let kind = dice.roll(3);
                let after = phones[who].position;
                let (client, group) = phones[who].both();
                let prepare = || client.commit(group, Edit::default(), after, NOW).unwrap();
                let commit = match kind {
                    0 => client.provider.cheat(|a| &a.garble_ciphertexts, prepare),
                    1 => client.provider.cheat(|a| &a.garble_tags, prepare),
                    _ => {
                        let mut commit = { prepare }();
                        // The membership tag stands at the end.
                        *commit.commit.last_mut().unwrap() ^= 1;
                        commit
                    }
                };
                relay
                    .commit(&phones[who].device, &commit)
                    .expect("the relay cannot see it");
                count.commits += 1;
                count.attacks += 1;
            }
            // A foreign external key: the next device that joins is honest, and nobody can follow
            // it.
            10 => {
                let mut commit = phones[who].prepare(Edit::default()).unwrap();
                let key = relay
                    .crypto
                    .derive_hpke_keypair(SUITE.hpke_config(), &[step as u8; 48])
                    .unwrap()
                    .public;
                commit.group_info = forge_group_info(
                    &commit.group_info,
                    &relay.tag_after(&commit.commit),
                    Forgery {
                        external_pub: Some(key),
                        ..Forgery::default()
                    },
                    &phones[who].signer,
                );
                relay
                    .commit(&phones[who].device, &commit)
                    .expect("the relay cannot see it");
                count.commits += 1;
                count.attacks += 1;
            }
            // A commit that loses against another one.
            11 => {
                let late = phones[who].prepare(Edit::default()).unwrap();
                let faster = (who + 1) % phones.len();
                phones[faster].refresh(&mut relay);
                assert!(matches!(
                    relay.commit(&phones[who].device, &late),
                    Err(Failure::Stale { .. })
                ));
                count.commits += 1;
            }
            _ => phones[who].say(&mut relay, "hello"),
        }
    }
    settle(&mut relay, &mut phones, &mut count);
    clean_up(&mut relay, &mut phones[0], &mut count);
    assert_talk(&mut relay, &mut phones.iter_mut().collect::<Vec<_>>());
    count
}

#[test]
fn a_channel_survives_every_attack_that_the_relay_cannot_see() {
    for count in in_parallel(0..3, |seed| life(seed, 80)) {
        println!("{count:?}");
    }
}

#[test]
#[ignore = "takes minutes"]
fn the_same_for_longer() {
    for count in in_parallel(100..112, |seed| life(seed, 300)) {
        println!("{count:?}");
    }
}
