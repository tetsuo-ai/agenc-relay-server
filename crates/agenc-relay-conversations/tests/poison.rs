#![forbid(unsafe_code)]
#![allow(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::unwrap_used
)]

//! Commits, Welcomes, keys and messages that the relay cannot see through, and how a group gets
//! over them.

mod common;

use std::sync::atomic::AtomicBool;

use agenc_relay_conversations::check::Refusal;
use agenc_relay_conversations::client::{Edit, Error};
use agenc_relay_conversations::identity::Principal;
use agenc_relay_conversations::policy::JoinRule;
use agenc_relay_conversations::rules::SUITE;
use agenc_relay_conversations::service::{Claimed, Commit, Event, Package};
use common::kit::{Attack, Backend, break_key};
use common::*;
use openmls::prelude::{LeafNodeLifetimePolicy, MlsMessageIn, RatchetTreeIn};
use openmls_traits::crypto::OpenMlsCrypto as _;
use tls_codec::{Deserialize as _, Serialize, VLBytes};

fn people() -> [Principal; 5] {
    [1, 2, 3, 4, 5].map(person)
}

/// A channel of five people with one device each. The first one is the admin.
fn five() -> (Rosters, Relay, Vec<Phone>) {
    let rosters = Rosters::default();
    let mut phones: Vec<Phone> = people()
        .into_iter()
        .enumerate()
        .map(|(number, principal)| {
            let backend = if number % 2 == 0 {
                Backend::Libcrux
            } else {
                Backend::Rust
            };
            Phone::with(backend, principal, &rosters)
        })
        .collect();
    let rules = policy(channel(&people(), JoinRule::Invited));
    let (first, others) = phones.split_first_mut().unwrap();
    let mut relay = first.create(&rules, &rosters);
    let mut others: Vec<&mut Phone> = others.iter_mut().collect();
    first.add(&mut relay, &mut others);
    talk(&mut relay, &mut phones);
    (rosters, relay, phones)
}

fn talk(relay: &mut Relay, phones: &mut [Phone]) {
    let mut phones: Vec<&mut Phone> = phones.iter_mut().collect();
    assert_talk(relay, &mut phones);
}

/// The commit with fresh keys that a phone makes while it cheats.
fn poisoned(phone: &mut Phone, attack: fn(&Attack) -> &AtomicBool) -> Commit {
    let after = phone.position;
    let (client, group) = phone.both();
    client
        .provider
        .cheat(attack, || client.commit(group, Edit::default(), after, NOW))
        .unwrap()
}

/// Section 10.1: a device that cannot process a commit gives up its state and joins again.
fn heal(relay: &mut Relay, phones: &mut [Phone]) {
    for phone in phones {
        if phone.catch_up(relay).is_err() {
            phone.join(relay).expect("the relay refuses the rejoin");
        }
    }
}

/// The relay refuses the commit because of a key, not because of a rule.
#[track_caller]
fn unusable_key(relay: &Relay, author: &Phone, commit: &Commit) {
    let refusal = relay.check(&author.device, commit).unwrap_err();
    assert!(matches!(refusal, Refusal::Invalid(_)));
    assert_eq!(refusal.to_string(), "a public key is unusable");
}

#[test]
fn a_poisoned_commit_passes_the_relay_and_no_client() {
    type Cheat<'a> = &'a dyn Fn(&mut Phone) -> Commit;
    let attacks: [(&str, Cheat<'_>); 3] = [
        ("path secrets", &|phone| {
            poisoned(phone, |attack| &attack.garble_ciphertexts)
        }),
        ("confirmation tag", &|phone| {
            poisoned(phone, |attack| &attack.garble_tags)
        }),
        ("membership tag", &|phone| {
            let mut commit = phone.prepare(Edit::default()).unwrap();
            // The tag stands at the end of a public message.
            *commit.commit.last_mut().unwrap() ^= 1;
            commit
        }),
    ];
    for (name, attack) in attacks {
        let (_, mut relay, mut phones) = five();
        // A message of the old epoch that reaches phone 2 last.
        let early = phones[3].encrypt("before").message;
        let commit = attack(&mut phones[1]);
        let author = phones[1].device;
        relay
            .commit(&author, &commit)
            .expect("the relay cannot see it");

        for (number, phone) in phones.iter_mut().enumerate().filter(|(n, _)| *n != 1) {
            let before = (phone.epoch(), phone.kit.snapshot());
            match phone.catch_up(&relay) {
                Err(Error::Mls(error)) => println!("{name}, phone {number}: {error}"),
                other => panic!("{other:?}"),
            }
            assert!((phone.epoch(), phone.kit.snapshot()) == before);
            assert_eq!(phone.author(&commit.commit), Some(author), "{name}");
        }
        // The old epoch still works, and the members are still known.
        let read = phones[2].read(&Event::Message(early)).unwrap();
        assert!(matches!(read, Read::Text(_, text, _) if text == "before"));
        assert_eq!(phones[2].leaves().len(), 5);

        // Everybody else joins again. After that the group works for all.
        heal(&mut relay, &mut phones);
        talk(&mut relay, &mut phones);

        // The admin removes the author without a new conversation.
        let mut rules = channel(&people(), JoinRule::Invited);
        rules
            .participants
            .retain(|p| p.principal != author.principal);
        phones[0].set_policy(&mut relay, &policy(rules));
        phones.remove(1);
        talk(&mut relay, &mut phones);
    }
}

/// Nobody is blamed for a commit that he has not signed, or that belongs somewhere else.
#[test]
fn an_author_is_named_only_with_proof() {
    let (_, mut relay, mut phones) = five();
    let commit = phones[1].prepare(Edit::default()).unwrap().commit;
    let author = phones[1].device;
    assert_eq!(phones[2].author(&commit), Some(author));

    // Somebody changes the leaf of the sender, a key or the signature.
    const LEAF: usize = 4 + 33 + 8 + 4;
    for changed in [LEAF, commit.len() / 2, commit.len() - 1_000] {
        let mut commit = commit.clone();
        commit[changed] ^= 1;
        assert_eq!(phones[2].author(&commit), None, "byte {changed}");
    }
    assert_eq!(phones[2].author(&commit[1..]), None);
    assert_eq!(phones[2].author(&[]), None);

    // Another commit was faster.
    phones[3].refresh(&mut relay);
    phones[2].sync(&relay);
    assert_eq!(phones[2].author(&commit), None);
}

/// Only one member cannot read the commit. For all others nothing is wrong.
#[test]
fn a_commit_can_be_poisoned_for_one_device_only() {
    let (_, mut relay, mut phones) = five();
    // All parent nodes are empty, so the path is encrypted to every leaf.
    let victim = phones[2].group().own_leaf_index();
    let tree = RatchetTreeIn::tls_deserialize_exact(&relay.group.ratchet_tree).unwrap();
    let leaves: Vec<_> = tree.leaves().collect();
    let key = first_vector(leaves[victim.usize()].encryption_key());
    *phones[1].kit.crypto.attack.victim.lock().unwrap() = Some(key);
    phones[1].refresh(&mut relay);

    for number in [0, 3, 4] {
        phones[number].sync(&relay);
    }
    let error = phones[2].catch_up(&relay).unwrap_err();
    println!("the victim: {error}");
    phones[2].join(&mut relay).unwrap();
    talk(&mut relay, &mut phones);
}

/// The first `opaque<V>` of an encoded value: the key of a node.
fn first_vector(value: &impl Serialize) -> Vec<u8> {
    let bytes = value.tls_serialize_detached().unwrap();
    VLBytes::tls_deserialize(&mut bytes.as_slice())
        .unwrap()
        .into()
}

/// Every member knows the ratchets of all others, so it can encrypt garbage as the next message of
/// somebody else. OpenMLS moves the ratchet only after the signature is verified, so the honest
/// message with the same key stays readable.
#[test]
fn a_forged_message_costs_nobody_an_honest_one() {
    let (rosters, mut relay, mut phones) = five();
    let stranger = Phone::new(person(9), &rosters);
    // The state of phone 3 stands for what every member can compute.
    let rows = phones[3].kit.snapshot();
    let forged = {
        let (client, group) = phones[3].both();
        group
            .create_message(client.provider, &stranger.signer, b"garbage")
            .unwrap()
            .tls_serialize_detached()
            .unwrap()
    };
    phones[3].kit.restore(rows);
    phones[3].load();

    for number in [0, 1, 2, 4] {
        let rows = phones[number].kit.snapshot();
        let (client, group) = phones[number].both();
        let error = client.read_message(group, &forged).unwrap_err();
        assert_eq!(error.to_string(), "Verifying the signature failed.");
        assert!(phones[number].kit.snapshot() == rows);
    }
    // The next honest message uses the same key.
    talk(&mut relay, &mut phones);
}

/// A message with the leaf of a device that the device has not sent. Nobody can say whether another
/// member forged it or whether the database is an old copy.
#[test]
fn an_unknown_message_of_the_own_leaf() {
    let (_, mut relay, mut phones) = five();
    // An old copy of the database of phone 1 comes back.
    phones[1].sync(&relay);
    let (rows, sent, position) = (
        phones[1].kit.snapshot(),
        phones[1].sent.clone(),
        phones[1].position,
    );
    phones[1].say(&mut relay, "before the crash");
    phones[1].kit.restore(rows);
    phones[1].load();
    (phones[1].sent, phones[1].position) = (sent, position);
    let read = phones[1].sync(&relay);
    assert!(matches!(
        read[..],
        [Read::Other(agenc_relay_conversations::client::Message::Own)]
    ));
    // The device joins again, and nobody else has noticed anything.
    phones[1].join(&mut relay).unwrap();
    assert_eq!(phones[0].hear(&relay), ["before the crash"]);
    talk(&mut relay, &mut phones);
}

/// The other end of a Welcome gets garbage. The external commit helps.
#[test]
fn a_poisoned_welcome() {
    let (rosters, mut relay, mut phones) = five();
    let mut laptop = Phone::new(person(3), &rosters);
    let add = vec![phones[1].check(&relay, &laptop)];
    let commit = {
        let after = phones[1].position;
        let (client, group) = phones[1].both();
        let edit = Edit {
            add,
            ..Edit::default()
        };
        client
            .provider
            .cheat(
                |attack| &attack.garble_ciphertexts,
                || client.commit(group, edit, after, NOW),
            )
            .unwrap()
    };
    relay.commit(&phones[1].device, &commit).unwrap();
    // The commit has no path, so the members do not notice anything.
    talk(&mut relay, &mut phones);

    let (_, welcome) = relay.members[&laptop.device].welcome.clone().unwrap();
    let error = laptop.client().enter(CONVERSATION, &welcome, &[], 0);
    assert!(matches!(error, Err(Error::Mls(_))));
    let change = laptop.join(&mut relay).unwrap();
    assert_eq!(change.removed, [laptop.device]);
    phones.push(laptop);
    talk(&mut relay, &mut phones);
}

/// The external key in the group information is a good key of somebody else. The next device that
/// joins is honest, and nobody can follow its commit.
#[test]
fn a_poisoned_external_key_hurts_an_innocent_device() {
    let (rosters, mut relay, mut phones) = five();
    let mut commit = phones[1].prepare(Edit::default()).unwrap();
    commit.group_info = forge_group_info(
        &commit.group_info,
        &relay.tag_after(&commit.commit),
        Forgery {
            external_pub: Some(foreign_key(&relay)),
            ..Forgery::default()
        },
        &phones[1].signer,
    );
    relay
        .commit(&phones[1].device, &commit)
        .expect("the relay cannot see it");
    talk(&mut relay, &mut phones);

    // A new device of the third person joins by the book.
    let mut laptop = Phone::new(person(3), &rosters);
    let change = laptop.join(&mut relay).expect("the relay cannot see it");
    assert_eq!(change.committer, laptop.device);
    let position = relay.head();
    laptop.say(&mut relay, "hello?");
    for phone in &mut phones {
        let error = phone.catch_up(&relay).unwrap_err();
        println!("a member: {error}");
        assert_eq!(phone.position, position - 1);
        assert_eq!(phone.next_author(&relay), Some(laptop.device));
    }

    // Its group information is good, so everybody can join again.
    heal(&mut relay, &mut phones);
    phones.push(laptop);
    talk(&mut relay, &mut phones);
}

/// A good public key that has nothing to do with the group.
fn foreign_key(relay: &Relay) -> Vec<u8> {
    relay
        .crypto
        .derive_hpke_keypair(SUITE.hpke_config(), &[3; 48])
        .unwrap()
        .public
}

/// Public keys that ML-KEM does not allow. OpenMLS stores them, and from then on nobody can encrypt
/// a path: no member commits and no device joins.
#[test]
fn a_poisoned_public_key_would_end_the_group() {
    let (rosters, mut relay, mut phones) = five();
    let mut commit = poisoned(&mut phones[1], |attack| &attack.garble_keys);
    // The author uploads a group information with a good external key.
    commit.group_info = forge_group_info(
        &commit.group_info,
        &relay.tag_after(&commit.commit),
        Forgery {
            external_pub: Some(foreign_key(&relay)),
            ..Forgery::default()
        },
        &phones[1].signer,
    );
    unusable_key(&relay, &phones[1], &commit);

    // A relay that relies on OpenMLS accepts it. All others see a poisoned commit, and none of them
    // can join again.
    relay.commit_naively(&commit).unwrap();
    phones.remove(1);
    for phone in &mut phones {
        assert!(phone.catch_up(&relay).is_err());
        let error = phone.client().join(CONVERSATION, &relay.group, 0);
        assert!(matches!(error, Err(Error::Mls(_))));
    }
    let new = Phone::new(person(3), &rosters);
    let error = new.client().join(CONVERSATION, &relay.group, 0);
    assert!(matches!(error, Err(Error::Mls(_))));
}

/// The key package of a device with `key` as the public key of its leaf. The init key, which the
/// Welcome uses, is a good one.
fn package_with(phone: &Phone, key: Vec<u8>) -> Claimed {
    *phone.kit.crypto.attack.keys.lock().unwrap() = vec![None, Some(key)];
    phone.package()
}

/// The same with the leaf key in a key package: the group stops at the next commit with a path, and
/// nobody has seen a bad commit.
#[test]
fn a_poisoned_key_package_would_stop_the_group() {
    let (rosters, mut relay, mut phones) = five();
    let laptop = Phone::new(person(2), &rosters);
    let mut broken = foreign_key(&relay);
    break_key(&mut broken);
    let claimed = package_with(&laptop, broken);
    let refusal = relay
        .checker
        .key_package(&claimed.package.0, &laptop.device, NOW);
    assert_eq!(refusal.unwrap_err().to_string(), "a public key is unusable");
    let roster = rosters.get(account(2)).unwrap();
    let add = phones[1].client().check_package(&claimed, &roster, NOW);
    let commit = phones[1]
        .prepare(Edit {
            add: vec![add.unwrap()],
            ..Edit::default()
        })
        .unwrap();
    unusable_key(&relay, &phones[1], &commit);

    // A relay that relies on OpenMLS accepts it, and so do the clients.
    relay.commit_naively(&commit).unwrap();
    talk(&mut relay, &mut phones);
    for phone in &mut phones {
        let error = phone.prepare(Edit::default());
        assert!(matches!(error, Err(Error::Mls(_))));
    }
    let new = Phone::new(person(3), &rosters);
    let error = new.client().join(CONVERSATION, &relay.group, 0);
    assert!(matches!(error, Err(Error::Mls(_))));

    // Only the removal of that very leaf helps.
    let change = phones[1].remove(&mut relay, &[laptop.device]);
    assert_eq!(change.removed, [laptop.device]);
    talk(&mut relay, &mut phones);
}

/// One bad key is enough for a refusal, wherever it stands.
#[test]
fn every_new_public_key_is_tried() {
    let (rosters, relay, mut phones) = five();
    let mut broken = foreign_key(&relay);
    break_key(&mut broken);
    // Phone 1 makes a key for each of three parent nodes, for its leaf and for external commits.
    for position in 0..5 {
        let mut keys = vec![None; position];
        keys.push(Some(broken.clone()));
        *phones[1].kit.crypto.attack.keys.lock().unwrap() = keys;
        let commit = phones[1].prepare(Edit::default()).unwrap();
        assert!(phones[1].kit.crypto.attack.keys.lock().unwrap().is_empty());
        unusable_key(&relay, &phones[1], &commit);
        phones[1].discard();
    }

    // The init key of an added device. An honest member cannot make a Welcome for it, but one that
    // cheats puts garbage into the Welcome.
    let laptop = Phone::new(person(2), &rosters);
    *laptop.kit.crypto.attack.keys.lock().unwrap() = vec![Some(broken.clone()), None];
    let roster = rosters.get(account(2)).unwrap();
    let add = phones[1]
        .client()
        .check_package(&laptop.package(), &roster, NOW)
        .unwrap();
    let edit = || Edit {
        add: vec![add.clone()],
        ..Edit::default()
    };
    assert!(matches!(phones[1].prepare(edit()), Err(Error::Mls(_))));
    *phones[1].kit.crypto.attack.victim.lock().unwrap() = Some(broken);
    let commit = phones[1].prepare(edit()).unwrap();
    unusable_key(&relay, &phones[1], &commit);
}

/// A leaf with the public key of a parent node. The commit is checked against the other leaves
/// only, a whole tree also against the parent nodes. A relay that checks the commit alone stores a
/// tree that it cannot read again.
#[test]
fn a_repeated_public_key_would_lock_the_group() {
    let (rosters, mut relay, mut phones) = five();
    // A parent node that stays where it is.
    phones[4].refresh(&mut relay);
    for phone in &mut phones {
        phone.sync(&relay);
    }
    let tree = RatchetTreeIn::tls_deserialize_exact(&relay.group.ratchet_tree).unwrap();
    let key = first_vector(tree.parents().next().expect("no parent node"));

    let laptop = Phone::new(person(2), &rosters);
    let claimed = package_with(&laptop, key);
    // The key package alone gives no reason for suspicion.
    relay
        .checker
        .key_package(&claimed.package.0, &laptop.device, NOW)
        .unwrap();
    let roster = rosters.get(account(2)).unwrap();
    let add = phones[1].client().check_package(&claimed, &roster, NOW);
    let commit = phones[1]
        .prepare(Edit {
            add: vec![add.unwrap()],
            ..Edit::default()
        })
        .unwrap();
    let refusal = relay.check(&phones[1].device, &commit).unwrap_err();
    assert!(matches!(refusal, Refusal::Invalid(_)));
    println!("refused: {refusal}");

    relay
        .commit_naively(&commit)
        .expect("OpenMLS accepts the commit");
    talk(&mut relay, &mut phones);
    let error = relay.public_group().err().unwrap();
    println!("the relay cannot read the group again: {error}");
    let new = Phone::new(person(3), &rosters);
    let error = new.client().join(CONVERSATION, &relay.group, 0);
    assert!(matches!(error, Err(Error::Mls(_))));
}

/// The group information matches the commit in everything else, and has no external key. Together
/// with a poisoned commit that would end the group: no member can go on, and nobody can come back.
#[test]
fn a_group_information_without_the_external_key_would_keep_everybody_out() {
    let (rosters, mut relay, mut phones) = five();
    let mut commit = poisoned(&mut phones[1], |attack| &attack.garble_ciphertexts);
    commit.group_info = forge_group_info(
        &commit.group_info,
        &relay.tag_after(&commit.commit),
        Forgery {
            bare: true,
            ..Forgery::default()
        },
        &phones[1].signer,
    );
    let refusal = relay.check(&phones[1].device, &commit).unwrap_err();
    assert!(matches!(refusal, Refusal::Invalid(_)));

    relay.commit_naively(&commit).unwrap();
    phones.remove(1);
    phones.push(Phone::new(person(3), &rosters));
    for phone in &mut phones {
        assert!(phone.group.is_none() || phone.catch_up(&relay).is_err());
        let error = phone.client().join(CONVERSATION, &relay.group, 0);
        assert!(matches!(error, Err(Error::Mls(_))));
    }
}

/// A device that was away for longer than a key package lives reads the log, and a new one joins by
/// the old tree.
#[test]
fn an_expired_key_package_does_not_stop_a_late_reader() {
    let (rosters, mut relay, mut phones) = five();
    // Added long ago, and never committed since.
    let mut laptop = Phone::new(person(3), &rosters);
    let long_ago = NOW - 80 * DAY;
    let claimed = Claimed {
        device: laptop.device.id(),
        package: Package(laptop.client().key_package(long_ago).unwrap().package),
    };
    let roster = rosters.get(account(3)).unwrap();
    let add = phones[0].client().check_package(&claimed, &roster, NOW);
    phones[0].commit(
        &mut relay,
        Edit {
            add: vec![add.unwrap()],
            ..Edit::default()
        },
    );
    laptop.enter(&relay);

    // OpenMLS as it comes checks the lifetime whenever it reads a commit.
    let Event::Commit(entry) = &relay.log.last().unwrap().event else {
        panic!("not a commit");
    };
    let message = MlsMessageIn::tls_deserialize_exact(entry)
        .unwrap()
        .try_into_protocol_message()
        .unwrap();
    let (client, group) = phones[1].both();
    let late = LeafNodeLifetimePolicy::VerifyAt((NOW + 30 * DAY) / 1_000);
    let error = group.process_message_with_lifetime_policy(client.provider, message, late);
    println!("a month later: {:?}", error.unwrap_err());

    // For this crate it does not matter when they read.
    assert_eq!(phones[1].author(entry), Some(phones[0].device));
    relay.now = NOW + 200 * DAY;
    phones.push(laptop);
    talk(&mut relay, &mut phones);
    let mut tablet = Phone::new(person(4), &rosters);
    tablet.join(&mut relay).unwrap();
    phones.push(tablet);
    talk(&mut relay, &mut phones);

    // The relay does check it when the commit arrives.
    let old = Phone::new(person(5), &rosters);
    let claimed = Claimed {
        device: old.device.id(),
        package: Package(old.client().key_package(long_ago).unwrap().package),
    };
    let roster = rosters.get(account(5)).unwrap();
    let add = phones[0].client().check_package(&claimed, &roster, NOW);
    let commit = phones[0]
        .prepare(Edit {
            add: vec![add.unwrap()],
            ..Edit::default()
        })
        .unwrap();
    let refusal = relay.check(&phones[0].device, &commit).unwrap_err();
    assert!(matches!(refusal, Refusal::Invalid(_)));
    relay.now = NOW;
    relay.check(&phones[0].device, &commit).unwrap();
}
