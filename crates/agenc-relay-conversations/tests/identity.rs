#![forbid(unsafe_code)]
#![allow(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::unwrap_used
)]

//! Principals, devices, rosters and safety numbers.

mod common;

use agenc_relay_conversations::identity::{
    ConversationId, Credential, Delivery, Device, DeviceId, KnownRoster, Principal, Roster,
    RosterDevice, RosterError, SafetyNumber, leaf_hash, next_number,
};
use agenc_relay_conversations::limits::MAX_ROSTER_BYTES;
use agenc_relay_conversations::service::Failure;
use agenc_relay_conversations::{Encoded as _, EncodingError};
use agenc_relay_crypto::{Signature, SignatureDomain, SigningKey, sign, verify};
use agenc_relay_types::{AccountId, AccountRandomId, NetworkId};
use common::{Dice, NETWORK, account, person, renewed, root_key, vector};
use sha2::{Digest as _, Sha256};
use tls_codec::Serialize as _;

/// Seconds, unlike the number of a roster.
const TIME: u64 = 1_900_000_000;
/// The time of the relay in Unix milliseconds.
const NOW: u64 = TIME * 1_000;

fn listed(leaf: u8) -> RosterDevice {
    RosterDevice {
        leaf_hash: [leaf; 32],
        login_hash: [leaf + 100; 32],
        name: format!("device {leaf}"),
        added_at: TIME,
    }
}

fn roster(number: u64, devices: Vec<RosterDevice>) -> Roster {
    Roster::sign(&root_key(1, 0), NETWORK, account(1), number, TIME, devices).unwrap()
}

/// The body of a roster, written down by hand. The devices stand there as they are given.
fn body(root: &SigningKey, network: u8, number: u64, devices: &[RosterDevice]) -> Vec<u8> {
    let devices = devices.iter().flat_map(|device| {
        [
            &device.leaf_hash[..],
            &device.login_hash,
            &vector(device.name.as_bytes()),
            &device.added_at.to_be_bytes(),
        ]
        .concat()
    });
    [
        &[0, 1][..],
        &[network; 32],
        account(1).random().as_bytes(),
        root.public_key().as_bytes(),
        &number.to_be_bytes(),
        &TIME.to_be_bytes(),
        &vector(&devices.collect::<Vec<u8>>()),
    ]
    .concat()
}

fn signed(root: &SigningKey, body: &[u8]) -> Vec<u8> {
    let signature = sign(root, SignatureDomain::AccountRoster, body).unwrap();
    [body, signature.as_bytes()].concat()
}

#[test]
fn a_device_is_named_by_its_leaf_key() {
    // SHA-256 of 0x12 || "ARC-MLS/1 leaf key" || "leaf"
    let expected = [
        0x85, 0xCE, 0x6E, 0x12, 0x26, 0x68, 0x6F, 0x3F, 0x61, 0x36, 0xDD, 0xD4, 0xD3, 0x58, 0xBC,
        0x7F, 0x08, 0x10, 0x80, 0xDD, 0xC7, 0x2D, 0x48, 0xFE, 0x26, 0x4D, 0x14, 0xDF, 0x88, 0x3A,
        0x64, 0x05,
    ];
    assert_eq!(leaf_hash(b"leaf"), expected);
    let device = Device::new(person(1), b"leaf");
    assert_eq!(device.leaf_hash, expected);
    assert_eq!(device.id().as_bytes(), &expected[..16]);
    let login = root_key(9, 0).public_key();
    let entry = RosterDevice::new(b"leaf", &login, "phone".into(), TIME);
    assert_eq!(entry.id(), device.id());
    assert_eq!(entry.login_hash, login.fingerprint());
}

#[test]
fn a_credential_has_the_bytes_of_the_specification() {
    let root = root_key(1, 0);
    let credential = Credential::sign(&root, NETWORK, account(1), b"leaf").unwrap();
    let device = Device::new(person(1), b"leaf");
    assert_eq!(credential.device(b"leaf"), device);
    assert_eq!(credential.verify(NETWORK, b"leaf").unwrap(), device);

    let bytes = credential.encode().unwrap();
    assert_eq!(bytes.len(), 5_373);
    assert_eq!(Credential::decode(&bytes).unwrap(), credential);
    let (named, signature) = bytes.split_at(16 + 1_984);
    let root = root.public_key();
    let account = account(1).random().as_bytes().to_owned();
    assert_eq!(named, [account.as_slice(), root.as_bytes()].concat());
    let content = [
        NETWORK.as_bytes().as_slice(),
        &account,
        &root.fingerprint(),
        &leaf_hash(b"leaf"),
    ];
    let signature = Signature::from_slice(signature).unwrap();
    let domain = SignatureDomain::DeviceCredential;
    verify(&root, domain, &content.concat(), &signature).unwrap();
}

/// A credential is good for one leaf key of one account in one network.
#[test]
fn a_credential_cannot_be_used_for_anything_else() {
    let root = root_key(1, 0);
    let credential = Credential::sign(&root, NETWORK, account(1), b"leaf").unwrap();
    let elsewhere = NetworkId::from_bytes([8; 32]);
    assert!(credential.verify(NETWORK, b"other leaf").is_err());
    assert!(credential.verify(elsewhere, b"leaf").is_err());
    let bytes = credential.encode().unwrap();
    // The account; the two halves of the root key; the two halves of the signature.
    for position in [0, 16, 16 + 1_983, 2_000, 5_372] {
        let mut changed = bytes.clone();
        changed[position] ^= 1;
        let verified = Credential::decode(&changed)
            .is_ok_and(|credential| credential.verify(NETWORK, b"leaf").is_ok());
        assert!(!verified, "byte {position}");
    }
    // Two signatures over the same differ, and both are good.
    let again = Credential::sign(&root, NETWORK, account(1), b"leaf").unwrap();
    assert_ne!(again, credential);
    assert_eq!(
        again.verify(NETWORK, b"leaf").unwrap(),
        credential.device(b"leaf")
    );
}

/// Identifiers say what they are and not which one, so that no log connects people.
#[test]
fn identifiers_do_not_show_themselves() {
    let shown = [
        format!("{:?}", DeviceId::from_bytes([1; 16])),
        format!("{:?}", ConversationId::from_bytes([1; 32])),
    ];
    assert_eq!(
        shown,
        ["DeviceId([redacted])", "ConversationId([redacted])"]
    );
    let one = ConversationId::generate().unwrap();
    assert_ne!(one, ConversationId::generate().unwrap());
}

#[test]
fn principals_are_ordered_like_their_bytes() {
    let mut dice = Dice(3);
    let mut random = || {
        let mut account = [0; 16];
        // Few different values, so that accounts and roots are often equal.
        account[dice.roll(2)] = dice.roll(3) as u8;
        let mut root = [0; 32];
        root[dice.roll(2)] = dice.roll(3) as u8;
        Principal {
            account: AccountRandomId::from_bytes(account).to_account_id(),
            root,
        }
    };
    for _ in 0..1_000 {
        let (one, other) = (random(), random());
        let bytes = |principal: Principal| principal.tls_serialize_detached().unwrap();
        assert_eq!(one.cmp(&other), bytes(one).cmp(&bytes(other)));
    }
}

#[test]
fn a_roster_has_the_bytes_of_the_specification() {
    let root = root_key(1, 0);
    let roster = roster(258, vec![listed(3), listed(1), listed(2)]);
    let devices = [listed(1), listed(2), listed(3)];
    assert_eq!(roster.devices(), devices);
    assert_eq!(roster.network(), NETWORK);
    assert_eq!(roster.principal(), person(1));
    assert_eq!((roster.number(), roster.issued_at()), (258, TIME));
    assert_eq!(roster.device(devices[1].id()), Some(&devices[1]));
    assert_eq!(roster.device(DeviceId::from_bytes([9; 16])), None);

    let body = body(&root, 7, 258, &devices);
    let (start, signature) = roster.as_bytes().split_at(body.len());
    assert_eq!(start, body);
    assert_eq!(signature.len(), 3_373);
    let signature = Signature::from_slice(signature).unwrap();
    let domain = SignatureDomain::AccountRoster;
    verify(&root.public_key(), domain, &body, &signature).unwrap();
    let hash = Sha256::new()
        .chain_update(b"\x10ARC-MLS/1 roster")
        .chain_update(roster.as_bytes());
    assert_eq!(roster.hash(), <[u8; 32]>::from(hash.finalize()));

    let read = Roster::open(roster.as_bytes(), NETWORK).unwrap();
    assert!(read == roster);
    // An account without devices has a roster too.
    let empty = Roster::open(&signed(&root, &self::body(&root, 7, 1, &[])), NETWORK).unwrap();
    assert!(empty.devices().is_empty());
}

#[test]
fn a_roster_is_checked() {
    let root = root_key(1, 0);
    let devices = [listed(1), listed(2)];
    let open = |bytes: &[u8]| Roster::open(bytes, NETWORK).err();
    let good = signed(&root, &body(&root, 7, 1, &devices));
    assert_eq!(open(&good), None);

    // Of another network.
    let elsewhere = signed(&root, &body(&root, 8, 1, &devices));
    assert_eq!(open(&elsewhere), Some(RosterError::Network));
    Roster::open(&elsewhere, NetworkId::from_bytes([8; 32])).unwrap();
    // The person signed something that is not a roster: not sorted, a device twice, two devices
    // with the same ID.
    let mut twin = listed(1);
    twin.leaf_hash[31] = 2;
    for devices in [
        [listed(2), listed(1)],
        [listed(1), listed(1)],
        [listed(1), twin],
    ] {
        let bytes = signed(&root, &body(&root, 7, 1, &devices));
        assert_eq!(open(&bytes), Some(RosterError::Devices));
        if devices[0].id() == devices[1].id() {
            let refused = Roster::sign(&root, NETWORK, account(1), 1, TIME, devices.to_vec()).err();
            assert_eq!(refused, Some(RosterError::Devices));
        }
    }
    // Signed with another key, and for another purpose.
    let content = body(&root, 7, 1, &devices);
    let other = signed(&root_key(1, 1), &content);
    assert_eq!(open(&other), Some(RosterError::Signature));
    let login = sign(&root, SignatureDomain::DeviceLogin, &content).unwrap();
    let other = [content.as_slice(), login.as_bytes()].concat();
    assert_eq!(open(&other), Some(RosterError::Signature));
    // Cut off, or continued.
    for end in 0..good.len() {
        let expected = RosterError::Encoding(EncodingError::Malformed);
        assert_eq!(open(&good[..end]), Some(expected));
    }
    assert!(open(&[good.as_slice(), &[0]].concat()).is_some());
    // Another version.
    let mut changed = good.clone();
    changed[1] = 2;
    assert!(matches!(open(&changed), Some(RosterError::Encoding(_))));
    // Every change is noticed.
    let mut dice = Dice(7);
    for _ in 0..200 {
        let mut changed = good.clone();
        let position = dice.roll(changed.len());
        changed[position] ^= 1 << dice.roll(8);
        assert!(open(&changed).is_some(), "byte {position}");
    }
}

#[test]
fn a_roster_has_at_most_16_devices() {
    let long_name = |leaf: u8| RosterDevice {
        name: "ü".repeat(16),
        ..listed(leaf)
    };
    let devices = |count: u8| (1..=count).map(long_name).collect::<Vec<_>>();
    let longest = roster(1, devices(16));
    assert_eq!(longest.as_bytes().len(), MAX_ROSTER_BYTES);
    Roster::open(longest.as_bytes(), NETWORK).unwrap();

    let limit = Some(RosterError::Encoding(EncodingError::Limit));
    let root = root_key(1, 0);
    let too_many = Roster::sign(&root, NETWORK, account(1), 1, TIME, devices(17));
    assert_eq!(too_many.err(), limit);
    let bytes = signed(&root, &body(&root, 7, 1, &devices(17)));
    assert_eq!(Roster::open(&bytes, NETWORK).err(), limit);
    // 17 devices with short names are shorter than the longest roster.
    let short: Vec<_> = (1..=17)
        .map(|leaf| RosterDevice {
            name: String::new(),
            ..listed(leaf)
        })
        .collect();
    let bytes = signed(&root, &body(&root, 7, 1, &short));
    assert!(bytes.len() < MAX_ROSTER_BYTES);
    assert_eq!(Roster::open(&bytes, NETWORK).err(), limit);
    let long_name = RosterDevice {
        name: "x".repeat(33),
        ..listed(1)
    };
    let refused = Roster::sign(&root, NETWORK, account(1), 1, TIME, vec![long_name]);
    assert_eq!(refused.err(), limit);
}

/// A roster of the first root key of the account and one of the second.
fn of_both_roots(number: u64) -> [Roster; 2] {
    [0, 1].map(|root| {
        Roster::sign(
            &root_key(1, root),
            NETWORK,
            account(1),
            number,
            TIME,
            vec![],
        )
        .unwrap()
    })
}

/// There is no roster of the account now. What remains of the last one is its number.
fn without_roster(principal: Principal, number: u64) -> KnownRoster {
    KnownRoster {
        root: principal.root,
        number,
        hash: None,
    }
}

#[test]
fn a_relay_installs_a_newer_roster() {
    let old = roster(5, vec![listed(1)]);
    let known = old.known();
    assert_eq!(
        known,
        KnownRoster {
            root: person(1).root,
            number: 5,
            hash: Some(old.hash())
        }
    );
    let refused = |delivered: &Roster, known: &KnownRoster, replaces: u64| {
        let error = delivered
            .compare_at_relay(known, replaces, NOW)
            .unwrap_err();
        let answer = match error {
            RosterError::Root | RosterError::Ahead => Failure::invalid(error),
            _ => Failure::Conflict,
        };
        assert_eq!(Failure::from(error), answer);
        error
    };

    // Made from the installed one, or only delivered.
    let new = roster(6, vec![]);
    for replaces in [0, 5] {
        assert_eq!(
            new.compare_at_relay(&known, replaces, NOW),
            Ok(Delivery::Newer)
        );
    }
    // Another device was faster. A higher number does not help.
    for replaces in [1, 4, 6, 7] {
        assert_eq!(refused(&new, &known, replaces), RosterError::Overtaken);
    }
    // Repeated, also after a lost answer.
    for replaces in [0, 4, 5] {
        assert_eq!(
            old.compare_at_relay(&known, replaces, NOW),
            Ok(Delivery::Same)
        );
    }
    for replaces in [0, 5] {
        let older = roster(4, vec![listed(1)]);
        assert_eq!(refused(&older, &known, replaces), RosterError::Older);
        // The same content, signed once more, is another roster too.
        for devices in [vec![], vec![listed(1)]] {
            let other = roster(5, devices);
            assert_eq!(refused(&other, &known, replaces), RosterError::Different);
        }
        let [_, foreign] = of_both_roots(6);
        assert_eq!(refused(&foreign, &known, replaces), RosterError::Root);
    }

    // A new root key drops the old roster but not its number.
    let known = without_roster(renewed(1), 5);
    let [old_root, new_root] = of_both_roots(6);
    assert_eq!(
        new_root.compare_at_relay(&known, 0, NOW),
        Ok(Delivery::Newer)
    );
    assert_eq!(refused(&new_root, &known, 5), RosterError::Overtaken);
    assert_eq!(refused(&old_root, &known, 0), RosterError::Root);
    let [_, same_number] = of_both_roots(5);
    assert_eq!(refused(&same_number, &known, 0), RosterError::Different);
    // The first roster of an account.
    let first = without_roster(person(1), 0);
    assert_eq!(old.compare_at_relay(&first, 0, NOW), Ok(Delivery::Newer));
    assert_eq!(refused(&old, &first, 4), RosterError::Overtaken);
}

/// Otherwise one roster with a very high number would block the account for good.
#[test]
fn a_roster_from_the_future_is_refused() {
    let ahead = |number: u64, known: u64| {
        let known = without_roster(person(1), known);
        roster(number, vec![]).compare_at_relay(&known, 0, 1_000_000)
    };
    assert_eq!(ahead(1_060_000, 5), Ok(Delivery::Newer));
    assert_eq!(ahead(1_060_001, 5), Err(RosterError::Ahead));
    assert_eq!(ahead(u64::MAX, 5), Err(RosterError::Ahead));
    // The clock of the relay was wrong once. Counting up is always possible.
    assert_eq!(ahead(2_000_001, 2_000_000), Ok(Delivery::Newer));
    assert_eq!(ahead(2_000_002, 2_000_000), Err(RosterError::Ahead));
}

#[test]
fn a_client_takes_the_newest_roster() {
    let old = roster(5, vec![listed(1)]);
    let known = old.known();
    let [same_root, new_root] = of_both_roots(6);
    // A changed root key is a change of identity. The client shows it.
    for newer in [&same_root, &new_root] {
        assert_eq!(newer.compare_at_client(&known), Ok(Delivery::Newer));
    }
    assert_eq!(old.compare_at_client(&known), Ok(Delivery::Same));
    for (delivered, expected) in [
        (roster(4, vec![listed(1)]), RosterError::Older),
        (roster(5, vec![]), RosterError::Different),
        (roster(5, vec![listed(1)]), RosterError::Different),
    ] {
        assert_eq!(delivered.compare_at_client(&known), Err(expected));
    }
    for older in of_both_roots(4) {
        assert_eq!(older.compare_at_client(&known), Err(RosterError::Older));
    }

    // The relay had no roster for a while. The client has kept the number.
    let known = without_roster(person(1), 5);
    assert_eq!(old.compare_at_client(&known), Ok(Delivery::Newer));
    for same_number in of_both_roots(5) {
        assert_eq!(same_number.compare_at_client(&known), Ok(Delivery::Newer));
    }
    for older in of_both_roots(4) {
        assert_eq!(older.compare_at_client(&known), Err(RosterError::Older));
    }
}

#[test]
fn the_number_of_a_new_roster() {
    // It is the time, or one more than the highest one.
    assert_eq!(next_number(1_000, 0), 1_000);
    assert_eq!(next_number(1_000, 999), 1_000);
    assert_eq!(next_number(1_000, 1_000), 1_001);
    assert_eq!(next_number(1_000, 5_000), 5_001);
}

#[test]
fn a_refused_roster_has_an_answer() {
    for (error, answer) in [
        (RosterError::Encoding(EncodingError::Limit), Failure::Limit),
        (
            RosterError::Encoding(EncodingError::Malformed),
            Failure::invalid("malformed encoding"),
        ),
        (
            RosterError::Signature,
            Failure::invalid("the signature of the roster is wrong"),
        ),
        (
            RosterError::Root,
            Failure::invalid("another root key speaks for the account"),
        ),
        (
            RosterError::Network,
            Failure::invalid("the roster belongs to another network"),
        ),
        (
            RosterError::Ahead,
            Failure::invalid("the number of the roster is far ahead of the relay's clock"),
        ),
        (
            RosterError::Devices,
            Failure::invalid("the devices of the roster are not sorted or not unique"),
        ),
    ] {
        assert_eq!(Failure::from(error), answer);
    }
}

#[test]
fn who_is_certified() {
    let device = Device::new(person(1), b"leaf");
    let entry = RosterDevice {
        leaf_hash: device.leaf_hash,
        ..listed(1)
    };
    let list = roster(1, vec![listed(9), entry]);
    assert!(list.certifies(&device));
    for other in [
        Device::new(person(1), b"other leaf"),
        Device::new(person(2), b"leaf"),
        Device::new(renewed(1), b"leaf"),
    ] {
        assert!(!list.certifies(&other));
    }
    assert!(!roster(2, vec![listed(9)]).certifies(&device));
}

/// The numbers come from an independent calculation.
#[test]
fn safety_numbers() {
    let person = |byte: u8, root: u8| Principal {
        account: AccountRandomId::from_bytes([byte; 16]).to_account_id(),
        root: [root; 32],
    };
    let (ann, bob) = (person(1, 0x11), person(2, 0x22));
    let number = SafetyNumber::between(NETWORK, ann, bob);
    assert_eq!(
        number.to_string(),
        "29469 93495 98817 96670 18038 41500 39694 69637 14868 48966 44557 67726"
    );
    assert_eq!(number, SafetyNumber::between(NETWORK, bob, ann));
    assert_ne!(number, SafetyNumber::between(NETWORK, ann, person(2, 0x23)));
    // Every group has five digits.
    let elsewhere = SafetyNumber::between(NetworkId::from_bytes([8; 32]), ann, bob);
    assert_eq!(
        elsewhere.to_string(),
        "88305 05275 87839 74794 71917 85176 03165 22576 30622 76105 52412 34706"
    );
}

/// An account is written as the random part of its textual form.
#[test]
fn an_account_is_its_random_part() {
    let id: AccountId = AccountRandomId::from_bytes([0xAB; 16]).to_account_id();
    let principal = Principal {
        account: id,
        root: [0; 32],
    };
    assert_eq!(
        principal.tls_serialize_detached().unwrap(),
        [[0xAB; 16].as_slice(), &[0; 32]].concat()
    );
}
