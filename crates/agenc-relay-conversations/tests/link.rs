#![forbid(unsafe_code)]
#![allow(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::unwrap_used
)]

//! Linking a device: the code that a person types, and what the two devices accept from the relay.

mod common;

use std::collections::BTreeSet;

use agenc_relay_conversations::Encoded as _;
use agenc_relay_conversations::identity::{Principal, Roster, RosterDevice, RosterError};
use agenc_relay_conversations::link::{
    ApprovedLink, InvalidLinkCode, LinkApproval, LinkError, LinkRequest, LinkSecret,
};
use agenc_relay_crypto::{SealingKey, SigningKey, seal};
use agenc_relay_types::NetworkId;
use common::{NETWORK, account, root_key};
use hmac::{Hmac, KeyInit as _, Mac as _};
use sha2::Sha256;

const DIGITS: &str = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
/// The code of the secret 00 01 02 to 0F.
const CODE: &str = "000G-40R4-0M30-E209-185G-R38E-1YZ0";
/// `Hash("link request", secret)` and `Hash("link approval", secret)` for this secret.
const REQUEST_KEY: [u8; 32] = [
    0xD5, 0xAB, 0x0A, 0xD4, 0x89, 0xDA, 0xBE, 0x25, 0xF2, 0x2E, 0xD6, 0xC2, 0x88, 0x2A, 0x32, 0x70,
    0x97, 0x78, 0xD2, 0x7E, 0x27, 0xB2, 0x68, 0x5F, 0x1F, 0xC0, 0x72, 0xCA, 0x6E, 0x2A, 0xDB, 0x38,
];
const APPROVAL_KEY: [u8; 32] = [
    0xF0, 0xFC, 0xF9, 0xB7, 0x34, 0x8E, 0x81, 0x94, 0x58, 0x09, 0x82, 0xA3, 0xCE, 0x26, 0x41, 0xD2,
    0x55, 0x85, 0x0C, 0xB1, 0x38, 0x4D, 0x8D, 0x32, 0x12, 0x56, 0x46, 0x4A, 0xAE, 0x21, 0xDE, 0x8C,
];

/// The numbers come from an independent calculation.
#[test]
fn the_code_and_the_name_of_a_secret() {
    for (code, id) in [
        (CODE, 0x263D_7E55_9511_E7CE_4314_675D_E1A2_C9C0_u128),
        (
            "0000-0000-0000-0000-0000-0000-00VG",
            0x2848_9DD9_E6A5_9D41_FAFF_3CD9_B71A_F5D9,
        ),
        (
            "ZZZZ-ZZZZ-ZZZZ-ZZZZ-ZZZZ-ZZZZ-ZXD0",
            0x5D6B_F2C2_61A1_8A5F_56D6_F1BE_F5D7_2C65,
        ),
        (
            "04HM-ASW9-NF6Y-ZZPW-QAC7-CN1J-210G",
            0xB6F6_770D_B7F7_EA39_75F4_FE46_A3F5_908D,
        ),
    ] {
        let secret = LinkSecret::parse(code).unwrap();
        assert_eq!(secret.code().as_str(), code);
        assert_eq!(secret.id().as_bytes(), &id.to_be_bytes());
    }
    // Every secret has its own code, and the code leads back to it.
    let codes: BTreeSet<String> = (0..100)
        .map(|_| {
            let secret = LinkSecret::generate().unwrap();
            let code = secret.code();
            assert_eq!(LinkSecret::parse(&code).unwrap().id(), secret.id());
            code.to_string()
        })
        .collect();
    assert_eq!(codes.len(), 100);
}

#[test]
fn a_person_types_the_code() {
    let id = LinkSecret::parse(CODE).unwrap().id();
    for typed in [
        "000g-40r4-0m30-e209-185g-r38e-1yz0",
        "000G40R40M30E209185GR38E1YZ0",
        "  000G 40R4 0M30\tE209 185G R38E 1YZ0\r\n",
        "OooG-4oR4-OM3O-E2O9-I85G-R38E-lYZo",
        "000G-40R4-0M30-E209-L85G-R38E-iYZ0",
        // A dash that another program made more beautiful, and a space that does not break.
        "000G\u{2010}40R4\u{2011}0M30\u{2013}E209\u{2014}185G\u{2212}R38E\u{a0}1YZ0",
        "0-0-0-G-4-0-R-4-0-M-3-0-E-2-0-9-1-8-5-G-R-3-8-E-1-Y-Z-0-",
    ] {
        let secret = LinkSecret::parse(typed).unwrap_or_else(|_| panic!("{typed}"));
        assert_eq!(secret.id(), id, "{typed}");
    }
}

#[test]
fn a_wrong_code_is_noticed() {
    let refused = |code: &str| LinkSecret::parse(code).err() == Some(InvalidLinkCode);
    for code in [
        "",
        "----",
        "000G",
        &CODE[..CODE.len() - 1],
        &format!("{CODE}0"),
        &CODE.repeat(2),
        &"0".repeat(28),
        // The code of 16 zero bytes with a zero less or more. The checksum fits.
        "0000-0000-0000-0000-0000-0000-0VG",
        "0000-0000-0000-0000-0000-0000-000VG",
        &"Z".repeat(28),
        // U is not a digit, nor are other characters.
        &CODE.replace('G', "U"),
        &CODE.replace('G', "\u{c4}"),
        &CODE.replace('G', "*"),
        &CODE.replace('G', "\u{ff27}"),
        &CODE.replace('-', "_"),
        &"9".repeat(100_000),
    ] {
        assert!(refused(code), "{code:.40}");
    }

    // One wrong character. The checksum misses one of 256 changes of the secret.
    let digits: Vec<char> = CODE.chars().filter(|c| *c != '-').collect();
    let mut missed = 0;
    for position in 0..digits.len() {
        for digit in DIGITS.chars().filter(|digit| *digit != digits[position]) {
            let mut typed = digits.clone();
            typed[position] = digit;
            let typed: String = typed.into_iter().collect();
            if let Ok(secret) = LinkSecret::parse(&typed) {
                // It is the code of another secret then, and not a second code of this one.
                assert_eq!(secret.code().replace('-', ""), typed);
                assert!(position < 26, "the end of the code is checked completely");
                missed += 1;
            }
        }
    }
    println!("{missed} of {} wrong characters are missed", 28 * 31);
    assert!(missed <= 10);
}

struct New {
    secret: LinkSecret,
    seal_key: SealingKey,
    request: LinkRequest,
}

/// What a new device makes for itself. Its secret is the one of [`CODE`].
fn new_device(network: NetworkId) -> New {
    let seal_key = SealingKey::from_bytes([3; 32]);
    let request = LinkRequest::new(
        network,
        SigningKey::from_seed(&[4; 64]).public_key(),
        Box::new([5; 1_312]),
        seal_key.public_key().unwrap(),
    );
    New {
        secret: LinkSecret::parse(CODE).unwrap(),
        seal_key,
        request,
    }
}

fn mac(key: &[u8; 32], message: &[u8]) -> [u8; 32] {
    let mac = Hmac::<Sha256>::new_from_slice(key).unwrap();
    mac.chain_update(message).finalize().into_bytes().into()
}

fn roster(number: u16, generation: u8, devices: Vec<RosterDevice>) -> Roster {
    let root = root_key(number, generation);
    Roster::sign(&root, NETWORK, account(number), 1, 1, devices).unwrap()
}

#[test]
fn a_device_is_linked() {
    let new = new_device(NETWORK);
    let request_mac = new.secret.request_mac(&new.request).unwrap();
    assert_eq!(
        request_mac,
        mac(&REQUEST_KEY, &new.request.encode().unwrap())
    );

    // The old device.
    let old = LinkSecret::parse(&new.secret.code()).unwrap();
    old.check_request(NETWORK, &new.request, &request_mac)
        .unwrap();
    let root = root_key(1, 0);
    let device = new.request.roster_device("laptop".into(), 9);
    assert_eq!(device.name, "laptop");
    let roster = roster(1, 0, vec![device]);
    let approved = old.approve(&new.request, &root, &roster).unwrap();
    assert_eq!(approved.link, new.secret.id());

    // The relay completes the approval. The new device takes the account over.
    let link = ApprovedLink::new(&roster, approved);
    assert_eq!(link.approval.principal, roster.principal());
    assert_eq!(link.approval.roster_hash, roster.hash());
    assert_eq!(
        link.approval_mac,
        mac(&APPROVAL_KEY, &link.approval.encode().unwrap())
    );
    let (received, listed) = new
        .secret
        .accept(&new.request, &new.seal_key, &link)
        .unwrap();
    assert_eq!(received.expose_seed(), root.expose_seed());
    assert!(listed == roster);
}

#[test]
fn a_foreign_request_is_refused() {
    let new = new_device(NETWORK);
    let good = new.secret.request_mac(&new.request).unwrap();
    let check = |network, request: &LinkRequest, mac: &[u8; 32]| {
        new.secret.check_request(network, request, mac)
    };
    for bit in 0..256 {
        let mut mac = good;
        mac[bit / 8] ^= 1 << (bit % 8);
        assert_eq!(check(NETWORK, &new.request, &mac), Err(LinkError::Mac));
    }
    // The relay has put in its own keys.
    let mut foreign = new.request.clone();
    foreign.leaf_key[7] ^= 1;
    assert_eq!(check(NETWORK, &foreign, &good), Err(LinkError::Mac));
    let mut foreign = new.request.clone();
    foreign.login_key = SigningKey::from_seed(&[9; 64]).public_key();
    assert_eq!(check(NETWORK, &foreign, &good), Err(LinkError::Mac));
    let mut foreign = new.request.clone();
    foreign.seal_key = SealingKey::from_bytes([9; 32]).public_key().unwrap();
    assert_eq!(check(NETWORK, &foreign, &good), Err(LinkError::Mac));
    // Another secret.
    let other = LinkSecret::generate().unwrap();
    assert_eq!(
        other.check_request(NETWORK, &new.request, &good),
        Err(LinkError::Mac)
    );
    // A MAC for the other direction.
    let approval = mac(&APPROVAL_KEY, &new.request.encode().unwrap());
    assert_eq!(check(NETWORK, &new.request, &approval), Err(LinkError::Mac));
    // A device of another network.
    let elsewhere = NetworkId::from_bytes([8; 32]);
    assert_eq!(
        check(elsewhere, &new.request, &good),
        Err(LinkError::Network)
    );
}

#[test]
fn an_old_device_approves_only_what_the_roster_says() {
    let new = new_device(NETWORK);
    let device = new.request.roster_device("laptop".into(), 9);
    let approve = |root: SigningKey, roster: &Roster| {
        let approved = new.secret.approve(&new.request, &root, roster);
        approved.err()
    };
    let good = roster(1, 0, vec![device.clone()]);
    assert_eq!(approve(root_key(1, 0), &good), None);
    let mut other_login = device.clone();
    other_login.login_hash = [0; 32];
    let mut other_leaf = device;
    other_leaf.leaf_hash = [0; 32];
    for devices in [vec![], vec![other_login], vec![other_leaf]] {
        let list = roster(1, 0, devices);
        assert_eq!(approve(root_key(1, 0), &list), Some(LinkError::NotListed));
    }
    assert_eq!(approve(root_key(1, 1), &good), Some(LinkError::RootKey));
}

#[test]
fn a_new_device_accepts_only_what_the_old_one_approved() {
    let new = new_device(NETWORK);
    let device = new.request.roster_device("laptop".into(), 9);
    let root = root_key(1, 0);
    let list = roster(1, 0, vec![device.clone()]);
    let approved = new.secret.approve(&new.request, &root, &list).unwrap();
    let good = ApprovedLink::new(&list, approved.clone());
    let accept = |link: &ApprovedLink| new.secret.accept(&new.request, &new.seal_key, link).err();
    assert_eq!(accept(&good), None);

    // The relay changes something.
    for bit in 0..256 {
        let mut link = good.clone();
        link.approval_mac[bit / 8] ^= 1 << (bit % 8);
        assert_eq!(accept(&link), Some(LinkError::Mac));
    }
    let mut link = good.clone();
    link.approval.sealed_root[0] ^= 1;
    assert_eq!(accept(&link), Some(LinkError::Mac));
    let mut link = good.clone();
    link.approval.principal = Principal {
        account: account(2),
        ..good.approval.principal
    };
    assert_eq!(accept(&link), Some(LinkError::Mac));
    // It delivers another roster than the approved one, of the same or of another account.
    let resigned = roster(1, 0, vec![device.clone()]);
    assert_ne!(resigned.hash(), list.hash());
    for other in [resigned, roster(2, 0, vec![device.clone()])] {
        let mut link = good.clone();
        link.roster = other.as_bytes().to_vec();
        assert_eq!(accept(&link), Some(LinkError::Mac));
        // Completing the approval with it does not help either.
        let link = ApprovedLink::new(&other, approved.clone());
        assert_eq!(accept(&link), Some(LinkError::Mac));
    }
    let mut link = good.clone();
    link.roster.pop();
    assert!(matches!(
        accept(&link),
        Some(LinkError::Roster(RosterError::Encoding(_)))
    ));

    // The old device itself cheats, or it is confused.
    let make = |roster: &Roster, sealed: Vec<u8>| {
        let approval = LinkApproval {
            principal: roster.principal(),
            roster_hash: roster.hash(),
            sealed_root: sealed.into_boxed_slice().try_into().unwrap(),
        };
        ApprovedLink {
            approval_mac: mac(&APPROVAL_KEY, &approval.encode().unwrap()),
            approval,
            roster: roster.as_bytes().to_vec(),
        }
    };
    let info: &[u8] = b"ARC-MLS/1 link root key";
    let sealed = |key: &SealingKey, info: &[u8], root: &SigningKey| {
        let seed = root.expose_seed();
        let (sealed, _) = seal(&key.public_key().unwrap(), info, seed.as_slice()).unwrap();
        sealed
    };
    let right = sealed(&new.seal_key, info, &root);
    assert_eq!(accept(&make(&list, right.clone())), None);
    let unlisted = roster(1, 0, vec![]);
    assert_eq!(
        accept(&make(&unlisted, right.clone())),
        Some(LinkError::NotListed)
    );
    // The approval names another account than the roster.
    let mut approval = good.approval.clone();
    approval.principal.account = account(2);
    let link = ApprovedLink {
        approval_mac: mac(&APPROVAL_KEY, &approval.encode().unwrap()),
        approval,
        roster: good.roster.clone(),
    };
    assert_eq!(accept(&link), Some(LinkError::Mac));
    let elsewhere = NetworkId::from_bytes([8; 32]);
    let foreign = Roster::sign(&root, elsewhere, account(1), 1, 1, vec![device]).unwrap();
    assert_eq!(
        accept(&make(&foreign, right)),
        Some(LinkError::Roster(RosterError::Network))
    );
    let other_key = SealingKey::from_bytes([9; 32]);
    for wrong in [
        sealed(&other_key, info, &root),
        sealed(&new.seal_key, b"something else", &root),
        // The root key of somebody else.
        sealed(&new.seal_key, info, &root_key(1, 1)),
    ] {
        assert_eq!(accept(&make(&list, wrong)), Some(LinkError::RootKey));
    }
}
