#![forbid(unsafe_code)]
#![allow(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::unwrap_used
)]

//! The login of a device: a signature works once, for one device and on one connection.

mod common;

use agenc_relay_conversations::Encoded as _;
use agenc_relay_conversations::identity::{DeviceId, Roster, RosterDevice};
use agenc_relay_conversations::login::{
    CHANNEL_BINDING_LABEL, DeviceLogin, DeviceLoginChallenge, DeviceLoginFinish, DeviceLoginStart,
};
use agenc_relay_crypto::{
    CryptoError, PublicKey, Signature, SignatureDomain, SigningKey, sign, verify,
};
use agenc_relay_types::{NetworkId, RecoveryEpoch, ServerId};
use common::{NETWORK, account, root_key};

struct Scene {
    login_key: SigningKey,
    roster: Roster,
    start: DeviceLoginStart,
    challenge: DeviceLoginChallenge,
    binding: [u8; 32],
}

impl Scene {
    fn login(&self) -> DeviceLogin<'_> {
        DeviceLogin {
            start: &self.start,
            challenge: &self.challenge,
            channel_binding: &self.binding,
        }
    }
}

fn scene() -> Scene {
    let login_key = SigningKey::from_seed(&[5; 64]);
    let device = RosterDevice::new(b"leaf", &login_key.public_key(), "phone".into(), 1);
    let start = DeviceLoginStart::new(NETWORK, account(1), device.id());
    let roster = Roster::sign(&root_key(1, 0), NETWORK, account(1), 1, 1, vec![device]).unwrap();
    Scene {
        login_key,
        roster,
        start,
        challenge: DeviceLoginChallenge {
            server: ServerId::from_bytes([1; 16]),
            recovery_epoch: RecoveryEpoch::from_bytes([2; 16]),
            time: 3,
            challenge: [4; 32],
        },
        binding: [5; 32],
    }
}

#[test]
fn a_device_logs_in() {
    assert_eq!(CHANNEL_BINDING_LABEL, "EXPORTER-ARC-device-login");
    let scene = scene();
    let finish = scene
        .login()
        .finish(&scene.login_key, &scene.roster)
        .unwrap();
    let bytes = finish.encode().unwrap();
    let received = DeviceLoginFinish::decode(&bytes).unwrap();
    let roster = Roster::open(&received.roster, NETWORK).unwrap();
    let device = roster.device(scene.start.device).unwrap();
    assert_eq!(
        scene.login().signer(&received, NETWORK).unwrap(),
        device.login_hash
    );

    // The signed content, written down by hand.
    let content = [
        &[0, 1][..],
        &[7; 32],
        account(1).random().as_bytes(),
        device.id().as_bytes(),
        &[1; 16],
        &[2; 16],
        &[0, 0, 0, 0, 0, 0, 0, 3],
        &[4; 32],
        &[5; 32],
    ]
    .concat();
    let key = PublicKey::from_slice(&bytes[..1_984]).unwrap();
    let signature = Signature::from_slice(&bytes[1_984..1_984 + 3_373]).unwrap();
    verify(&key, SignatureDomain::DeviceLogin, &content, &signature).unwrap();
}

#[test]
fn a_signature_works_nowhere_else() {
    let good = scene();
    let finish = good.login().finish(&good.login_key, &good.roster).unwrap();
    let refused = |scene: &Scene, finish: &DeviceLoginFinish, network| {
        scene.login().signer(finish, network) == Err(CryptoError::AuthenticationFailed)
    };
    assert!(!refused(&good, &finish, NETWORK));

    type Change = fn(&mut Scene);
    let changes: [Change; 8] = [
        |scene| scene.start.network = NetworkId::from_bytes([8; 32]),
        |scene| scene.start.account = account(2),
        |scene| scene.start.device = DeviceId::from_bytes([9; 16]),
        |scene| scene.challenge.server = ServerId::from_bytes([9; 16]),
        |scene| scene.challenge.recovery_epoch = RecoveryEpoch::from_bytes([9; 16]),
        |scene| scene.challenge.time = 9,
        |scene| scene.challenge.challenge = [9; 32],
        |scene| scene.binding = [9; 32],
    ];
    for (number, change) in changes.into_iter().enumerate() {
        let mut other = scene();
        change(&mut other);
        assert!(refused(&other, &finish, NETWORK), "change {number}");
    }

    // A device of another network, although everything in the login fits together.
    let elsewhere = NetworkId::from_bytes([8; 32]);
    assert!(refused(&good, &finish, elsewhere));
    // Another key can sign too, but the roster does not list it.
    let other_key = SigningKey::from_seed(&[6; 64]);
    let other = good.login().finish(&other_key, &good.roster).unwrap();
    let signer = good.login().signer(&other, NETWORK).unwrap();
    assert_eq!(signer, other_key.public_key().fingerprint());
    assert_ne!(signer, good.login_key.public_key().fingerprint());

    // The right key with a signature of another key or for another purpose, and a changed one.
    let bytes = finish.encode().unwrap();
    let with_signature = |signature: &[u8]| {
        let bytes = [&bytes[..1_984], signature, &bytes[1_984 + 3_373..]].concat();
        DeviceLoginFinish::decode(&bytes).unwrap()
    };
    let content = [
        &good.start.encode().unwrap()[..],
        &good.challenge.encode().unwrap(),
        &good.binding,
    ]
    .concat();
    let make = |key, domain| *sign(key, domain, &content).unwrap().as_bytes();
    let right = make(&good.login_key, SignatureDomain::DeviceLogin);
    assert!(!refused(&good, &with_signature(&right), NETWORK));
    let mut changed = right;
    changed[100] ^= 1;
    for signature in [
        make(&other_key, SignatureDomain::DeviceLogin),
        make(&good.login_key, SignatureDomain::AccountRoster),
        changed,
        [0; 3_373],
    ] {
        assert!(refused(&good, &with_signature(&signature), NETWORK));
    }
}
