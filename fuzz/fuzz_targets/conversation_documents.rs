#![forbid(unsafe_code)]
#![no_main]

//! What people and devices show each other: policies, rosters, credentials, the messages of a
//! link and of a device login, and the code that a person types. The first byte selects one.

use agenc_relay_conversations::Encoded;
use agenc_relay_conversations::identity::{Credential, Roster, RosterDevice};
use agenc_relay_conversations::link::{LEAF_KEY_BYTES, LinkApproval, LinkRequest, LinkSecret};
use agenc_relay_conversations::login::{DeviceLoginChallenge, DeviceLoginFinish, DeviceLoginStart};
use agenc_relay_conversations::policy::ConversationPolicy;
use agenc_relay_crypto::SigningKey;
use agenc_relay_types::{AccountRandomId, NetworkId};
use libfuzzer_sys::fuzz_target;

const NETWORK: NetworkId = NetworkId::from_bytes([7; 32]);
/// Two hashes, a letter that is also the length of the name, and a time.
const DEVICE_BYTES: usize = 73;

const CHECKS: [fn(&[u8]); 10] = [
    check_policy,
    check_roster,
    check_signed_roster,
    check_credential,
    check_link_code,
    check_encoding::<LinkRequest>,
    check_encoding::<LinkApproval>,
    check_encoding::<DeviceLoginStart>,
    check_encoding::<DeviceLoginChallenge>,
    check_encoding::<DeviceLoginFinish>,
];

fuzz_target!(|data: &[u8]| {
    if let Some((&selector, input)) = data.split_first() {
        CHECKS[usize::from(selector) % CHECKS.len()](input);
    }
});

fn check_encoding<T: Encoded>(input: &[u8]) {
    if let Ok(message) = T::decode(input) {
        assert_eq!(message.encode().as_deref(), Ok(input));
    }
}

fn check_policy(input: &[u8]) {
    let Ok(policy) = ConversationPolicy::decode(input) else {
        return;
    };
    assert_eq!(policy.encode().as_deref(), Ok(input));
    let named = policy.principals();
    assert!(named.is_sorted());
    for principal in &named {
        assert!(policy.admits(principal));
        assert_eq!(policy.named(principal.account), Some(*principal));
        assert!(policy.may_post(principal) || !policy.is_admin(principal));
        assert!(policy.may_be_replaced_by(principal.account) || !policy.is_admin(principal));
    }
    assert!(policy.can_go_on(|_| true) && !policy.can_go_on(|_| false));
    assert!(policy.may_become(&policy));
}

/// The input is a roster with its signature.
fn check_roster(input: &[u8]) {
    if let Ok(roster) = Roster::open(input, NETWORK) {
        assert_eq!(roster.as_bytes(), input);
    }
}

/// The input is the number, the time and the devices of a roster that is signed here.
fn check_signed_roster(input: &[u8]) {
    let Some((header, devices)) = input.split_first_chunk::<16>() else {
        return;
    };
    let (number, issued_at) = header.split_at(8);
    let read_u64 = |bytes: &[u8]| {
        bytes
            .iter()
            .fold(0, |sum, byte| sum << 8 | u64::from(*byte))
    };
    let roster = Roster::sign(
        &SigningKey::from_seed(&[9; 64]),
        NETWORK,
        AccountRandomId::from_bytes([1; 16]).to_account_id(),
        read_u64(number),
        read_u64(issued_at),
        devices.chunks(DEVICE_BYTES).filter_map(device).collect(),
    );
    let Ok(roster) = roster else {
        return;
    };
    let opened = Roster::open(roster.as_bytes(), NETWORK);
    assert!(opened.is_ok_and(|opened| opened == roster));
    assert!(roster.compare_at_client(&roster.known()).is_ok());
}

fn device(bytes: &[u8]) -> Option<RosterDevice> {
    let (leaf_hash, rest) = bytes.split_first_chunk()?;
    let (login_hash, rest) = rest.split_first_chunk()?;
    let (letter, time) = rest.split_first()?;
    Some(RosterDevice {
        leaf_hash: *leaf_hash,
        login_hash: *login_hash,
        name: char::from(*letter).to_string().repeat(usize::from(*letter)),
        added_at: time.iter().map(|byte| u64::from(*byte)).sum(),
    })
}

/// The input is a leaf key and a credential.
fn check_credential(input: &[u8]) {
    let Some((leaf_key, credential)) = input.split_at_checked(LEAF_KEY_BYTES) else {
        return;
    };
    check_encoding::<Credential>(credential);
    if let Ok(credential) = Credential::decode(credential)
        && let Ok(device) = credential.verify(NETWORK, leaf_key)
    {
        assert_eq!(device, credential.device(leaf_key));
    }
}

/// Every code that a person can type names the same link as its exact form.
fn check_link_code(input: &[u8]) {
    let Ok(typed) = std::str::from_utf8(input) else {
        return;
    };
    let Ok(secret) = LinkSecret::parse(typed) else {
        return;
    };
    let code = secret.code();
    let again = LinkSecret::parse(&code);
    assert!(again.is_ok_and(|again| again.id() == secret.id() && again.code() == code));
}
