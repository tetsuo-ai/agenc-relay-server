//! Seeds about accounts: sealed messages, keys and invitations.

use agenc_relay_auth::{
    AccountCreationInvite, AccountRequest, AccountStep, OpaqueKe1, OpaqueKe2, OpaqueKe3,
    OpaqueRecord, OpaqueRegistrationRequest, OpaqueRegistrationResponse, OpaqueServer,
};
use agenc_relay_client_support::onboarding::OnboardingDescriptor;
use agenc_relay_crypto::{
    PUBLIC_KEY_BYTES, PublicKey, SIGNATURE_BYTES, SealedStorageRecord, SealingKey,
    SealingPublicKey, Signature, SignatureDomain, open, seal, verify,
};
use agenc_relay_types::NetworkId;

use crate::{check, seeds};

const NETWORK: NetworkId = NetworkId::from_bytes([1; 32]);
const STEPS: [(AccountStep, &str); 4] = [
    (AccountStep::CreateStart, "create start"),
    (AccountStep::CreateFinish, "create finish"),
    (AccountStep::LoginStart, "login start"),
    (AccountStep::LoginFinish, "login finish"),
];

fn key() -> SealingKey {
    SealingKey::from_bytes([7; 32])
}

fn context(step: usize, direction: &str) -> Vec<u8> {
    let label = format!("agenc-chat account {} {direction} v1", STEPS[step].1);
    [label.as_bytes(), NETWORK.as_bytes()].concat()
}

/// Whether the content of a request can be read once it is sealed.
fn is_request(step: usize, content: &[u8]) -> bool {
    let recipient = key().public_key().unwrap();
    let (sealed, _) = seal(&recipient, &context(step, "request"), &filled(content)).unwrap();
    AccountRequest::open(NETWORK, STEPS[step].0, &key(), &sealed).is_ok()
}

/// Whether a client that has sent this request can read the content as the answer.
fn is_answer(step: usize, request: &[u8], content: &[u8]) -> bool {
    let recipient = key().public_key().unwrap();
    let (sealed, _) = seal(&recipient, &context(step, "request"), &filled(request)).unwrap();
    let (request, _) = AccountRequest::open(NETWORK, STEPS[step].0, &key(), &sealed).unwrap();
    let (sealed, opener) = request.seal(NETWORK, &recipient).unwrap();
    let (_, reply) = open(&key(), &context(step, "request"), &sealed).unwrap();
    let answer = reply.seal(&context(step, "answer"), &filled(content));
    opener.open(&answer.unwrap()).is_ok()
}

fn filled(content: &[u8]) -> Vec<u8> {
    let mut content = content.to_vec();
    content.resize(512, 0);
    content
}

#[test]
fn contents_of_account_messages_can_be_read() {
    let requests = seeds("account_service_envelope");
    let request_of = |step: u8| {
        let mut requests = requests.values();
        &requests.find(|seed| seed[0] == step).unwrap()[1..]
    };
    let refused = ["request-envelope", "response-envelope"];
    check("account_service_envelope", &refused, |_, seed| {
        let (step, content) = (usize::from(seed[0] % 4), &seed[1..]);
        match seed[0] / 4 {
            0 => is_request(step, content),
            1 => is_answer(step, request_of(seed[0] % 4), content),
            _ => AccountRequest::open(NETWORK, STEPS[step].0, &key(), content).is_ok(),
        }
    });
}

fn is_signed(seed: &[u8]) -> bool {
    let (public_key, rest) = seed.split_at(PUBLIC_KEY_BYTES);
    let (signature, content) = rest.split_at(SIGNATURE_BYTES);
    let public_key = PublicKey::from_slice(public_key).unwrap();
    let signature = Signature::from_slice(signature).unwrap();
    verify(
        &public_key,
        SignatureDomain::AccountRoster,
        content,
        &signature,
    )
    .is_ok()
}

#[test]
fn keys_and_password_messages_can_be_read() {
    let refused = ["changed-signed-content", "sealed-in-another-context"];
    check("crypto_wrappers", &refused, |_, seed| {
        let content = &seed[1..];
        match seed[0] {
            0 => OpaqueRegistrationRequest::from_bytes(content.try_into().unwrap()).is_ok(),
            1 => OpaqueRegistrationResponse::from_bytes(content.try_into().unwrap()).is_ok(),
            2 => OpaqueRecord::from_bytes(content.try_into().unwrap()).is_ok(),
            3 => OpaqueKe1::from_bytes(content.try_into().unwrap()).is_ok(),
            4 => OpaqueKe2::from_bytes(content.try_into().unwrap()).is_ok(),
            5 => OpaqueKe3::from_bytes(content.try_into().unwrap()).is_ok(),
            6 => OpaqueServer::from_bytes(content.try_into().unwrap()).is_ok(),
            7 => PublicKey::from_slice(content).is_ok(),
            8 => is_signed(content),
            9 => SealingPublicKey::from_slice(content).is_ok(),
            10 => open(&key(), b"context", content).is_ok(),
            _ => SealedStorageRecord::from_slice(content).is_ok(),
        }
    });
}

#[test]
fn invitations_and_descriptors_can_be_read() {
    check("invitation_text", &[], |name, seed| {
        if name == "invitation" {
            return AccountCreationInvite::parse(seed).is_ok();
        }
        let text = std::str::from_utf8(seed).unwrap();
        let descriptor = match AccountCreationInvite::from_text(text) {
            Ok((_, descriptor)) => descriptor,
            Err(_) => text,
        };
        OnboardingDescriptor::parse(descriptor).is_ok()
    });
}
