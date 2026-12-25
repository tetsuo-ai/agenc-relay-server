#![forbid(unsafe_code)]
#![allow(clippy::expect_used, clippy::indexing_slicing, clippy::unwrap_used)]

//! Writes the seeds that are not plain text: keys, signatures, sealed messages, invitations, audit
//! events and federation objects.
//!
//! ```text
//! cargo run -p agenc-relay-testkit --example relay-seeds -- test-data/fuzz-corpus
//! ```
//!
//! Signatures and sealed messages contain random numbers, so no two runs write the same bytes. The
//! test `fuzz_seeds` checks the seeds that are committed.

#[path = "../tests/federation_codec/vectors.rs"]
mod vectors;

use std::fs;
use std::path::PathBuf;

use agenc_relay_admin::{
    AdminAuditEvent, AdminAuditEventTbs, AdminAuditPhase, AdminCommandTbs, AdminLine,
    AdminSessionId, AuditEvent, ConfirmationToken, MaintenanceAuditEvent, MaintenanceAuditEventTbs,
    MaintenanceAuditPosition, MaintenanceAuditScope, MaintenanceKeyState, MaintenanceOperation,
    MaintenanceTransition, RelayIdentity, SignedCommand,
};
use agenc_relay_auth::{AccountCreationInvite, OpaqueServer};
use agenc_relay_client_support::endpoint::{DnsEndpoint, DnsName, OnionAddress, OnionEndpoint};
use agenc_relay_client_support::onboarding::OnboardingDescriptor;
use agenc_relay_crypto::{InvitationKey, SealingKey, SignatureDomain, SigningKey, seal, sign};
use agenc_relay_federation_wire::{SCHEMA_REGISTRY, federation_object_id, split_fragments};
use agenc_relay_types::{
    DatabaseId, InviteId, NetworkId, OperatorId, RecoveryEpoch, ServerId, ServerIncarnation,
    ServerName, UtcSecond,
};

const NETWORK: NetworkId = NetworkId::from_bytes([1; 32]);
const NOW: u64 = 1_900_000_000;
/// An element of the group in which passwords are proved: its base point.
const ELEMENT: [u8; 32] = [
    0xe2, 0xf2, 0xae, 0x0a, 0x6a, 0xbc, 0x4e, 0x71, 0xa8, 0x84, 0xa9, 0x61, 0xc5, 0x00, 0x51, 0x5f,
    0x58, 0xe3, 0x0b, 0x6a, 0xa5, 0x82, 0xdd, 0x8d, 0xb6, 0xa6, 0x59, 0x45, 0xe0, 0x8d, 0x2d, 0x76,
];

const LOGIN: &[u8] = b"\x03ann";
const TRANSACTION: [u8; 16] = [1; 16];

/// A name and the bytes.
type Seed = (&'static str, Vec<u8>);

fn main() {
    let corpus = std::env::args_os().nth(1).expect("the corpus directory");
    for (target, seeds) in [
        ("account_service_envelope", account_messages()),
        ("admin_command", admin_commands()),
        ("crypto_wrappers", crypto_wrappers()),
        ("federation_fragment", federation_fragments()),
        ("federation_object", federation_objects()),
        ("invitation_text", invitation_texts()),
    ] {
        let directory = PathBuf::from(&corpus).join(target);
        fs::create_dir_all(&directory).unwrap();
        for (name, bytes) in seeds {
            fs::write(directory.join(name), bytes).unwrap();
        }
    }
}

/// A seed whose first byte says what the target does with the rest.
fn selected(selector: u8, name: &'static str, parts: &[&[u8]]) -> Seed {
    (name, [&[selector], parts.concat().as_slice()].concat())
}

/// The messages with which a password is registered and proved. Their group elements are valid.
struct Password {
    response: Vec<u8>,
    record: Vec<u8>,
    ke1: Vec<u8>,
    ke2: Vec<u8>,
    ke3: Vec<u8>,
}

fn password() -> Password {
    Password {
        response: [ELEMENT, ELEMENT].concat(),
        record: [ELEMENT.as_slice(), &[10; 160]].concat(),
        ke1: [ELEMENT, [11; 32], ELEMENT].concat(),
        ke2: [ELEMENT.as_slice(), &[12; 192], &ELEMENT, &[13; 64]].concat(),
        ke3: vec![14; 64],
    }
}

fn invitation() -> AccountCreationInvite {
    AccountCreationInvite::issue(
        NETWORK,
        InviteId::from_bytes([5; 16]),
        UtcSecond::from_unix_seconds(NOW),
        UtcSecond::from_unix_seconds(NOW + 3_600),
        &InvitationKey::from_bytes([6; 32]),
    )
    .unwrap()
}

fn account_messages() -> Vec<Seed> {
    [
        account_requests(),
        account_answers(),
        sealed_account_messages(),
    ]
    .concat()
}

/// The contents of requests. The target seals them for the step in the first byte.
fn account_requests() -> Vec<Seed> {
    let Password {
        record, ke1, ke3, ..
    } = password();
    let (invitation, root) = (invitation(), [4; 32]);
    let create = |name, more: &[u8]| selected(0, name, &[LOGIN, &ELEMENT, more]);
    let start = |name, more: &[u8]| selected(2, name, &[LOGIN, &ke1, more]);
    let finish =
        |name, action, more: &[u8]| selected(3, name, &[&TRANSACTION, &ke3, &[action], more]);
    vec![
        create("create-start", &[]),
        create(
            "create-start-invited",
            &[&[98], invitation.expose().as_slice()].concat(),
        ),
        selected(1, "create-finish", &[&TRANSACTION, &record, &root]),
        start("login-start", &[]),
        start("login-start-new-password", &[&[32], &ELEMENT[..]].concat()),
        finish("login-finish", 0, &[]),
        finish("login-finish-new-password", 1, &record),
        finish("login-finish-new-root", 2, &root),
        finish("login-finish-delete-account", 3, &[]),
    ]
}

/// The contents of answers. The step follows from the first byte less four.
fn account_answers() -> Vec<Seed> {
    let Password { response, ke2, .. } = password();
    let (credential, account, root) = ([2; 32], [3; 16], [4; 32]);
    let challenge = |name, more: &[u8]| selected(6, name, &[&TRANSACTION, &credential, &ke2, more]);
    vec![
        selected(
            4,
            "create-challenge",
            &[&TRANSACTION, &credential, &response],
        ),
        selected(5, "create-complete", &[&[0], &account]),
        selected(5, "create-refused", &[&[1]]),
        challenge("login-challenge", &[]),
        challenge(
            "login-challenge-new-password",
            &[&[64], response.as_slice()].concat(),
        ),
        selected(7, "login-complete", &[&[0], &account, &root, &[0; 7], &[9]]),
        selected(7, "login-refused", &[&[1]]),
    ]
}

/// A request to log in and an answer as they are sent. The target expects another step.
fn sealed_account_messages() -> Vec<Seed> {
    let recipient = SealingKey::from_bytes([7; 32]).public_key().unwrap();
    let context = |direction| {
        let label = format!("agenc-chat account login start {direction} v1");
        [label.as_bytes(), NETWORK.as_bytes()].concat()
    };
    let content = [LOGIN, &password().ke1, &[0; 412]].concat();
    let (request, reply) = seal(&recipient, &context("request"), &content).unwrap();
    let answer = reply.seal(&context("answer"), &[0; 512]).unwrap();
    vec![
        selected(8, "request-envelope", &[&request]),
        selected(8, "response-envelope", &[&answer]),
    ]
}

fn crypto_wrappers() -> Vec<Seed> {
    let Password {
        response,
        record,
        ke1,
        ke2,
        ke3,
    } = password();
    let key = SigningKey::from_seed(&[15; 64]);
    let public_key = key.public_key();
    let signature = sign(&key, SignatureDomain::AccountRoster, b"content").unwrap();
    let sealing_key = SealingKey::from_bytes([7; 32]).public_key().unwrap();
    let (sealed, _) = seal(&sealing_key, b"another context", b"content").unwrap();
    let password_server = OpaqueServer::generate().unwrap();
    vec![
        selected(0, "registration-request", &[&ELEMENT]),
        selected(1, "registration-response", &[&response]),
        selected(2, "registration-record", &[&record]),
        selected(3, "ke1", &[&ke1]),
        selected(4, "ke2", &[&ke2]),
        selected(5, "ke3", &[&ke3]),
        selected(6, "password-server", &[&*password_server.expose()]),
        selected(7, "public-key", &[public_key.as_bytes()]),
        selected(
            8,
            "changed-signed-content",
            &[public_key.as_bytes(), signature.as_bytes(), b"Content"],
        ),
        selected(9, "sealing-public-key", &[sealing_key.as_bytes()]),
        selected(10, "sealed-in-another-context", &[&sealed]),
        selected(11, "sealed-storage-record", &[&[9; 40]]),
    ]
}

/// Lines, two of them signed, a command as somebody types it, and events of the audit log.
fn admin_commands() -> Vec<Seed> {
    let operator = SigningKey::from_seed(&[16; 64]);
    let relay = RelayIdentity {
        network_id: NETWORK,
        server_id: ServerId::from_bytes([2; 16]),
    };
    let command = AdminCommandTbs {
        relay,
        session_id: AdminSessionId::from_bytes([17; 32]),
        counter: 3,
        confirmation_token_hash: None,
        command: "REHASH :new certificate".into(),
    };
    let signature = command.sign(&operator).unwrap();
    let line = |confirmation, command| AdminLine {
        counter: 3,
        signature: signature.clone(),
        confirmation,
        command,
    };
    let token = ConfirmationToken::from_bytes([18; 16]);
    vec![
        ("unsigned", b"REHASH\r\n".to_vec()),
        ("rehash", line(None, &command.command).render().into_bytes()),
        (
            "die-confirmed",
            line(Some(token), "DIE :planned maintenance")
                .render()
                .into_bytes(),
        ),
        (
            "typed-command",
            b"account  suspend a_AQEBAQEBAQEBAQEBAQEBAQ 3600 spam".to_vec(),
        ),
        (
            "admin-event",
            admin_event(SignedCommand {
                operator_id: OperatorId::from_bytes([19; 16]),
                operator_key_fingerprint: operator.public_key().fingerprint(),
                signature: signature.clone(),
                tbs: command.clone(),
            })
            .encode(),
        ),
        ("maintenance-event", maintenance_event(relay).encode()),
    ]
}

fn audit_key() -> SigningKey {
    SigningKey::from_seed(&[20; 64])
}

fn admin_event(command: SignedCommand) -> AuditEvent {
    let content = AdminAuditEventTbs {
        audit_key_fingerprint: audit_key().public_key().fingerprint(),
        audit_sequence: 0,
        created_at: NOW,
        phase: AdminAuditPhase::Intent,
        previous_event_hash: [0; 32],
        command,
    };
    AuditEvent::Admin(AdminAuditEvent::sign(content, &audit_key()).unwrap())
}

fn maintenance_event(relay: RelayIdentity) -> AuditEvent {
    let before = MaintenanceKeyState::new(5, [21; 32], 0, [0; 32], 0).unwrap();
    let after = MaintenanceKeyState::new(6, [22; 32], 5, [21; 32], 7).unwrap();
    let content = MaintenanceAuditEventTbs {
        scope: MaintenanceAuditScope {
            relay,
            database_instance_id: DatabaseId::from_bytes([23; 16]),
            server_incarnation: ServerIncarnation::from_bytes([24; 16]),
            recovery_epoch: RecoveryEpoch::from_bytes([25; 16]),
        },
        audit_key_fingerprint: audit_key().public_key().fingerprint(),
        position: MaintenanceAuditPosition::new(1, NOW, 10, 11, [26; 32]).unwrap(),
        transition: MaintenanceTransition::new(
            MaintenanceOperation::LoginIndexRotateStart,
            before,
            after,
        )
        .unwrap(),
    };
    AuditEvent::Maintenance(MaintenanceAuditEvent::sign(content, &audit_key()).unwrap())
}

fn invitation_texts() -> Vec<Seed> {
    let dns = DnsEndpoint {
        name: DnsName::parse("chat.example").unwrap(),
        port: 6_697,
        tls_spki_sha256: Some([27; 32]),
    };
    let onion = OnionEndpoint {
        address: OnionAddress::parse(&format!("{}.onion", "a".repeat(56))).unwrap(),
        port: 6_697,
        tls_spki_sha256: [28; 32],
    };
    let both = OnboardingDescriptor {
        network_id: NETWORK,
        server_name: ServerName::parse("hub.example").unwrap(),
        dns: Some(dns),
        onion: Some(onion),
        account_service_public_key: SealingKey::from_bytes([7; 32]).public_key().unwrap(),
    };
    let onion = OnboardingDescriptor {
        dns: None,
        ..both.clone()
    };
    let invitation = invitation();
    let text = invitation.to_text(&both.render().unwrap());
    vec![
        ("invitation", invitation.expose().to_vec()),
        ("invitation-and-descriptor", text.as_bytes().to_vec()),
        ("descriptor", onion.render().unwrap().into_bytes()),
    ]
}

/// The smallest object of a schema.
fn federation_object(schema: &str) -> Vec<u8> {
    let vector = vectors::read()
        .into_iter()
        .find(|vector| vector.schema == schema);
    vector.unwrap().bytes
}

/// Objects after the places of their schemas in the registry: those with a typed form, and one of
/// each kind of content.
fn federation_objects() -> Vec<Seed> {
    [
        "FederationEvent",
        "FederationHello",
        "FederationOrigin",
        "FederationProjectionEntry",
        "FederationRequest",
        "FederationResult",
        "event.session_hidden",
        "operation.command",
    ]
    .map(|name| {
        let place = SCHEMA_REGISTRY
            .iter()
            .position(|schema| schema.name == name);
        let selector = u8::try_from(place.unwrap()).unwrap();
        selected(selector, name, &[&federation_object(name)])
    })
    .into()
}

/// Lines that need no object, an object to cut into fragments, and a fragment.
fn federation_fragments() -> Vec<Seed> {
    let object = federation_object("FederationOrigin");
    let fragments = split_fragments(federation_object_id(&object), &object).unwrap();
    let text = fragments[0].to_text().unwrap();
    let id = "AQEBAQEBAQEBAQEBAQEBAQ";
    let acknowledged = format!(":core.example FACK {id} 77 {id}");
    let resumed = format!(":core.example FRESUME {id} 0 * *");
    vec![
        selected(0, "ack-line", &[acknowledged.as_bytes()]),
        selected(0, "resume-line", &[resumed.as_bytes()]),
        selected(1, "origin-object-bytes", &[&object]),
        selected(1, "origin-fragment-tag", &[text.as_str().as_bytes()]),
    ]
}
