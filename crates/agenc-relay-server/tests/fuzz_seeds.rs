//! The seeds in `test-data/fuzz-corpus` must reach the code their fuzz target
//! is about: each one decodes, or is refused where its name says so. The
//! storage crate checks the seeds of its own formats.

use std::collections::BTreeSet;
use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};

use agenc_relay_admin::{AdminCommand, AdminError, CanonicalCommand, parse_admin_line};
use agenc_relay_auth::{
    ACCOUNT_SERVICE_ENVELOPE_BYTES, ACCOUNT_SERVICE_RESPONSE_BYTES, AccountCreationInvite,
    AccountServiceEnvelope, AccountServiceResponse, OpaqueKe1, OpaqueKe2, OpaqueKe3,
    OpaqueRegistrationRecord, OpaqueRegistrationRequest, OpaqueRegistrationResponse,
    OpaqueServerLoginState, open_and_parse_request, open_and_parse_response,
};
use agenc_relay_client_wire::websocket_transport::{decode_client_header, parse_upgrade};
use agenc_relay_client_wire::{
    ServerFramedLine, ServerStreamFramer, WebSocketSubprotocol, WebSocketWire,
    parse_server_message, parse_server_tags,
};
use agenc_relay_config::{Config, PathResolver, ValidationDepth};
use agenc_relay_crypto::{
    ACCOUNT_HPKE_REQUEST_PLAINTEXT_BYTES, ACCOUNT_HPKE_RESPONSE_PLAINTEXT_BYTES,
    AccountHpkePrivateKey, AccountHpkePublicKey, AccountRequestBinding, Ed25519PublicKey,
    Ed25519Signature, SealedStorageRecord, SignatureDomain, open_account_request,
    seal_account_request, verify_canonical,
};
use agenc_relay_federation_wire::{
    DecodeBudget, FederationFragment, FederationFrame, FederationLine, SCHEMA_REGISTRY,
    SchemaObject,
};
use agenc_relay_types::{
    AccountServiceMessageKind, AccountServiceResponseKind, NetworkId, RecoveryEpoch, RequestId,
};

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

fn repository() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn names(directory: &Path) -> TestResult<BTreeSet<String>> {
    fs::read_dir(directory)?
        .map(|entry| Ok(entry?.file_name().to_string_lossy().into_owned()))
        .collect()
}

/// The seeds of one target, by name.
struct Seeds {
    directory: PathBuf,
}

impl Seeds {
    /// Opens the seeds of `target`, which must be exactly `expected`.
    fn of(target: &str, expected: &[&str]) -> TestResult<Self> {
        let directory = repository().join("test-data/fuzz-corpus").join(target);
        assert_eq!(
            names(&directory)?,
            expected.iter().map(|name| (*name).to_owned()).collect(),
            "seeds of {target}"
        );
        Ok(Self { directory })
    }

    fn read(&self, name: &str) -> TestResult<Vec<u8>> {
        Ok(fs::read(self.directory.join(name))?)
    }

    fn text(&self, name: &str) -> TestResult<String> {
        Ok(String::from_utf8(self.read(name)?)?)
    }

    /// The body of a seed whose first byte must be `selector`.
    fn selected(&self, name: &str, selector: u8) -> TestResult<Vec<u8>> {
        let bytes = self.read(name)?;
        let (&first, body) = bytes.split_first().ok_or("empty seed")?;
        assert_eq!(first, selector, "{name}");
        Ok(body.to_vec())
    }
}

fn exact<const SIZE: usize>(body: Vec<u8>) -> TestResult<[u8; SIZE]> {
    let length = body.len();
    body.try_into()
        .map_err(|_| format!("a seed body has {length} bytes instead of {SIZE}").into())
}

fn zero_padded<const SIZE: usize>(mut body: Vec<u8>) -> TestResult<[u8; SIZE]> {
    assert!(body.len() <= SIZE);
    body.resize(SIZE, 0);
    exact(body)
}

#[test]
fn every_fuzz_target_has_seeds_in_a_directory_of_its_name() -> TestResult {
    let targets: BTreeSet<String> = names(&repository().join("fuzz/fuzz_targets"))?
        .iter()
        .map(|name| name.trim_end_matches(".rs").to_owned())
        .collect();
    let corpus = repository().join("test-data/fuzz-corpus");
    let mut directories = names(&corpus)?;
    directories.remove("README.md");
    assert_eq!(directories, targets);
    for target in targets {
        assert!(!names(&corpus.join(&target))?.is_empty(), "{target}");
    }
    Ok(())
}

#[test]
fn account_service_seeds_decode() -> TestResult {
    let seeds = Seeds::of(
        "account_service_envelope",
        &[
            "login-challenge",
            "login-complete",
            "login-finish",
            "login-start",
            "request-envelope",
            "response-envelope",
        ],
    )?;
    let envelope = exact::<ACCOUNT_SERVICE_ENVELOPE_BYTES>(seeds.selected("request-envelope", 0)?)?;
    AccountServiceEnvelope::parse(envelope)?;
    let response =
        exact::<ACCOUNT_SERVICE_RESPONSE_BYTES>(seeds.selected("response-envelope", 1)?)?;
    AccountServiceResponse::parse(response)?;

    let private_key = AccountHpkePrivateKey::from_bytes([7; 32])?;
    let public_key = private_key.public_key()?;
    let network = NetworkId::from_bytes([1; 32]);
    let epoch = RecoveryEpoch::from_bytes([2; 16]);
    let binding = |kind| {
        AccountRequestBinding::new(
            network,
            epoch,
            public_key.key_id(),
            RequestId::from_bytes([3; 16]),
            kind,
        )
    };
    for (name, selector, kind) in [
        ("login-start", 4, AccountServiceMessageKind::OpaqueAuthStart),
        (
            "login-finish",
            5,
            AccountServiceMessageKind::OpaqueAuthFinish,
        ),
    ] {
        let plaintext =
            zero_padded::<ACCOUNT_HPKE_REQUEST_PLAINTEXT_BYTES>(seeds.selected(name, selector)?)?;
        let (sealed, _token) = seal_account_request(public_key, binding(kind), &plaintext)?;
        let envelope = AccountServiceEnvelope::from_sealed(sealed)?;
        let _opened = open_and_parse_request(&private_key, epoch, network, kind, &envelope)
            .map_err(|error| format!("{name}: {error}"))?;
    }
    for (name, selector, kind, response_kind) in [
        (
            "login-challenge",
            10,
            AccountServiceMessageKind::OpaqueAuthStart,
            AccountServiceResponseKind::OpaqueAuthChallenge,
        ),
        (
            "login-complete",
            11,
            AccountServiceMessageKind::OpaqueAuthFinish,
            AccountServiceResponseKind::OpaqueAuthComplete,
        ),
    ] {
        let request = [0; ACCOUNT_HPKE_REQUEST_PLAINTEXT_BYTES];
        let (sealed, open_token) = seal_account_request(public_key, binding(kind), &request)?;
        let (_request, seal_token) = open_account_request(
            &private_key,
            binding(kind),
            sealed.encapsulated_key(),
            sealed.ciphertext(),
        )?;
        let plaintext =
            zero_padded::<ACCOUNT_HPKE_RESPONSE_PLAINTEXT_BYTES>(seeds.selected(name, selector)?)?;
        let response = AccountServiceResponse::from_sealed(seal_token.seal_response(
            0,
            response_kind,
            &plaintext,
        )?)?;
        open_and_parse_response(open_token, &response)
            .map_err(|error| format!("{name}: {error}"))?;
    }
    Ok(())
}

#[test]
fn crypto_wrapper_seeds_decode() -> TestResult {
    let seeds = Seeds::of(
        "crypto_wrappers",
        &[
            "account-service-public-key",
            "changed-signed-content",
            "creation-invite",
            "ke1",
            "ke2",
            "ke3",
            "registration-record",
            "registration-request",
            "registration-response",
            "sealed-storage-record",
            "server-login-state",
        ],
    )?;
    OpaqueRegistrationRequest::from_bytes(exact(seeds.selected("registration-request", 0)?)?)?;
    OpaqueRegistrationResponse::from_bytes(exact(seeds.selected("registration-response", 1)?)?)?;
    OpaqueRegistrationRecord::from_bytes(exact(seeds.selected("registration-record", 2)?)?)?;
    OpaqueKe1::from_bytes(exact(seeds.selected("ke1", 3)?)?)?;
    OpaqueKe2::from_bytes(exact(seeds.selected("ke2", 4)?)?)?;
    OpaqueKe3::from_bytes(exact(seeds.selected("ke3", 5)?)?)?;
    OpaqueServerLoginState::from_persisted_bytes(exact(seeds.selected("server-login-state", 6)?)?)?;
    AccountCreationInvite::parse(&exact(seeds.selected("creation-invite", 7)?)?)?;

    let signed = seeds.selected("changed-signed-content", 8)?;
    let (key, signed) = signed.split_first_chunk::<32>().ok_or("no public key")?;
    let (signature, content) = signed.split_first_chunk::<64>().ok_or("no signature")?;
    let key = Ed25519PublicKey::from_bytes(*key)?;
    let signature = Ed25519Signature::from_bytes(*signature);
    let mut original = content.to_vec();
    if let Some(last) = original.last_mut() {
        *last ^= 1;
    }
    let domain = SignatureDomain::AccountCreationInvite;
    verify_canonical(key, domain, &original, signature)?;
    assert!(verify_canonical(key, domain, content, signature).is_err());

    SealedStorageRecord::from_bytes(seeds.selected("sealed-storage-record", 9)?)?;
    AccountHpkePublicKey::from_bytes(exact(seeds.selected("account-service-public-key", 10)?)?)?;
    Ok(())
}

#[test]
fn administrative_line_seeds_decode() -> TestResult {
    let seeds = Seeds::of("admin_command", &["die-confirmed", "rehash", "unsigned"])?;
    for (name, confirmed) in [("rehash", false), ("die-confirmed", true)] {
        let bytes = seeds.read(name)?;
        let line = parse_admin_line(&bytes)?;
        assert_eq!(line.confirmation().is_some(), confirmed, "{name}");
        AdminCommand::parse(CanonicalCommand::check(line.command())?)?;
    }
    assert!(matches!(
        parse_admin_line(&seeds.read("unsigned")?),
        Err(AdminError::Tag)
    ));
    Ok(())
}

#[test]
fn configuration_seeds_decode() -> TestResult {
    let seeds = Seeds::of("config_document", &["public", "unknown-root"])?;
    let parse =
        |text: &str| Config::parse_text(text, &PathResolver::none(), ValidationDepth::Document);
    parse(&seeds.text("public")?)?;
    assert!(parse(&seeds.text("unknown-root")?).is_err());
    Ok(())
}

#[test]
fn federation_object_seeds_decode() -> TestResult {
    let schemas = [
        "FederationEvent",
        "FederationHello",
        "FederationOrigin",
        "FederationProjectionEntry",
        "FederationRequest",
        "FederationResult",
        "event.session_hidden",
        "operation.join",
    ];
    let seeds = Seeds::of("federation_object", &schemas)?;
    for name in schemas {
        let index = SCHEMA_REGISTRY
            .iter()
            .position(|schema| schema.name == name)
            .ok_or_else(|| format!("{name} is not a schema"))?;
        let body = seeds.selected(name, u8::try_from(index)?)?;
        SchemaObject::decode_exact(name, &body, &mut DecodeBudget::new(1 << 20, 1 << 16))
            .map_err(|error| format!("{name}: {error}"))?;
    }
    Ok(())
}

#[test]
fn federation_fragment_seeds_decode() -> TestResult {
    let seeds = Seeds::of(
        "federation_fragment",
        &[
            "ack-line",
            "origin-fragment-tag",
            "origin-object-bytes",
            "resume-line",
        ],
    )?;
    let peer = "core.example";
    for name in ["ack-line", "resume-line"] {
        let text = String::from_utf8(seeds.selected(name, 0)?)?;
        let mut words = text.split(' ');
        let prefix = words.next().and_then(|word| word.strip_prefix(':'));
        let command = words.next().ok_or("no command")?;
        let parameters: Vec<&str> = words.collect();
        FederationFrame::parse(FederationLine::new(prefix, &[], command, &parameters), peer)
            .map_err(|error| format!("{name}: {error}"))?;
    }
    FederationFragment::parse(&String::from_utf8(
        seeds.selected("origin-fragment-tag", 1)?,
    )?)?;
    SchemaObject::decode_exact(
        "FederationOrigin",
        &seeds.selected("origin-object-bytes", 1)?,
        &mut DecodeBudget::new(1 << 20, 1 << 16),
    )?;
    Ok(())
}

#[test]
fn server_line_seeds_decode() -> TestResult {
    let streams = [
        ("seed-labeled-batch", 5),
        ("seed-maximal-tag-section", 1),
        ("seed-standard-replies", 4),
        ("seed-tagged-privmsg", 2),
        ("seed-welcome-burst", 6),
    ];
    let mut expected = vec!["seed-malformed", "seed-tag-section"];
    expected.extend(streams.map(|(name, _)| name));
    let seeds = Seeds::of("server_framing", &expected)?;
    for (name, lines) in streams {
        let mut decoded = 0;
        let mut failed = None;
        let mut framer = ServerStreamFramer::new()?;
        framer.feed(&seeds.read(name)?, |line| {
            decoded += 1;
            failed = failed.or(parse_server_message(line).err());
        })?;
        framer.finish()?;
        assert_eq!((decoded, failed), (lines, None), "{name}");
    }
    let malformed = seeds.text("seed-malformed")?;
    for line in malformed.split_terminator("\r\n") {
        let accepted =
            ServerFramedLine::new(line).is_ok_and(|line| parse_server_message(line).is_ok());
        assert!(!accepted, "{line:?} must be refused");
    }
    parse_server_tags(&seeds.text("seed-tag-section")?)?;
    Ok(())
}

#[test]
fn websocket_transport_seeds_decode() -> TestResult {
    let frames = Seeds::of(
        "wss_frame",
        &["masked-ping", "masked-text", "oversized-header"],
    )?;
    for name in ["masked-ping", "masked-text"] {
        let bytes = frames.read(name)?;
        let header = decode_client_header(&bytes)?.ok_or("incomplete header")?;
        let payload = bytes.get(header.header_bytes()..).ok_or("no payload")?;
        let mut wire = WebSocketWire::new(WebSocketSubprotocol::TextIrcv3)?;
        assert!(wire.accept(header.frame(payload)?)?.is_some(), "{name}");
    }
    assert!(decode_client_header(&frames.read("oversized-header")?).is_err());

    let upgrades = Seeds::of("wss_upgrade", &["bad-fold", "valid-upgrade"])?;
    assert!(parse_upgrade(&upgrades.read("valid-upgrade")?)?.is_some());
    assert!(parse_upgrade(&upgrades.read("bad-fold")?).is_err());
    Ok(())
}
