use agenc_relay_types::{NetworkId, OpaqueCredentialId};

use super::client::{prove_password_with, register_password_with};
use super::suite::Generator;
use super::{
    OpaqueKe1, OpaqueKe2, OpaqueKe3, OpaqueRecord, OpaqueServer, PASSWORD_MAX_BYTES,
    PASSWORD_MIN_BYTES, prove_password, register_password,
};
use crate::AuthError;

const NETWORK: NetworkId = NetworkId::from_bytes([0x50; 32]);
const PASSWORD: &str = "a password for tests";

fn credential_id() -> OpaqueCredentialId {
    OpaqueCredentialId::from_bytes([0x51; 32])
}

fn register(server: &OpaqueServer, password: &str) -> Result<OpaqueRecord, AuthError> {
    let (request, registration) = register_password(password)?;
    let response = server.register(&credential_id(), &request)?;
    registration.finish(&response, &NETWORK, &credential_id())
}

/// Every message of a registration and a login, made from fixed random numbers.
///
/// Stored passwords and other implementations depend on these bytes. A change needs a new context
/// label, and ends every password that is in use.
#[test]
fn the_recorded_exchange_is_unchanged() -> Result<(), AuthError> {
    fn line(name: &str, bytes: &[u8]) -> String {
        let digits: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
        format!("{name}={digits}\n")
    }
    let numbers = |seed| Generator::from_seed([seed; 32]);

    let server = OpaqueServer::generate_with(&mut numbers(0));
    let (request, registration) = register_password_with(&mut numbers(1), PASSWORD)?;
    let response = server.register(&credential_id(), &request)?;
    let record =
        registration.finish_with(&mut numbers(2), &response, &NETWORK, &credential_id())?;
    let (ke1, proof) = prove_password_with(&mut numbers(3), PASSWORD)?;
    let (ke2, login) = server.log_in_with(
        &mut numbers(4),
        NETWORK,
        credential_id(),
        Some(&record),
        &ke1,
    )?;
    let ke3 = proof.finish_with(&mut numbers(5), &ke2, &NETWORK, &credential_id())?;
    login.finish(&ke3)?;

    let exchange = [
        line("password", PASSWORD.as_bytes()),
        line("network", NETWORK.as_bytes()),
        line(
            "credential_id",
            credential_id().expose_for_account_service(),
        ),
        line("server_keys", server.expose().as_slice()),
        line("registration_request", request.to_bytes().as_slice()),
        line("registration_response", response.to_bytes().as_slice()),
        line("record", record.to_bytes().as_slice()),
        line("ke1", ke1.to_bytes().as_slice()),
        line("ke2", ke2.to_bytes().as_slice()),
        line("ke3", ke3.to_bytes().as_slice()),
    ]
    .concat();
    let recorded = include_str!("../../../../test-data/vectors/opaque.vectors");
    let recorded: String = recorded
        .lines()
        .filter(|line| !line.starts_with('#'))
        .flat_map(|line| [line, "\n"])
        .collect();
    assert_eq!(exchange, recorded);
    Ok(())
}

#[test]
fn only_the_right_password_on_the_right_network_is_accepted() -> Result<(), AuthError> {
    let server = OpaqueServer::generate()?;
    let record = register(&server, PASSWORD)?;
    let elsewhere = NetworkId::from_bytes([0x52; 32]);
    let refused = Some(AuthError::AuthenticationFailed);
    for (password, record, network, error) in [
        (PASSWORD, Some(&record), NETWORK, None),
        ("another password", Some(&record), NETWORK, refused),
        ("short", Some(&record), NETWORK, refused),
        (PASSWORD, None, NETWORK, refused),
        (PASSWORD, Some(&record), elsewhere, refused),
    ] {
        let (ke1, proof) = prove_password(password)?;
        let (ke2, login) = server.log_in(NETWORK, credential_id(), record, &ke1)?;
        match proof.finish(&ke2, &network, &credential_id()) {
            Ok(ke3) => assert_eq!(login.finish(&ke3).err(), error),
            Err(found) => assert_eq!(Some(found), error),
        }
    }
    Ok(())
}

#[test]
fn a_proof_fits_only_its_own_login() -> Result<(), AuthError> {
    let server = OpaqueServer::generate()?;
    let record = register(&server, PASSWORD)?;
    let (ke1, proof) = prove_password(PASSWORD)?;
    let (ke2, _login) = server.log_in(NETWORK, credential_id(), Some(&record), &ke1)?;
    let ke3 = proof.finish(&ke2, &NETWORK, &credential_id())?;
    let refused = Err(AuthError::AuthenticationFailed);

    let (_, second_login) = server.log_in(NETWORK, credential_id(), Some(&record), &ke1)?;
    assert_eq!(second_login.finish(&ke3), refused);
    let (_, unknown_login) = server.log_in(NETWORK, credential_id(), None, &ke1)?;
    assert_eq!(unknown_login.finish(&ke3), refused);
    Ok(())
}

#[test]
fn the_same_password_with_other_server_keys_is_refused() -> Result<(), AuthError> {
    let record = register(&OpaqueServer::generate()?, PASSWORD)?;
    let (ke1, proof) = prove_password(PASSWORD)?;
    let (ke2, _login) =
        OpaqueServer::generate()?.log_in(NETWORK, credential_id(), Some(&record), &ke1)?;
    assert_eq!(
        proof.finish(&ke2, &NETWORK, &credential_id()).err(),
        Some(AuthError::AuthenticationFailed)
    );
    Ok(())
}

#[test]
fn keys_and_records_survive_storage() -> Result<(), AuthError> {
    let server = OpaqueServer::generate()?;
    let record = register(&server, PASSWORD)?;
    let server = OpaqueServer::from_bytes(&server.expose())?;
    let record = OpaqueRecord::from_bytes(&record.to_bytes())?;
    let (ke1, proof) = prove_password(PASSWORD)?;
    let ke1 = OpaqueKe1::from_bytes(&ke1.to_bytes())?;
    let (ke2, login) = server.log_in(NETWORK, credential_id(), Some(&record), &ke1)?;
    let ke2 = OpaqueKe2::from_bytes(&ke2.to_bytes())?;
    let ke3 = proof.finish(&ke2, &NETWORK, &credential_id())?;
    login.finish(&OpaqueKe3::from_bytes(&ke3.to_bytes())?)
}

#[test]
fn a_reflected_or_undecodable_answer_is_malformed() -> Result<(), AuthError> {
    let server = OpaqueServer::generate()?;
    let (ke1, proof) = prove_password(PASSWORD)?;
    let (ke2, _login) = server.log_in(NETWORK, credential_id(), None, &ke1)?;
    let mut reflected = ke2.to_bytes();
    reflected[..32].copy_from_slice(&ke1.to_bytes()[..32]);
    let reflected = OpaqueKe2::from_bytes(&reflected)?;
    assert_eq!(
        proof.finish(&reflected, &NETWORK, &credential_id()).err(),
        Some(AuthError::InvalidEncoding)
    );
    let mut undecodable = ke2.to_bytes();
    undecodable[..32].fill(0xff);
    assert!(OpaqueKe2::from_bytes(&undecodable).is_err());
    Ok(())
}

#[test]
fn password_lengths_are_checked_in_bytes() {
    let too_long = "x".repeat(PASSWORD_MAX_BYTES + 1);
    for (password, valid) in [
        ("x".repeat(PASSWORD_MIN_BYTES - 1), false),
        ("x".repeat(PASSWORD_MIN_BYTES), true),
        ("é".repeat(PASSWORD_MIN_BYTES / 2), true),
        ("x".repeat(PASSWORD_MAX_BYTES), true),
        (too_long.clone(), false),
    ] {
        assert_eq!(register_password(&password).is_ok(), valid);
    }
    assert_eq!(
        prove_password(&too_long).err(),
        Some(AuthError::InvalidPassword)
    );
}
