//! What the daemon refuses to start with.

use std::fs;
use std::net::TcpListener;

use agenc_relay_auth::profile::AgencOpaqueSuite;
use agenc_relay_config::{SecretSet, ValidationDepth, encode_base64url_32, load_config};

use super::transcript::prepare_admin_tls;
use crate::support::{
    NodeFixture, TestResult, TrustPurpose, arcd, failure, protected_path_text, replace_once,
    trust_manifest, write_private,
};

#[test]
fn stopped_runtime_check_prepares_listener_tls_material() -> TestResult {
    let fixture = NodeFixture::standalone()?;
    let config = load_config(&fixture.config_path, ValidationDepth::Host)?;
    let secrets = SecretSet::load(&config)?;
    agenc_relay_runtime::daemon::check_configuration(&config, &secrets)?;

    let certificate = config
        .listeners
        .iter()
        .find_map(|listener| listener.tls.as_ref())
        .ok_or_else(|| failure("fixture has no TLS listener"))?
        .certificate_file
        .clone();
    fs::write(certificate, b"not a certificate")?;
    assert!(agenc_relay_runtime::daemon::check_configuration(&config, &secrets).is_err());
    Ok(())
}

#[test]
fn stopped_runtime_check_rejects_cross_purpose_public_identity_reuse() -> TestResult {
    let fixture = NodeFixture::standalone()?;
    let original = fs::read_to_string(&fixture.config_path)?;
    let mut document = original.clone();
    let operator_public = fixture.operator_key.public_key();
    let audit_public = fixture.configured_public_key("audit_signing_private_key_file")?;
    replace_once(
        &mut document,
        &format!(
            "signing_public_key = \"{}\"",
            encode_base64url_32(operator_public.as_bytes())
        ),
        &format!(
            "signing_public_key = \"{}\"",
            encode_base64url_32(audit_public.as_bytes())
        ),
    )?;
    fs::write(&fixture.config_path, document)?;

    let config = load_config(&fixture.config_path, ValidationDepth::Host)?;
    let secrets = SecretSet::load(&config)?;
    assert!(agenc_relay_runtime::daemon::check_configuration(&config, &secrets).is_err());

    fs::write(&fixture.config_path, &original)?;
    let config = load_config(&fixture.config_path, ValidationDepth::Host)?;
    let secrets = SecretSet::load(&config)?;
    let setup: &[u8; agenc_relay_auth::OPAQUE_SERVER_SETUP_BYTES] = secrets
        .opaque_server_setup()
        .ok_or_else(|| failure("fixture has no OPAQUE setup"))?
        .expose()
        .try_into()
        .map_err(|_| failure("fixture OPAQUE setup has the wrong length"))?;
    let parsed_setup = opaque_ke::ServerSetup::<AgencOpaqueSuite>::deserialize(setup)?;
    let opaque_public: [u8; 32] = parsed_setup
        .keypair()
        .public()
        .serialize()
        .as_slice()
        .try_into()?;
    let mut document = original;
    replace_once(
        &mut document,
        "\nlocal_uids = [",
        &format!(
            "\ncertificate_spki_sha256 = \"{}\"\nlocal_uids = [",
            encode_base64url_32(&opaque_public)
        ),
    )?;
    fs::write(&fixture.config_path, document)?;
    let config = load_config(&fixture.config_path, ValidationDepth::Host)?;
    let secrets = SecretSet::load(&config)?;
    assert!(agenc_relay_runtime::daemon::check_configuration(&config, &secrets).is_err());
    Ok(())
}

#[test]
fn stopped_runtime_check_allows_own_trust_alias_and_rejects_cross_purpose_trust() -> TestResult {
    let fixture = NodeFixture::standalone()?;
    let config = load_config(&fixture.config_path, ValidationDepth::Host)?;
    let secrets = SecretSet::load(&config)?;
    agenc_relay_runtime::daemon::check_configuration(&config, &secrets)?;

    let backup_public = fixture.configured_public_key("backup_signing_private_key_file")?;
    let manifest = trust_manifest(TrustPurpose::Audit, &[*backup_public.as_bytes()])?;
    fs::write(&config.moderation.audit_trust_manifest_file, manifest)?;
    assert!(agenc_relay_runtime::daemon::check_configuration(&config, &secrets).is_err());
    Ok(())
}

#[test]
fn stopped_runtime_check_rejects_reused_admin_and_federation_ca_identity() -> TestResult {
    let fixture = NodeFixture::standalone()?;
    let admin_tls = prepare_admin_tls(&fixture)?;
    let federation_ca = fixture.root.path().join("etc/tls/federation-reused-ca.crt");
    write_private(&federation_ca, admin_tls.operator.ca_certificate_der())?;
    fixture.replace_in_config(
        "[federation]\n",
        &format!(
            "[federation]\nprivate_ca_file = \"{}\"\n",
            protected_path_text(&federation_ca)?
        ),
    )?;

    let config = load_config(&fixture.config_path, ValidationDepth::Host)?;
    let secrets = SecretSet::load(&config)?;
    assert!(agenc_relay_runtime::daemon::check_configuration(&config, &secrets).is_err());
    Ok(())
}

#[test]
fn serve_rejects_structural_config_before_binding() -> TestResult {
    let fixture = NodeFixture::standalone()?;
    fixture.replace_in_config(
        "config_version = 1\n",
        "config_version = 1\nunknown_key = true\n",
    )?;

    let output = arcd()
        .arg("serve")
        .arg("--config")
        .arg(&fixture.config_path)
        .output()?;
    assert!(!output.status.success());
    let stderr = String::from_utf8(output.stderr)?;
    assert!(stderr.contains("configuration key is outside the closed schema"));
    assert!(!fixture.admin_socket.exists());
    let listener = TcpListener::bind(fixture.public_address)?;
    drop(listener);
    Ok(())
}

/// A listener the operating system refuses to bind must name the
/// configured address and the refusal, not a generic runtime invariant.
#[test]
fn serve_names_the_address_and_the_os_error_of_a_refused_bind() -> TestResult {
    let fixture = NodeFixture::standalone()?;
    let holder = TcpListener::bind(fixture.public_address)?;
    let output = arcd()
        .arg("serve")
        .arg("--config")
        .arg(&fixture.config_path)
        .output()?;
    drop(holder);
    assert!(!output.status.success());
    let stderr = String::from_utf8(output.stderr)?;
    assert!(
        stderr.contains("listener startup failed: listener socket could not be bound"),
        "{stderr}"
    );
    assert!(
        stderr.contains(&format!("address={}", fixture.public_address)),
        "{stderr}"
    );
    assert!(stderr.contains("error=EADDRINUSE"), "{stderr}");
    assert!(!stderr.contains("violates its invariant"), "{stderr}");
    Ok(())
}
