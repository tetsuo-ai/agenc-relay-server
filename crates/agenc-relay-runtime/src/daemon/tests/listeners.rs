//! The listeners that a start opens: where they listen, what they present and whom they let in.
#![forbid(unsafe_code)]

use std::fs;
use std::path::Path;

use agenc_relay_config::{
    ConfigError, FileFault, ListenerBind, ListenerConfig, ListenerName, ListenerPurpose,
    LocalAdminPolicy, OnionAddress, OnionEndpoint, SecretSet, TlsFiles,
};
use agenc_relay_transport::{
    ADMIN_ALPN, CLIENT_ALPN, FEDERATION_ALPN, ServerTrust, TlsConfigError, TlsIdentity,
    client_config,
};
use agenc_relay_types::OperatorId;
use rustls::{CertificateError, ServerConfig};

use super::handshake::{handshake, identity, pin};
use super::relay::peer;
use super::*;
use crate::daemon::prepare::{listener_identity, runtime_parts};
use crate::listener::{ListenerSource, ListenerSpec};
use crate::purpose::alpn;
use crate::runtime_config::RuntimeConfigParts;
use crate::sync::Arc;

fn prepare(config: &Config) -> TestResult<(RuntimeConfigParts, Vec<ListenerSpec>)> {
    Ok(runtime_parts(config, &SecretSet::load(config)?)?)
}

fn listener<'a>(config: &'a mut Config, name: &str) -> TestResult<&'a mut ListenerConfig> {
    let mut listeners = config.listeners.iter_mut();
    let found = listeners.find(|listener| listener.name.as_str() == name);
    found.ok_or_else(|| format!("no listener {name}").into())
}

/// One of the files that `test-data/tls/README.md` describes.
fn document(name: &str) -> TestResult<Vec<u8>> {
    let directory = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../test-data/tls");
    Ok(fs::read(directory.join(name))?)
}

/// Gives the public listener a certificate that an authority issued. The configuration announces
/// no key then.
fn with_certificate(
    relay: &Relay,
    name: &str,
    certificate: &[u8],
    private_key: &[u8],
) -> TestResult<Config> {
    let mut config = relay.config()?;
    let dns = config.network.dns.as_mut().ok_or("no address")?;
    dns.tls_spki_sha256 = None;
    listener(&mut config, "public-tls")?.tls = Some(TlsFiles {
        certificate_file: Some(relay.secret_file(&format!("{name}.pem"), certificate)?),
        private_key_file: relay.secret_file(&format!("{name}.key"), private_key)?,
    });
    Ok(config)
}

/// A further listener, for other nodes or for administrators.
fn tls_listener(purpose: ListenerPurpose, tls: Option<TlsFiles>) -> TestResult<ListenerConfig> {
    Ok(ListenerConfig {
        name: ListenerName::parse("inside")?,
        enabled: true,
        purpose,
        bind: ListenerBind::Socket("192.0.2.7:6700".parse()?),
        max_connections: 4,
        tls,
        wss: None,
        local_admin: None,
    })
}

/// The TLS side of the listener that comes last in the configuration.
fn last_endpoint(config: &Config) -> TestResult<Arc<ServerConfig>> {
    let (_, mut listeners) = prepare(config)?;
    let last = listeners.pop().and_then(|listener| listener.tls);
    last.ok_or_else(|| "no TLS".into())
}

/// Checks that of the holders of these seeds only the first one gets in, and that nobody gets in
/// without a key.
fn only_the_first_gets_in(
    server: &Arc<ServerConfig>,
    alpn: &[u8],
    server_key: [u8; 32],
    seeds: &[u8],
) -> TestResult {
    let connect = |own| {
        let client = client_config(ServerTrust::Key(server_key), alpn, own)?;
        TestResult::Ok(handshake(&client, server))
    };
    for (position, seed) in seeds.iter().enumerate() {
        let expected = if position == 0 {
            Ok(())
        } else {
            Err(CertificateError::ApplicationVerificationFailure.into())
        };
        assert_eq!(connect(Some(identity(*seed)?))?, expected, "seed {seed}");
    }
    assert_eq!(connect(None)?, Err(rustls::Error::NoCertificatesPresented));
    Ok(())
}

#[test]
fn every_enabled_listener_is_opened_as_configured() -> TestResult {
    let relay = Relay::public()?;
    let mut config = relay.config()?;
    listener(&mut config, "public-tls")?.max_connections = 7;
    listener(&mut config, "onion")?.enabled = false;
    let admin = listener(&mut config, "admin-local")?;
    let policy = admin.local_admin.as_mut().ok_or("no policy")?;
    (policy.allowed_uids, policy.allowed_gids) = (vec![5, 6], vec![7]);
    let ListenerBind::Unix(admin_socket) = admin.bind.clone() else {
        return Err("no socket for administrators".into());
    };

    let (parts, listeners) = prepare(&config)?;
    let [public, admin] = listeners.as_slice() else {
        return Err("not the two enabled listeners".into());
    };
    let address = "192.0.2.7:6697".parse()?;
    assert_eq!(public.name.as_str(), "public-tls");
    assert_eq!(public.purpose, ListenerPurpose::ClientTls);
    assert!(matches!(public.source, ListenerSource::Tcp(bound) if bound == address));
    assert_eq!(public.max_connections, 7);
    assert_eq!(public.local_admin, None);
    let tls = public.tls.as_ref().ok_or("no TLS")?;
    assert_eq!(tls.alpn_protocols, [CLIENT_ALPN]);

    assert_eq!(admin.name.as_str(), "admin-local");
    assert_eq!(admin.purpose, ListenerPurpose::AdminLocal);
    assert!(matches!(&admin.source, ListenerSource::Unix(path) if *path == admin_socket));
    assert_eq!(admin.max_connections, 4);
    assert!(admin.tls.is_none());
    let users_and_group = LocalAdminPolicy {
        allowed_uids: vec![5, 6],
        allowed_gids: vec![7],
    };
    assert_eq!(admin.local_admin, Some(users_and_group));

    // A new connection finds what the last reload prepared by the name of its listener.
    assert_eq!(parts.tls_endpoints.len(), 1);
    assert!(Arc::ptr_eq(&parts.tls_endpoints[&public.name], tls));
    Ok(())
}

#[test]
fn everybody_may_connect_to_a_listener_for_clients() -> TestResult {
    let relay = Relay::public()?;
    let config = relay.config()?;
    let dns = config.network.dns.as_ref().ok_or("no address")?;
    let announced = dns.tls_spki_sha256.ok_or("no key")?;
    let (_, listeners) = prepare(&config)?;
    let server = listeners[0].tls.as_ref().ok_or("no TLS")?;
    for own in [None, Some(identity(1)?)] {
        let client = client_config(ServerTrust::Key(announced), CLIENT_ALPN, own)?;
        handshake(&client, server)?;
    }
    Ok(())
}

#[test]
fn only_enabled_peers_may_connect_to_the_listener_of_the_federation() -> TestResult {
    let relay = Relay::new()?;
    let mut config = relay.config()?;
    let (mut known, mut disabled) = (peer(1)?, peer(2)?);
    known.tls_spki_sha256 = pin(1)?;
    disabled.tls_spki_sha256 = pin(2)?;
    disabled.enabled = false;
    config.federation.peers = vec![known, disabled];
    config
        .listeners
        .push(tls_listener(ListenerPurpose::Federation, None)?);
    let server = last_endpoint(&config)?;
    let secrets = SecretSet::load(&config)?;
    let seed = secrets.federation_tls().ok_or("no key")?;
    let own_key = *TlsIdentity::self_signed(seed)?.key_sha256();
    only_the_first_gets_in(&server, FEDERATION_ALPN, own_key, &[1, 2, 3])
}

#[test]
fn only_enabled_operators_may_administrate_from_afar() -> TestResult {
    let relay = Relay::new()?;
    let mut config = relay.config()?;
    let operator = config.moderation.operators.first().ok_or("no operator")?;
    let operators = [Some(1), Some(2), None].map(|seed| (operator.clone(), seed));
    config.moderation.operators.clear();
    for ((mut operator, seed), number) in operators.into_iter().zip(1..) {
        operator.operator_id = OperatorId::from_bytes([number; 16]);
        operator.signing_key_fingerprint = [number; 32];
        operator.local_uids.clear();
        operator.tls_spki_sha256 = seed.map(pin).transpose()?;
        operator.enabled = seed != Some(2);
        config.moderation.operators.push(operator);
    }
    let files = TlsFiles {
        certificate_file: None,
        private_key_file: relay.secret_file("admin-tls.key", &[9; 32])?,
    };
    config
        .listeners
        .push(tls_listener(ListenerPurpose::AdminTls, Some(files))?);
    let server = last_endpoint(&config)?;
    only_the_first_gets_in(&server, ADMIN_ALPN, pin(9)?, &[1, 2, 3])
}

#[test]
fn a_listener_presents_the_announced_key() -> TestResult {
    let relay = Relay::public()?;
    let config = relay.config()?;
    prepare(&config)?;
    let mut onion = config.clone();
    onion.network.onion = Some(OnionEndpoint {
        address: OnionAddress::parse(&format!("{}.onion", "a".repeat(56)))?,
        port: 6697,
        tls_spki_sha256: [0; 32],
    });
    let mut dns = config.clone();
    let address = dns.network.dns.as_mut().ok_or("no address")?;
    address.tls_spki_sha256 = Some([0; 32]);
    for (config, setting) in [
        (&onion, "onion_tls_spki_sha256"),
        (&dns, "dns_tls_spki_sha256"),
    ] {
        let secrets = SecretSet::load(config)?;
        assert_eq!(
            refusal(runtime_parts(config, &secrets))?,
            format!(
                "network.{setting}: this is not the key that \
                 the listener presents; `arcd identity` prints the right value"
            )
        );
    }
    Ok(())
}

#[test]
fn browsers_get_a_certificate_from_an_authority_beside_the_relays_own_key() -> TestResult {
    let relay = Relay::public()?;
    let mut config = relay.config()?;
    let (chain, key) = (document("chain.pem")?, document("key.pem")?);
    let files = TlsFiles {
        certificate_file: Some(relay.secret_file("web.pem", &chain)?),
        private_key_file: relay.secret_file("web.key", &key)?,
    };
    config
        .listeners
        .push(tls_listener(ListenerPurpose::ClientWss, Some(files))?);
    let dns = config.network.dns.as_ref().ok_or("no address")?;
    let announced = dns.tls_spki_sha256.ok_or("no key")?;
    let certified = *TlsIdentity::from_documents(&chain, &key)?.key_sha256();
    let (_, listeners) = prepare(&config)?;
    for (purpose, presented) in [
        (ListenerPurpose::ClientTls, announced),
        (ListenerPurpose::ClientWss, certified),
    ] {
        let listener = listeners.iter().find(|found| found.purpose == purpose);
        let server = listener.and_then(|found| found.tls.as_ref());
        let server = server.ok_or("no TLS")?;
        let alpn = alpn(purpose).ok_or("no protocol")?;
        handshake(
            &client_config(ServerTrust::Key(presented), alpn, None)?,
            server,
        )?;
    }
    Ok(())
}

#[test]
fn a_seed_gives_a_certificate_without_a_digest() -> TestResult {
    let relay = Relay::public()?;
    let mut config = relay.config()?;
    let secrets = SecretSet::load(&config)?;
    let public = listener(&mut config, "public-tls")?;
    let seed = fs::read(&public.tls.as_ref().ok_or("no TLS")?.private_key_file)?;
    let (identity, digest) = listener_identity(&secrets, public)?;
    let expected = TlsIdentity::self_signed(seed.as_slice().try_into()?)?;
    assert_eq!(identity.key_sha256(), expected.key_sha256());
    assert_eq!(digest, None);
    assert!(prepare(&config)?.0.certificates.is_empty());
    Ok(())
}

#[test]
fn a_new_certificate_or_key_document_changes_the_digest() -> TestResult {
    let relay = Relay::public()?;
    let (chain, key) = (document("chain.pem")?, document("key.pem")?);
    let extended = |document: &[u8]| [document, b"\n"].concat();
    let mut digests = Vec::new();
    for (name, chain, key) in [
        ("first", chain.clone(), key.clone()),
        ("same", chain.clone(), key.clone()),
        ("chain", extended(&chain), key.clone()),
        ("key", chain.clone(), extended(&key)),
    ] {
        let (parts, listeners) = prepare(&with_certificate(&relay, name, &chain, &key)?)?;
        assert_eq!(parts.certificates.len(), 1);
        digests.push(parts.certificates[&listeners[0].name]);
    }
    assert_eq!(digests[0], digests[1]);
    assert_ne!(digests[0], digests[2]);
    assert_ne!(digests[0], digests[3]);
    Ok(())
}

#[test]
fn a_chain_has_as_many_certificates_as_fit_into_65536_bytes() -> TestResult {
    let relay = Relay::public()?;
    let (one, key) = (document("chain.pem")?, document("key.pem")?);
    let mut chain = one.repeat(65_536 / one.len());
    chain.resize(65_536, b'\n');
    prepare(&with_certificate(&relay, "whole", &chain, &key)?)?;

    chain.push(b'\n');
    let config = with_certificate(&relay, "longer", &chain, &key)?;
    assert!(matches!(
        runtime_parts(&config, &SecretSet::load(&config)?),
        Err(DaemonError::File(
            _,
            ConfigError::File(FileFault::TooLong(65_536))
        ))
    ));
    Ok(())
}

#[test]
fn a_certificate_is_refused_with_the_name_of_its_listener_or_file() -> TestResult {
    let relay = Relay::public()?;
    let (chain, key) = (document("chain.pem")?, document("key.pem")?);
    for (name, chain, refused) in [
        (
            "text",
            b"no certificate".to_vec(),
            TlsConfigError::InvalidCertificate,
        ),
        (
            "root",
            document("root.pem")?,
            TlsConfigError::InvalidPrivateKey,
        ),
    ] {
        let config = with_certificate(&relay, name, &chain, &key)?;
        let secrets = SecretSet::load(&config)?;
        assert_eq!(
            refusal(runtime_parts(&config, &secrets))?,
            format!("the TLS files of \"public-tls\" cannot be used: {refused}")
        );
    }

    let config = with_certificate(&relay, "lost", &chain, &key)?;
    let secrets = SecretSet::load(&config)?;
    let lost = relay.secret_file("other", b"")?.with_file_name("lost.pem");
    fs::remove_file(&lost)?;
    assert!(matches!(
        runtime_parts(&config, &secrets),
        Err(DaemonError::File(path, _)) if path == lost
    ));
    Ok(())
}

#[test]
fn a_listener_with_tls_needs_a_key() -> TestResult {
    let relay = Relay::public()?;
    let mut config = relay.config()?;
    listener(&mut config, "public-tls")?.tls = None;
    let secrets = SecretSet::load(&config)?;
    assert_eq!(
        refusal(runtime_parts(&config, &secrets))?,
        "the configuration does not set tls_private_key_file"
    );

    let mut config = relay.config()?;
    config.federation.tls_private_key_file = None;
    config
        .listeners
        .push(tls_listener(ListenerPurpose::Federation, None)?);
    let secrets = SecretSet::load(&config)?;
    assert_eq!(
        refusal(runtime_parts(&config, &secrets))?,
        "the configuration does not set federation.tls_private_key_file"
    );
    Ok(())
}
