//! The exact bytes of a client and of an operator over mutual TLS.

use std::fs;
use std::io::{Read as _, Write as _};
use std::net::SocketAddr;

use agenc_relay_admin::TransportKind;
use agenc_relay_config::encode_base64url_32;
use agenc_relay_runtime::tls::ADMIN_ALPN;
use agenc_relay_testkit::TlsFixture;
use agenc_relay_transport::{GroupPolicy, TrustStore};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};

use super::connect_registered_guest;
use crate::support::{
    AdminClient, DaemonProcess, NodeFixture, TestResult, connect_tls, failure, protected_path_text,
    replace_once, reserve_loopback_address, write_private,
};

const ADMIN_EXPORTER_LABEL: &[u8] = b"EXPORTER-agenc-chat-admin-v1";
const TRANSCRIPT: &str =
    include_str!("../../../../../test-data/transcripts/daemon-ping-and-oper.transcript");
const TRANSCRIPT_STEPS: usize = 4;

/// An administrative TLS listener and the operator certificate it admits.
pub(super) struct AdminTlsMaterial {
    address: SocketAddr,
    server: TlsFixture,
    pub(super) operator: TlsFixture,
}

pub(super) fn prepare_admin_tls(fixture: &NodeFixture) -> TestResult<AdminTlsMaterial> {
    let server = TlsFixture::mint([18; 32], &fixture.dns_name)?;
    let operator = TlsFixture::mint([19; 32], "operator.test")?;
    let tls_dir = fixture.root.path().join("etc/tls");
    let server_certificate = tls_dir.join("admin-server.crt");
    let server_key = tls_dir.join("admin-server.key");
    let operator_ca = tls_dir.join("admin-operator-ca.crt");
    write_private(&server_certificate, server.leaf_certificate_der())?;
    write_private(&server_key, server.leaf_private_key_pkcs8_der())?;
    write_private(&operator_ca, operator.ca_certificate_der())?;

    let address = reserve_loopback_address()?;
    let mut config = fs::read_to_string(&fixture.config_path)?;
    let listener = format!(
        "\n[[listeners.endpoint]]\nname = \"admin-tls\"\nenabled = true\npurpose = \"admin_tls\"\nbind = \"{address}\"\nmax_connections = 4\ntls_certificate_file = \"{}\"\ntls_private_key_file = \"{}\"\nclient_ca_file = \"{}\"\n",
        protected_path_text(&server_certificate)?,
        protected_path_text(&server_key)?,
        protected_path_text(&operator_ca)?,
    );
    replace_once(&mut config, "\n[tls]", &format!("{listener}\n[tls]"))?;
    replace_once(
        &mut config,
        "\nlocal_uids = [",
        &format!(
            "\ncertificate_spki_sha256 = \"{}\"\nlocal_uids = [",
            encode_base64url_32(operator.leaf_spki_sha256())
        ),
    )?;
    fs::write(&fixture.config_path, config)?;

    Ok(AdminTlsMaterial {
        address,
        server,
        operator,
    })
}

/// Opens an administrative session over mutual TLS and checks that the
/// challenge carries the exporter this client derives.
fn connect_tls_admin<'a>(
    fixture: &'a NodeFixture,
    material: &AdminTlsMaterial,
) -> TestResult<AdminClient<'a>> {
    let operator = &material.operator;
    let config = agenc_relay_transport::build_client_config(
        TrustStore::parse(material.server.ca_certificate_der())?,
        Some(ADMIN_ALPN),
        Some((
            vec![CertificateDer::from(
                operator.leaf_certificate_der().to_vec(),
            )],
            PrivateKeyDer::try_from(operator.leaf_private_key_pkcs8_der().to_vec())?,
        )),
        GroupPolicy::HybridPreferred,
    )?;
    let stream = connect_tls(material.address, &fixture.dns_name, config)?;
    assert_eq!(stream.conn.alpn_protocol(), Some(ADMIN_ALPN));
    AdminClient::authenticate(
        fixture,
        stream,
        TransportKind::Tls,
        |stream, session, binding| {
            let mut context = Vec::with_capacity(64);
            context.extend_from_slice(fixture.network_id.as_bytes());
            context.extend_from_slice(fixture.server_id.as_bytes());
            context.extend_from_slice(session.as_bytes());
            let mut exporter = [0_u8; 32];
            stream.conn.export_keying_material(
                &mut exporter,
                ADMIN_EXPORTER_LABEL,
                Some(&context),
            )?;
            assert_eq!(binding.as_bytes(), &exporter);
            Ok(())
        },
    )
}

/// One step of the recorded transcript.
enum TranscriptStep {
    Client(Vec<u8>),
    Server(Vec<u8>),
}

/// Parses `client|hex|<payload>` and `server|hex|<payload>` rows; every
/// payload is one or more complete CRLF lines.
fn parse_transcript(document: &str) -> TestResult<Vec<TranscriptStep>> {
    let mut steps = Vec::new();
    for row in document.lines() {
        if row.is_empty() || row.starts_with('#') {
            continue;
        }
        let invalid = || failure(format!("transcript row is invalid: {row}"));
        let [operation, "hex", payload] = row.split('|').collect::<Vec<_>>()[..] else {
            return Err(invalid());
        };
        let (pairs, remainder) = payload.as_bytes().as_chunks::<2>();
        if !remainder.is_empty() {
            return Err(invalid());
        }
        let mut bytes = Vec::with_capacity(pairs.len());
        for pair in pairs {
            bytes.push(u8::from_str_radix(std::str::from_utf8(pair)?, 16)?);
        }
        if !bytes.ends_with(b"\r\n") {
            return Err(invalid());
        }
        steps.push(match operation {
            "client" => TranscriptStep::Client(bytes),
            "server" => TranscriptStep::Server(bytes),
            _ => return Err(invalid()),
        });
    }
    Ok(steps)
}

fn replay_transcript(fixture: &NodeFixture) -> TestResult {
    let steps = parse_transcript(TRANSCRIPT)?;
    assert_eq!(steps.len(), TRANSCRIPT_STEPS);
    let mut client = connect_registered_guest(fixture, "LiveUser")?;
    for step in steps {
        match step {
            TranscriptStep::Client(bytes) => {
                client.reader.get_mut().write_all(&bytes)?;
                client.reader.get_mut().flush()?;
            }
            TranscriptStep::Server(expected) => {
                let mut actual = vec![0_u8; expected.len()];
                client.reader.read_exact(&mut actual)?;
                assert_eq!(actual, expected);
            }
        }
    }
    Ok(())
}

fn exercise_tls_admin(fixture: &NodeFixture, material: &AdminTlsMaterial) -> TestResult {
    let mut admin = connect_tls_admin(fixture, material)?;
    admin.send("PING tls-first")?;
    admin.send("INFO")?;
    admin.send("PING tls-last")?;
    let replies = [
        admin.read_line()?,
        admin.read_line()?,
        admin.read_line()?,
        admin.read_line()?,
    ];
    assert_eq!(
        replies,
        [
            "PONG :tls-first",
            ":arcd 371 * :health readiness=1 liveness=1",
            ":arcd 374 * :End of INFO",
            "PONG :tls-last",
        ]
    );
    admin.quit()
}

#[test]
fn client_and_mutual_tls_admin_sessions_are_byte_exact() -> TestResult {
    let fixture = NodeFixture::standalone()?;
    let admin_tls = prepare_admin_tls(&fixture)?;
    let mut daemon = DaemonProcess::start(&fixture.config_path)?;
    replay_transcript(&fixture)?;
    exercise_tls_admin(&fixture, &admin_tls)?;
    daemon.shut_down(&fixture, "transcript complete")
}
