//! A network provisioned through the `arcd` commands an operator runs.
//! `arcd init` creates the coordinator and its edges and `arcd
//! print-onboarding` carries the coordinator's public pins to the edges; the
//! TLS and federation settings are the edits an operator makes to the
//! generated configurations. The certificates come from a test CA, and the
//! public signing keys the peer records pin are derived from the seeds
//! `init` wrote, because no `arcd` command prints them.

use std::ffi::OsString;
use std::net::SocketAddr;

use agenc_relay_config::NodeRole;
use agenc_relay_crypto::Ed25519SecretKey;
use agenc_relay_testkit::TlsFixture;
use agenc_relay_types::{NetworkId, OperatorId, RecoveryEpoch, ServerId};

use crate::support::{
    Member, Network, NodeFixture, PeerRecord, TestResult, TestRoot, apply_fixture_sizes, arcd,
    create_directory, enable_federation, enable_local_admin, enable_public_listener, failure,
    read_key, reserve_loopback_address, run_network_on, welcomed, write_private,
};

/// Runs one `arcd` command and returns its standard output.
fn run(arguments: &[OsString]) -> TestResult<String> {
    let output = arcd().args(arguments).output()?;
    if output.status.success() {
        Ok(String::from_utf8(output.stdout)?)
    } else {
        Err(failure(format!(
            "arcd {:?} exited with {}: {}",
            arguments.first(),
            output.status,
            String::from_utf8_lossy(&output.stderr)
        )))
    }
}

/// The value of the one `<name>=` line of a receipt or descriptor.
fn line_value<'a>(text: &'a str, name: &str) -> TestResult<&'a str> {
    let mut values = text.lines().filter_map(|line| line.strip_prefix(name));
    match (values.next(), values.next()) {
        (Some(value), None) => Ok(value),
        _ => Err(failure(format!(
            "expected exactly one {name} line in {text:?}"
        ))),
    }
}

/// A node `arcd init` created, with its certificates.
struct InitializedNode {
    fixture: NodeFixture,
    role: NodeRole,
    federation_tls: TlsFixture,
}

/// The coordinator's descriptor and identity, which an edge imports.
struct Coordinator<'a> {
    descriptor: &'a str,
    server_id: ServerId,
    account_hpke: [u8; 32],
}

impl InitializedNode {
    /// Runs `arcd init` in directories laid out as it requires, a private
    /// configuration directory, a runtime directory of mode 0750 and a
    /// separate operator directory, and enables the public listener, which
    /// `print-onboarding` requires.
    fn create(
        name: &'static str,
        seed: u8,
        coordinator: Option<&Coordinator<'_>>,
    ) -> TestResult<Self> {
        let root = TestRoot::create()?;
        let etc = root.path().join("etc");
        let tls_dir = etc.join("tls");
        let runtime_dir = root.path().join("run");
        let operator_dir = root.path().join("operator");
        create_directory(&etc, 0o700)?;
        create_directory(&tls_dir, 0o700)?;
        create_directory(&runtime_dir, 0o750)?;
        create_directory(&operator_dir, 0o700)?;
        let config_path = etc.join("config.toml");
        let data_dir = root.path().join("data");
        let operator_key_file = operator_dir.join("operator-signing.key");
        let dns_name = format!("{name}.client");
        let mut arguments = Vec::<OsString>::from(["init".into()]);
        for (option, value) in [
            ("--config", config_path.as_os_str()),
            ("--profile", "public".as_ref()),
            ("--data-dir", data_dir.as_os_str()),
            ("--runtime-dir", runtime_dir.as_os_str()),
            ("--operator-signing-key-file", operator_key_file.as_os_str()),
            ("--server-name", name.as_ref()),
            ("--display-name", "FixtureNode".as_ref()),
            ("--dns-name", dns_name.as_ref()),
        ] {
            arguments.extend([option.into(), value.to_owned()]);
        }
        if let Some(coordinator) = coordinator {
            let descriptor = root.path().join("coordinator-connect.txt");
            write_private(&descriptor, coordinator.descriptor.as_bytes())?;
            arguments.extend([
                "--coordinator-descriptor".into(),
                descriptor.into(),
                "--coordinator-server-id".into(),
                coordinator.server_id.to_base64url().into(),
            ]);
        }
        let receipt = run(&arguments)?;
        let server_id = ServerId::parse(line_value(&receipt, "server-id=")?)?;
        let public_address = reserve_loopback_address()?;
        let client_tls_seed = [seed; 32];
        let client_tls = TlsFixture::mint(client_tls_seed, &dns_name)?;
        write_private(
            &tls_dir.join("server.crt"),
            client_tls.leaf_certificate_der(),
        )?;
        write_private(
            &tls_dir.join("server.key"),
            client_tls.leaf_private_key_pkcs8_der(),
        )?;
        let fixture = NodeFixture {
            log_dir: data_dir.join("logs"),
            admin_socket: runtime_dir.join("admin.sock"),
            public_address,
            name,
            dns_name,
            client_tls,
            client_tls_seed,
            network_id: NetworkId::parse(line_value(&receipt, "network-id=")?)?,
            server_id,
            recovery_epoch: RecoveryEpoch::parse(line_value(&receipt, "recovery-epoch=")?)?,
            operator_id: OperatorId::parse(line_value(&receipt, "operator-id=")?)?,
            operator_key: Ed25519SecretKey::from_bytes(read_key(&operator_key_file)?),
            account_hpke: match coordinator {
                Some(coordinator) => coordinator.account_hpke,
                None => read_key(&data_dir.join("keys/account-service-hpke.key"))?,
            },
            data_dir,
            config_path,
            root,
        };
        fixture.edit_config(|config| {
            enable_public_listener(config, public_address)?;
            enable_local_admin(config)?;
            apply_fixture_sizes(config)
        })?;
        Ok(Self {
            fixture,
            role: coordinator.map_or(NodeRole::Coordinator, |_| NodeRole::Edge),
            federation_tls: TlsFixture::mint_federation([seed.wrapping_add(1); 32], server_id)?,
        })
    }

    fn onboarding_arguments(&self) -> [OsString; 3] {
        [
            "print-onboarding".into(),
            "--config".into(),
            self.fixture.config_path.clone().into(),
        ]
    }

    /// The peer record another node keeps of this one.
    fn peer_record(&self, endpoints: &str) -> TestResult<String> {
        let signing = self
            .fixture
            .configured_public_key("signing_private_key_file")?;
        Ok(PeerRecord {
            server_id: self.fixture.server_id,
            name: self.fixture.name,
            role: self.role,
            recovery_epoch: &self.fixture.recovery_epoch.to_base64url(),
            endpoints,
            tls: &self.federation_tls,
            signing_public_key: *signing.as_bytes(),
        }
        .render())
    }

    /// Enables federation with `peers`, whose records are `records`.
    fn federate(&self, peers: &[&Self], records: &str, listener: Option<SocketAddr>) -> TestResult {
        let tls_dir = self
            .fixture
            .config_path
            .parent()
            .ok_or_else(|| failure("configuration has no directory"))?
            .join("tls");
        let trusted = peers
            .iter()
            .map(|peer| &peer.federation_tls)
            .collect::<Vec<_>>();
        self.fixture.edit_config(|config| {
            enable_federation(
                config,
                &tls_dir,
                &self.federation_tls,
                &trusted,
                records,
                listener,
            )
        })
    }
}

/// Provisions a network and checks what each command prints on the way: a
/// descriptor pins the coordinator's recovery epoch, an edge's own one too,
/// and an edge without a coordinator record gets none.
fn provision() -> TestResult<Network> {
    let coordinator = InitializedNode::create("core.test", 120, None)?;
    let descriptor = run(&coordinator.onboarding_arguments())?;
    let epoch = coordinator.fixture.recovery_epoch.to_base64url();
    assert_eq!(line_value(&descriptor, "recovery-epoch=")?, epoch);
    let source = Coordinator {
        descriptor: &descriptor,
        server_id: coordinator.fixture.server_id,
        account_hpke: coordinator.fixture.account_hpke,
    };
    let edge_a = InitializedNode::create("edge-a.test", 140, Some(&source))?;
    let edge_b = InitializedNode::create("edge-b.test", 142, Some(&source))?;
    let address = reserve_loopback_address()?;
    let record = coordinator.peer_record(&format!("\"tcp:{address}\""))?;
    let mut edge_records = String::new();
    for edge in [&edge_a, &edge_b] {
        let refused = arcd().args(edge.onboarding_arguments()).output()?;
        assert!(!refused.status.success() && refused.stdout.is_empty());
        assert!(
            String::from_utf8(refused.stderr)?.contains("configuration validation failed"),
            "unexpected refusal"
        );
        edge.federate(&[&coordinator], &record, None)?;
        edge_records.push_str(&edge.peer_record("")?);
        let descriptor = run(&edge.onboarding_arguments())?;
        assert_eq!(line_value(&descriptor, "recovery-epoch=")?, epoch);
        assert_ne!(edge.fixture.recovery_epoch.to_base64url(), epoch);
    }
    coordinator.federate(&[&edge_a, &edge_b], &edge_records, Some(address))?;
    Ok(Network {
        address,
        coordinator: coordinator.fixture,
        edge_a: edge_a.fixture,
        edge_b: edge_b.fixture,
    })
}

/// Both edges link, advertise the coordinator's recovery epoch and end a
/// recovery client's welcome with it, before and after a crash.
#[test]
fn a_network_provisioned_through_arcd_links_and_serves_clients() -> TestResult {
    let network = provision()?;
    let epoch = network.coordinator.recovery_epoch.to_base64url();
    run_network_on(&network, |network, nodes| {
        let serves = |edge: &NodeFixture, nickname: &str| -> TestResult {
            let mut welcome = welcomed(edge, nickname, Some("agenc.ag/recovery"), None)?;
            assert_eq!(welcome.advertised_epoch()?, epoch);
            assert_eq!(
                welcome.burst.pop(),
                Some(format!(
                    ":{} NOTE * RECOVERY_EPOCH {epoch} :Current server recovery identity",
                    edge.name
                ))
            );
            welcome.client.quit("welcomed")
        };
        serves(&network.edge_a, "first")?;
        serves(&network.edge_b, "second")?;
        nodes.daemon(Member::EdgeA).kill()?;
        nodes.start_member(network, Member::EdgeA)?;
        serves(&network.edge_a, "again")
    })
}
