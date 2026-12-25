//! One node as `arcd init` makes it, with the settings of a small test node, and what its clients
//! and its operator know of it.

use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use agenc_relay_config::{
    Config, DEFAULT_REDB_CACHE_BYTES, DisplayLabel, DnsName, ValidationDepth, load_config,
};
use agenc_relay_crypto::{PublicKey, SealingPublicKey, SigningKey};
use agenc_relay_runtime::offline::{
    InitRequest, InitRole, PublicEndpoint, describe_relay, initialize_node, render_onboarding,
};
use agenc_relay_storage::StorageEngineLimits;
use agenc_relay_transport::{CLIENT_ALPN, ServerTrust, client_config};
use agenc_relay_types::{NetworkId, ServerId, ServerName};
use rustls::ClientConfig;

use super::{
    TestResult, TestRoot, create_directory, failure, loopback_ports, replace_once, write_private,
};

/// The three command rates the fixtures raise above their defaults.
pub(crate) const RAISED_RATES: &str = "\n[limits.rate.preauth_command]\nrefill_tokens = 10\nrefill_seconds = 1\nburst = 50\n\n[limits.rate.registered_command]\nrefill_tokens = 40\nrefill_seconds = 1\nburst = 200\n\n[limits.rate.expensive_query]\nrefill_tokens = 2\nrefill_seconds = 1\nburst = 10\n";
/// The connection rates of a node whose test opens many connections; every
/// client shares one source address.
const RAISED_CONNECTION_RATES: &str = "\n[limits.rate.new_direct]\nrefill_tokens = 16\nrefill_seconds = 1\nburst = 64\n\n[limits.rate.tls_handshake]\nrefill_tokens = 32\nrefill_seconds = 1\nburst = 128\n";

const DATABASE_MAX_BYTES: u64 = 1_073_741_824;
const BACKUP_MAX_BYTES: u64 = 2_147_483_648;
const DISK_RESERVE_BYTES: u64 = 67_108_864;

/// The listener for edges, which a coordinator has as a comment at first.
const FEDERATION_LISTENER: &str = "# [[listeners.endpoint]]\n# name = \"federation\"\n# enabled = true\n# purpose = \"federation\"\n# bind = \"<address>:7000\"\n# max_connections = 64\n";

pub(crate) fn reserve_loopback_address() -> TestResult<SocketAddr> {
    Ok(loopback_ports::reserve()?)
}

/// One node's directory and what its clients and operator need to know.
pub(crate) struct NodeFixture {
    pub(crate) root: TestRoot,
    pub(crate) config_path: PathBuf,
    pub(crate) data_dir: PathBuf,
    pub(crate) log_dir: PathBuf,
    pub(crate) admin_socket: PathBuf,
    pub(crate) public_address: SocketAddr,
    pub(crate) name: &'static str,
    pub(crate) dns_name: String,
    /// SHA-256 of the key by which clients know the node.
    pub(crate) tls_key: [u8; 32],
    pub(crate) network_id: NetworkId,
    pub(crate) server_id: ServerId,
    pub(crate) operator_key: SigningKey,
    /// Clients seal their account messages to this key of the coordinator.
    pub(crate) account_service: SealingPublicKey,
}

impl NodeFixture {
    /// A coordinator without federation, served as `node.test`.
    pub(crate) fn standalone() -> TestResult<Self> {
        let node = Self::create("node.test", "node.test", None)?;
        node.edit_config(apply_fixture_settings)?;
        Ok(node)
    }

    /// The coordinator of a network, or an edge of the network of `coordinator`. Nobody has a
    /// record of the other one yet.
    pub(crate) fn federated(name: &'static str, coordinator: Option<&Self>) -> TestResult<Self> {
        let node = Self::create(name, &format!("{name}.client"), coordinator)?;
        node.edit_config(apply_fixture_settings)?;
        node.edit_config(admit_many_connections)?;
        Ok(node)
    }

    fn create(name: &'static str, dns_name: &str, coordinator: Option<&Self>) -> TestResult<Self> {
        let root = TestRoot::create()?;
        let etc = root.path().join("etc");
        create_directory(&etc, 0o700)?;
        let request = InitRequest {
            config_file: etc.join("config.toml"),
            data_dir: root.path().join("data"),
            runtime_dir: root.path().join("run"),
            operator_key_file: etc.join("operator.key"),
            role: match coordinator {
                None => InitRole::Coordinator,
                Some(coordinator) => {
                    let descriptor = etc.join("coordinator.txt");
                    let text = render_onboarding(&coordinator.config_path)?;
                    write_private(&descriptor, text.as_bytes())?;
                    InitRole::Edge {
                        coordinator_descriptor: descriptor,
                        coordinator_server_id: coordinator.server_id,
                    }
                }
            },
            server_name: ServerName::parse(name)?,
            display_name: DisplayLabel::parse("FixtureNode")?,
            public: Some(PublicEndpoint {
                dns_name: DnsName::parse(dns_name)?,
                listen: reserve_loopback_address()?,
            }),
            onion: false,
        };
        initialize_node(&request)?;
        Self::open(root, name, &request.config_file, &request.operator_key_file)
    }

    /// Takes over the node `name` that `arcd init` has made in `root`.
    pub(crate) fn open(
        root: TestRoot,
        name: &'static str,
        config_path: &Path,
        operator_key_file: &Path,
    ) -> TestResult<Self> {
        let config = load_config(config_path, ValidationDepth::Document)?;
        let endpoint = config
            .network
            .dns
            .ok_or_else(|| failure("the node has no address for clients"))?;
        Ok(Self {
            root,
            config_path: config_path.to_owned(),
            log_dir: config.server.data_dir.join("logs"),
            data_dir: config.server.data_dir,
            admin_socket: config.server.runtime_dir.join("admin.sock"),
            public_address: SocketAddr::from(([127, 0, 0, 1], endpoint.port)),
            name,
            dns_name: endpoint.name.as_str().to_owned(),
            tls_key: endpoint
                .tls_spki_sha256
                .ok_or_else(|| failure("the node does not announce its TLS key"))?,
            network_id: config.network.network_id,
            server_id: config.server.server_id,
            operator_key: SigningKey::from_seed(&read_key(operator_key_file)?),
            account_service: config.accounts.account_service_public_key,
        })
    }

    /// TLS settings of a client that knows this node by its key.
    pub(crate) fn client_config(&self) -> TestResult<Arc<ClientConfig>> {
        Ok(client_config(
            ServerTrust::Key(self.tls_key),
            CLIENT_ALPN,
            None,
        )?)
    }

    pub(crate) fn load_config(&self) -> TestResult<Config> {
        Ok(load_config(&self.config_path, ValidationDepth::Document)?)
    }

    /// Applies one edit to the node's configuration file.
    pub(crate) fn edit_config(&self, change: impl FnOnce(&mut String) -> TestResult) -> TestResult {
        let mut config = fs::read_to_string(&self.config_path)?;
        change(&mut config)?;
        fs::write(&self.config_path, config)?;
        Ok(())
    }

    /// Replaces the one occurrence of `old` in the configuration file.
    pub(crate) fn replace_in_config(&self, old: &str, new: &str) -> TestResult {
        self.edit_config(|config| replace_once(config, old, new))
    }

    /// The quoted value of one configuration key.
    pub(crate) fn config_value(&self, key: &str) -> TestResult<String> {
        fs::read_to_string(&self.config_path)?
            .lines()
            .find_map(|line| line.strip_prefix(&format!("{key} = \"")))
            .and_then(|rest| rest.strip_suffix('"'))
            .map(str::to_owned)
            .ok_or_else(|| failure(format!("configuration lacks {key}")))
    }

    pub(crate) fn config_path_value(&self, key: &str) -> TestResult<PathBuf> {
        Ok(PathBuf::from(self.config_value(key)?))
    }

    /// The public half of the signing key that `key` names.
    pub(crate) fn configured_public_key(&self, key: &str) -> TestResult<PublicKey> {
        Ok(SigningKey::from_seed(&self.configured_key(key)?).public_key())
    }

    /// The bytes of the key file that one configuration key names.
    pub(crate) fn configured_key<const BYTES: usize>(&self, key: &str) -> TestResult<[u8; BYTES]> {
        read_key(&self.config_path_value(key)?)
    }

    /// The record of this stopped node for the configuration of another one, as `arcd identity`
    /// prints it.
    pub(crate) fn peer_record(&self) -> TestResult<String> {
        peer_record(&describe_relay(&self.config_path)?.to_string())
    }

    /// Lets edges connect at `address`.
    pub(crate) fn accept_edges(&self, address: SocketAddr) -> TestResult {
        self.edit_config(|config| {
            let listener = FEDERATION_LISTENER
                .replace("# ", "")
                .replace("<address>:7000", &address.to_string());
            replace_once(config, FEDERATION_LISTENER, &listener)?;
            enable_federation(config)
        })
    }

    /// Lets this edge connect to the coordinator with this record.
    pub(crate) fn join_coordinator(&self, record: &str) -> TestResult {
        self.add_peer(record)?;
        self.edit_config(enable_federation)
    }

    /// Adds the record of another node where the configuration says that it belongs.
    pub(crate) fn add_peer(&self, record: &str) -> TestResult {
        self.edit_config(|config| {
            config.push('\n');
            config.push_str(record);
            Ok(())
        })
    }

    /// The node's structured log so far.
    pub(crate) fn log_text(&self) -> String {
        let Ok(entries) = fs::read_dir(&self.log_dir) else {
            return String::new();
        };
        let mut paths = entries
            .filter_map(Result::ok)
            .map(|entry| entry.path())
            .collect::<Vec<_>>();
        paths.sort();
        paths
            .into_iter()
            .take(16)
            .filter_map(|path| fs::read(path).ok())
            .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
            .collect()
    }
}

/// The `[[federation.peer]]` table in the output of `arcd identity`.
pub(crate) fn peer_record(identity: &str) -> TestResult<String> {
    let start = identity
        .find("[[federation.peer]]")
        .ok_or_else(|| failure(format!("no peer record in {identity:?}")))?;
    let record = identity
        .get(start..)
        .ok_or_else(|| failure("no text after the peer record"))?;
    Ok(record.to_owned())
}

/// Reads one key file.
pub(crate) fn read_key<const BYTES: usize>(path: &Path) -> TestResult<[u8; BYTES]> {
    fs::read(path)?
        .try_into()
        .map_err(|_| failure(format!("{} does not have {BYTES} bytes", path.display())))
}

/// Gives a new configuration the memory, storage, shutdown and rate settings of a small test
/// node. Everybody can create an account on it.
pub(crate) fn apply_fixture_settings(config: &mut String) -> TestResult {
    let raised_rates = format!("{RAISED_RATES}\n[privacy]");
    let database = format!("database_max_bytes = {DATABASE_MAX_BYTES}");
    let backup = format!("backup_max_bytes = {BACKUP_MAX_BYTES}");
    let reserve = format!("disk_reserve_bytes = {DISK_RESERVE_BYTES}\ndisk_reserve_percent = 1");
    for (old, new) in [
        (
            "memory_budget_bytes = 6442450944",
            "memory_budget_bytes = 1073741824",
        ),
        (
            "quiesce_seconds = 5\ndrain_seconds = 20\nflush_seconds = 10\nstop_seconds = 5",
            "quiesce_seconds = 2\ndrain_seconds = 4\nflush_seconds = 10\nstop_seconds = 8",
        ),
        ("max_connections = 50000", "max_connections = 32"),
        ("database_max_bytes = 85899345920", &database),
        ("backup_max_bytes = 107374182400", &backup),
        (
            "disk_reserve_bytes = 1073741824\ndisk_reserve_percent = 5",
            &reserve,
        ),
        (
            "integrity_checkpoint_manifests = 100000",
            "integrity_checkpoint_manifests = 10000",
        ),
        (
            "total_max_bytes = 42949672960",
            "total_max_bytes = 536870912",
        ),
        ("registration = \"invite\"", "registration = \"open\""),
        ("\n[privacy]", &raised_rates),
    ] {
        replace_once(config, old, new)?;
    }
    Ok(())
}

/// Raises the limits of a node that many clients of one address connect to.
pub(crate) fn admit_many_connections(config: &mut String) -> TestResult {
    replace_once(
        config,
        "# direct_connections_per_address = 16 (1..256)\n",
        "direct_connections_per_address = 32\n",
    )?;
    replace_once(
        config,
        "\n[privacy]",
        &format!("{RAISED_CONNECTION_RATES}\n[privacy]"),
    )
}

fn enable_federation(config: &mut String) -> TestResult {
    replace_once(
        config,
        "enabled = false\nsigning_private_key_file",
        "enabled = true\nsigning_private_key_file",
    )
}

/// The storage limits of a node with the settings of the fixtures.
pub(crate) const fn engine_limits() -> StorageEngineLimits {
    StorageEngineLimits {
        redb_cache_bytes: DEFAULT_REDB_CACHE_BYTES,
        fixed_reserve_bytes: DISK_RESERVE_BYTES,
        reserve_percent: 1,
        database_max_bytes: DATABASE_MAX_BYTES,
        backup_max_bytes: BACKUP_MAX_BYTES,
        integrity_checkpoint_manifests: 10_000,
    }
}
