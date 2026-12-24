//! One node's directory: keys, trust manifests, TLS material, an initialized
//! database and a generated configuration.

use std::fs;
use std::net::SocketAddr;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use agenc_relay_auth::OpaqueProfile;
use agenc_relay_config::{
    DEFAULT_REDB_CACHE_BYTES, DisplayLabel, DnsName, InitProfile, InitValues, NodeRole,
    OperatorTemplate, encode_base64url_32, render_template,
};
use agenc_relay_crypto::{
    AccountHpkePrivateKey, Ed25519PublicKey, Ed25519SecretKey, LoginIndexKey, RollbackGuardRootKey,
    StorageDigest, StorageMasterKey,
};
use agenc_relay_runtime::tls::CLIENT_ALPN;
use agenc_relay_storage::{
    DatabaseHeaderTbs, InitialStorageRecord, LIVE_RECORD_KIND, LOGIN_INDEX_KEY_STATE_KEY,
    LoginIndexKeyState, OPAQUE_FAKE_RECORD_KEY, PersistentRecordValue, SCHEMA_GENERATION,
    StateDirectory, StorageEngineLimits, StorageInitializationConfig, StorageInitializationMode,
    StorageInitializationOutcome, StoredKey, TableId, initialize_storage,
};
use agenc_relay_testkit::TlsFixture;
use agenc_relay_transport::{GroupPolicy, TrustStore, build_client_config};
use agenc_relay_types::{
    DatabaseId, NetworkId, OperatorId, RecoveryEpoch, ServerId, ServerIncarnation,
};
use rustls::ClientConfig;

use super::{
    TestResult, TestRoot, TrustPurpose, create_directory, failure, loopback_ports, pem_certificate,
    protected_path_text, replace_once, trust_manifest, write_private,
};

/// The network every fixture node but a freshly initialized one belongs to.
pub(crate) const NETWORK_ID: NetworkId = NetworkId::from_bytes([1; 32]);
/// The three command rates the fixtures raise above their defaults.
pub(crate) const RAISED_RATES: &str = "\n[limits.rate.preauth_command]\nrefill_tokens = 10\nrefill_seconds = 1\nburst = 50\n\n[limits.rate.registered_command]\nrefill_tokens = 40\nrefill_seconds = 1\nburst = 200\n\n[limits.rate.expensive_query]\nrefill_tokens = 2\nrefill_seconds = 1\nburst = 10\n";
/// The connection rates of a node whose test opens many connections; every
/// client shares one source address.
const RAISED_CONNECTION_RATES: &str = "\n[limits.rate.new_direct]\nrefill_tokens = 16\nrefill_seconds = 1\nburst = 64\n\n[limits.rate.tls_handshake]\nrefill_tokens = 32\nrefill_seconds = 1\nburst = 128\n";
/// The public listener a generated configuration starts with.
const DISABLED_PUBLIC_LISTENER: &str = "enabled = false\npurpose = \"client_tls\"\nbind = \"203.0.113.1:6697\"\nmax_connections = 50000";

const DATABASE_MAX_BYTES: u64 = 1_073_741_824;
const BACKUP_MAX_BYTES: u64 = 2_147_483_648;
const DISK_RESERVE_BYTES: u64 = 67_108_864;

pub(crate) fn reserve_loopback_address() -> TestResult<SocketAddr> {
    Ok(loopback_ports::reserve()?)
}

/// The durable identity of one node: every ID and key is chosen from its
/// seed byte.
pub(crate) struct NodeIdentity {
    seed: u8,
    role: NodeRole,
    name: &'static str,
    server_id: ServerId,
    recovery_epoch: RecoveryEpoch,
    federation_tls: TlsFixture,
}

impl NodeIdentity {
    pub(crate) fn new(seed: u8, role: NodeRole, name: &'static str) -> TestResult<Self> {
        let server_id = ServerId::from_bytes([seed; 16]);
        Ok(Self {
            seed,
            role,
            name,
            server_id,
            recovery_epoch: RecoveryEpoch::from_bytes([seed.wrapping_add(2); 16]),
            federation_tls: TlsFixture::mint_federation([seed.wrapping_add(4); 32], server_id)?,
        })
    }

    /// The node's `offset`th secret.
    const fn secret(&self, offset: u8) -> [u8; 32] {
        [self.seed.wrapping_add(offset); 32]
    }

    fn federation_signing(&self) -> [u8; 32] {
        self.secret(3)
    }

    fn account_hpke(&self) -> [u8; 32] {
        self.secret(13)
    }
}

/// What a node's `[[federation.peer]]` record pins about another node.
pub(crate) struct PeerRecord<'a> {
    pub(crate) server_id: ServerId,
    pub(crate) name: &'a str,
    pub(crate) role: NodeRole,
    pub(crate) recovery_epoch: &'a str,
    /// The TOML list elements of the peer's addresses.
    pub(crate) endpoints: &'a str,
    pub(crate) tls: &'a TlsFixture,
    pub(crate) signing_public_key: [u8; 32],
}

impl PeerRecord<'_> {
    pub(crate) fn render(&self) -> String {
        format!(
            "[[federation.peer]]\nserver_id = \"{}\"\nserver_name = \"{}\"\nrole = \"{}\"\nrecovery_epoch = \"{}\"\nendpoints = [{}]\ncertificate_spki_sha256 = \"{}\"\nsigning_public_key = \"{}\"\nenabled = true\n\n",
            self.server_id.to_base64url(),
            self.name,
            self.role.as_str(),
            self.recovery_epoch,
            self.endpoints,
            encode_base64url_32(self.tls.leaf_spki_sha256()),
            encode_base64url_32(&self.signing_public_key),
        )
    }
}

/// The federation of one node: the coordinator, the address its federation
/// listener binds, and the peers this node keeps a record of.
pub(crate) struct FederationPlan<'a> {
    pub(crate) coordinator: &'a NodeIdentity,
    pub(crate) address: SocketAddr,
    pub(crate) peers: &'a [&'a NodeIdentity],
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
    pub(crate) client_tls: TlsFixture,
    /// What `client_tls` was minted from, for a certificate of the same CA.
    pub(crate) client_tls_seed: [u8; 32],
    pub(crate) network_id: NetworkId,
    pub(crate) server_id: ServerId,
    /// The recovery epoch the node's database was initialized with.
    pub(crate) recovery_epoch: RecoveryEpoch,
    pub(crate) operator_id: OperatorId,
    pub(crate) operator_key: Ed25519SecretKey,
    /// The coordinator's account-service private key, which opens and seals
    /// the envelopes a client of this node exchanges.
    pub(crate) account_hpke: [u8; 32],
}

impl NodeFixture {
    /// A coordinator without federation, served as `node.test`.
    pub(crate) fn standalone() -> TestResult<Self> {
        let identity = NodeIdentity::new(100, NodeRole::Coordinator, "node.test")?;
        Self::create(&identity, "node.test", None)
    }

    pub(crate) fn federated(
        identity: &NodeIdentity,
        plan: &FederationPlan<'_>,
    ) -> TestResult<Self> {
        Self::create(identity, &format!("{}.client", identity.name), Some(plan))
    }

    fn create(
        identity: &NodeIdentity,
        dns_name: &str,
        federation: Option<&FederationPlan<'_>>,
    ) -> TestResult<Self> {
        let root = TestRoot::create()?;
        let etc = root.path().join("etc");
        let tls_dir = etc.join("tls");
        let data_dir = root.path().join("data");
        let keys_dir = data_dir.join("keys");
        let trust_dir = data_dir.join("trust");
        let state_dir = data_dir.join("state");
        let backup_dir = data_dir.join("backups");
        let runtime_dir = root.path().join("run");
        for path in [
            &etc,
            &tls_dir,
            &data_dir,
            &keys_dir,
            &trust_dir,
            &state_dir,
            &backup_dir,
        ] {
            create_directory(path, 0o700)?;
        }
        create_directory(&runtime_dir, 0o750)?;

        let coordinator = federation.map_or(identity, |plan| plan.coordinator);
        let operator_id = OperatorId::from_bytes([identity.seed.wrapping_add(5); 16]);
        let storage_master = identity.secret(7);
        let rollback_guard = identity.secret(8);
        let login_index = identity.secret(9);
        let backup_signing = identity.secret(10);
        let audit_signing = identity.secret(11);
        let operator_key = Ed25519SecretKey::from_bytes(identity.secret(12));
        let opaque = OpaqueProfile::generate(NETWORK_ID)?;
        for (name, bytes) in [
            ("storage-master.key", storage_master),
            ("rollback-guard.key", rollback_guard),
            ("login-index-g1.key", login_index),
            ("federation-signing.key", identity.federation_signing()),
            ("backup-signing.key", backup_signing),
            ("audit-signing.key", audit_signing),
            ("account-service-hpke.key", identity.account_hpke()),
            ("opaque-fake-credential.key", identity.secret(14)),
        ] {
            write_private(&keys_dir.join(name), &bytes)?;
        }
        write_private(
            &keys_dir.join("opaque-server-setup.key"),
            opaque.expose_setup_for_persistence(),
        )?;
        for (name, purpose, signing) in [
            ("backup-trust.toml", TrustPurpose::Backup, backup_signing),
            ("audit-trust.toml", TrustPurpose::Audit, audit_signing),
        ] {
            let public_key = *Ed25519SecretKey::from_bytes(signing)
                .public_key()
                .as_bytes();
            write_private(
                &trust_dir.join(name),
                trust_manifest(purpose, &[public_key])?.as_bytes(),
            )?;
        }
        initialize_database(
            &state_dir,
            DatabaseHeaderTbs::new(
                NETWORK_ID,
                identity.server_id,
                ServerIncarnation::from_bytes([identity.seed.wrapping_add(1); 16]),
                DatabaseId::from_bytes([identity.seed.wrapping_add(6); 16]),
                1,
                SCHEMA_GENERATION,
                identity.recovery_epoch,
            )?,
            storage_master,
            rollback_guard,
            login_index,
            &opaque,
        )?;

        let client_tls_seed = identity.secret(16);
        let client_tls = TlsFixture::mint(client_tls_seed, dns_name)?;
        write_private(
            &tls_dir.join("server.crt"),
            client_tls.leaf_certificate_der(),
        )?;
        write_private(
            &tls_dir.join("server.key"),
            client_tls.leaf_private_key_pkcs8_der(),
        )?;

        let public_address = reserve_loopback_address()?;
        let uid = fs::metadata(root.path())?.uid();
        let account_hpke = coordinator.account_hpke();
        let mut config = render_template(&InitValues {
            profile: InitProfile::Public,
            network_id: NETWORK_ID,
            server_id: identity.server_id,
            role: identity.role,
            coordinator_server_id: coordinator.server_id,
            server_name: DnsName::parse(identity.name)?,
            display_name: DisplayLabel::parse("FixtureNode")?,
            data_dir: data_dir.clone(),
            runtime_dir: runtime_dir.clone(),
            tls_dir: tls_dir.clone(),
            dns_name: Some(DnsName::parse(dns_name)?),
            account_service_hpke_public_key: *AccountHpkePrivateKey::from_bytes(account_hpke)?
                .public_key()?
                .as_bytes(),
            operator: OperatorTemplate {
                local_uid: uid,
                operator_id,
                signing_public_key: *operator_key.public_key().as_bytes(),
            },
        })?;
        apply_fixture_sizes(&mut config)?;
        enable_public_listener(&mut config, public_address)?;
        enable_local_admin(&mut config)?;
        replace_once(
            &mut config,
            "registration = \"closed\"",
            "registration = \"open\"",
        )?;
        if let Some(plan) = federation {
            admit_many_connections(&mut config)?;
            federate(&mut config, identity, plan, &tls_dir)?;
        }
        let config_path = etc.join("config.toml");
        write_private(&config_path, config.as_bytes())?;
        Ok(Self {
            root,
            config_path,
            log_dir: data_dir.join("logs"),
            data_dir,
            admin_socket: runtime_dir.join("admin.sock"),
            public_address,
            name: identity.name,
            dns_name: dns_name.to_owned(),
            client_tls,
            client_tls_seed,
            network_id: NETWORK_ID,
            server_id: identity.server_id,
            recovery_epoch: identity.recovery_epoch,
            operator_id,
            operator_key,
            account_hpke,
        })
    }

    /// TLS settings of a client that trusts this node's test CA.
    pub(crate) fn client_config(&self) -> TestResult<Arc<ClientConfig>> {
        Ok(build_client_config(
            TrustStore::parse(self.client_tls.ca_certificate_der())?,
            Some(CLIENT_ALPN),
            None,
            GroupPolicy::HybridPreferred,
        )?)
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

    /// The quoted value of one top-level configuration key.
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

    /// Pins a new recovery epoch in the node's record of `peer`.
    pub(crate) fn repin_peer_epoch(&self, peer: ServerId, epoch: &str) -> TestResult {
        self.edit_config(|config| {
            let start = config
                .find(&format!("server_id = \"{}\"\n", peer.to_base64url()))
                .ok_or_else(|| failure("configuration lacks the peer"))?;
            let (head, record) = config.split_at(start);
            let (before, pin) = record
                .split_once("recovery_epoch = \"")
                .ok_or_else(|| failure("peer record lacks a recovery epoch"))?;
            let (_, after) = pin
                .split_once('"')
                .ok_or_else(|| failure("peer record has an open recovery epoch"))?;
            *config = format!("{head}{before}recovery_epoch = \"{epoch}\"{after}");
            Ok(())
        })
    }

    /// The public half of the signing key `key` names.
    pub(crate) fn configured_public_key(&self, key: &str) -> TestResult<Ed25519PublicKey> {
        Ok(Ed25519SecretKey::from_bytes(self.configured_key(key)?).public_key())
    }

    /// The 32-byte key in the file one configuration key names.
    pub(crate) fn configured_key(&self, key: &str) -> TestResult<[u8; 32]> {
        read_key(&self.config_path_value(key)?)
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

/// Reads one raw 32-byte key file.
pub(crate) fn read_key(path: &Path) -> TestResult<[u8; 32]> {
    fs::read(path)?
        .try_into()
        .map_err(|_| failure(format!("{} is not a 32-byte key", path.display())))
}

/// Gives a generated configuration the memory, storage, shutdown and rate
/// settings of a small test node.
pub(crate) fn apply_fixture_sizes(config: &mut String) -> TestResult {
    for (old, new) in [
        (
            "memory_budget_bytes = 6442450944",
            "memory_budget_bytes = 1073741824".to_owned(),
        ),
        (
            "quiesce_seconds = 5\ndrain_seconds = 20\nflush_seconds = 10\nstop_seconds = 5",
            "quiesce_seconds = 2\ndrain_seconds = 4\nflush_seconds = 10\nstop_seconds = 8"
                .to_owned(),
        ),
        (
            "database_max_bytes = 85899345920\nbackup_max_bytes = 107374182400",
            format!(
                "database_max_bytes = {DATABASE_MAX_BYTES}\nbackup_max_bytes = {BACKUP_MAX_BYTES}"
            ),
        ),
        (
            "disk_reserve_bytes = 1073741824\ndisk_reserve_percent = 5",
            format!("disk_reserve_bytes = {DISK_RESERVE_BYTES}\ndisk_reserve_percent = 1"),
        ),
        (
            "integrity_checkpoint_manifests = 100000",
            "integrity_checkpoint_manifests = 10000".to_owned(),
        ),
        ("\n[privacy]", format!("{RAISED_RATES}\n[privacy]")),
    ] {
        replace_once(config, old, &new)?;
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

pub(crate) fn enable_public_listener(config: &mut String, address: SocketAddr) -> TestResult {
    replace_once(
        config,
        DISABLED_PUBLIC_LISTENER,
        &format!(
            "enabled = true\npurpose = \"client_tls\"\nbind = \"{address}\"\nmax_connections = 32"
        ),
    )
}

/// Enables the local admin listener and lets the operator read federation
/// statistics.
pub(crate) fn enable_local_admin(config: &mut String) -> TestResult {
    replace_once(
        config,
        "enabled = false\npurpose = \"admin_local\"",
        "enabled = true\npurpose = \"admin_local\"",
    )?;
    replace_once(
        config,
        "\"channels\", \"backup\", \"audit\", \"process\"]",
        "\"channels\", \"federation\", \"backup\", \"audit\", \"process\"]",
    )
}

fn federate(
    config: &mut String,
    identity: &NodeIdentity,
    plan: &FederationPlan<'_>,
    tls_dir: &Path,
) -> TestResult {
    let mut peers = String::new();
    for peer in plan.peers {
        let endpoints = match peer.role {
            NodeRole::Coordinator => format!("\"tcp:{}\"", plan.address),
            NodeRole::Edge => String::new(),
        };
        let signing = Ed25519SecretKey::from_bytes(peer.federation_signing());
        peers.push_str(
            &PeerRecord {
                server_id: peer.server_id,
                name: peer.name,
                role: peer.role,
                recovery_epoch: &peer.recovery_epoch.to_base64url(),
                endpoints: &endpoints,
                tls: &peer.federation_tls,
                signing_public_key: *signing.public_key().as_bytes(),
            }
            .render(),
        );
    }
    let trusted = plan
        .peers
        .iter()
        .map(|peer| &peer.federation_tls)
        .collect::<Vec<_>>();
    let listener = (identity.role == NodeRole::Coordinator).then_some(plan.address);
    enable_federation(
        config,
        tls_dir,
        &identity.federation_tls,
        &trusted,
        &peers,
        listener,
    )
}

/// Enrolls a node's federation certificate and the CA bundle of its peers,
/// and enables federation with the rendered `peers`. The coordinator serves
/// the federation listener; an edge keeps the entry disabled and dials with
/// its certificate.
pub(crate) fn enable_federation(
    config: &mut String,
    tls_dir: &Path,
    own: &TlsFixture,
    trusted: &[&TlsFixture],
    peers: &str,
    listener: Option<SocketAddr>,
) -> TestResult {
    let certificate = tls_dir.join("federation.crt");
    let private_key = tls_dir.join("federation.key");
    let ca_bundle = tls_dir.join("federation-ca.pem");
    write_private(&certificate, own.leaf_certificate_der())?;
    write_private(&private_key, own.leaf_private_key_pkcs8_der())?;
    // Each fixture mints its own CA, so the bundle is their concatenation.
    let bundle = trusted
        .iter()
        .map(|peer| pem_certificate(peer.ca_certificate_der()))
        .collect::<String>();
    write_private(&ca_bundle, bundle.as_bytes())?;
    let ca_bundle = protected_path_text(&ca_bundle)?;
    let (enabled, bind) = listener.map_or((false, "127.0.0.1:1".to_owned()), |address| {
        (true, address.to_string())
    });
    replace_once(
        config,
        "enabled = false\nsigning_private_key_file",
        &format!("enabled = true\nprivate_ca_file = \"{ca_bundle}\"\nsigning_private_key_file"),
    )?;
    replace_once(
        config,
        "connect_timeout_seconds = 10\n\n",
        &format!("connect_timeout_seconds = 10\n\n{peers}"),
    )?;
    replace_once(
        config,
        "[[listeners.endpoint]]\nname = \"admin-local\"",
        &format!(
            "[[listeners.endpoint]]\nname = \"federation\"\nenabled = {enabled}\npurpose = \"federation\"\nbind = \"{bind}\"\nmax_connections = 64\ntls_certificate_file = \"{}\"\ntls_private_key_file = \"{}\"\nclient_ca_file = \"{ca_bundle}\"\n\n[[listeners.endpoint]]\nname = \"admin-local\"",
            protected_path_text(&certificate)?,
            protected_path_text(&private_key)?,
        ),
    )
}

/// The storage limits the generated configuration sets.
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

fn initialize_database(
    state_dir: &Path,
    header_tbs: DatabaseHeaderTbs,
    storage_master: [u8; 32],
    rollback_guard: [u8; 32],
    login_index: [u8; 32],
    opaque: &OpaqueProfile,
) -> TestResult {
    let login_key = LoginIndexKey::from_bytes(login_index);
    let key_state = LoginIndexKeyState::stable(1, login_key.key_id(NETWORK_ID))?;
    let key_state_record = InitialStorageRecord::new(
        TableId::LoginIndexKeyState,
        StoredKey::new(LOGIN_INDEX_KEY_STATE_KEY.to_vec())?,
        1,
        key_state.encode()?,
    )?;
    let fake_record = PersistentRecordValue::new(
        TableId::OpaqueRecord,
        LIVE_RECORD_KIND,
        1,
        0,
        None,
        Vec::new(),
        opaque.expose_fake_record_for_persistence().to_vec(),
    )?;
    let fake_record = InitialStorageRecord::new(
        TableId::OpaqueRecord,
        StoredKey::new(OPAQUE_FAKE_RECORD_KEY.to_vec())?,
        1,
        fake_record.encode()?,
    )?;
    let outcome = initialize_storage(StorageInitializationConfig {
        state_directory: StateDirectory::open(state_dir)?,
        header_tbs,
        storage_master_key: StorageMasterKey::from_bytes(storage_master),
        rollback_guard_root_key: RollbackGuardRootKey::from_bytes(rollback_guard),
        mode: StorageInitializationMode::Live,
        initial_records: vec![key_state_record, fake_record],
        account_service_response_count: 0,
        state_generation: 1,
        predecessor_guard_hash: StorageDigest::from_bytes([0; 32]),
        limits: engine_limits(),
    })?;
    if !matches!(outcome, StorageInitializationOutcome::Complete { .. }) {
        return Err(failure("storage initialization became indeterminate"));
    }
    Ok(())
}
