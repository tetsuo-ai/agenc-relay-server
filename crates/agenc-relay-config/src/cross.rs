//! The rules between several settings. A report says what the operator has to do.

use std::collections::HashSet;
use std::path::Path;

use crate::accounts::RegistrationPolicy;
use crate::bounds::MAX_FEDERATION_OR_ADMIN_CONNECTIONS;
use crate::config::Config;
use crate::error::{ConfigError, IssueSink, SchemaKey, ValidationStage};
use crate::limits::LimitKey;
use crate::listeners::ListenerPurpose;
use crate::memory::{memory_pool, working_set};
use crate::network::NodeRole;
use crate::paths::{
    BACKUP_DIR_RULE, FILE_LOCATION_RULE, RUNTIME_DIR_RULE, STATE_DIR_RULE, index_u16, is_within,
};
use crate::scalar::PeerEndpoint;

/// Checks all rules and reports every mistake, not only the first.
pub(crate) fn validate(config: &Config, sink: &mut IssueSink) {
    let mut rules = Rules {
        stage: ValidationStage::LocalIdentity,
        sink,
    };
    identity(config, &mut rules);
    client_endpoints(config, &mut rules);
    account_files(config, &mut rules);
    directories(config, &mut rules);
    rules.stage = ValidationStage::ListenerUnion;
    listeners(config, &mut rules);
    rules.stage = ValidationStage::Topology;
    federation(config, &mut rules);
    peers(config, &mut rules);
    operators(config, &mut rules);
    rules.stage = ValidationStage::ResourceArithmetic;
    limits(config, &mut rules);
    memory(config, &mut rules);
}

struct Rules<'a> {
    stage: ValidationStage,
    sink: &'a mut IssueSink,
}

impl Rules<'_> {
    /// Tells the operator what to do with the key, unless the rule holds.
    fn require(&mut self, holds: bool, key: SchemaKey, instruction: &'static str) {
        if !holds {
            self.sink
                .push(self.stage, key, ConfigError::Conflict(instruction));
        }
    }
}

fn identity(config: &Config, rules: &mut Rules<'_>) {
    let coordinator = config.network.role == NodeRole::Coordinator;
    let own_id = config.network.coordinator_server_id == config.server.server_id;
    let key = SchemaKey::new("network", "coordinator_server_id");
    rules.require(
        own_id || !coordinator,
        key,
        "use the value of server.server_id; this node is the coordinator",
    );
    rules.require(
        !own_id || coordinator,
        key,
        "use the server_id of the coordinator; this node is an edge",
    );
}

/// Whatever the relay announces to clients is served, and they can recognise it.
fn client_endpoints(config: &Config, rules: &mut Rules<'_>) {
    let network = &config.network;
    let purposes = config.enabled_purposes();
    let onion = purposes.contains(&ListenerPurpose::ClientOnion);
    let dns = purposes.contains(&ListenerPurpose::ClientTls)
        || purposes.contains(&ListenerPurpose::ClientWss);
    let serves_edges = config.federation.enabled && network.role == NodeRole::Coordinator;
    rules.require(
        dns || onion || serves_edges,
        SchemaKey::new("listeners", "endpoint"),
        "enable a client listener; only a coordinator that serves edges can do without one",
    );
    rules.require(
        dns || network.dns.is_none(),
        SchemaKey::new("network", "dns_name"),
        "enable a client_tls or client_wss listener, or remove the dns lines",
    );
    rules.require(
        onion || network.onion.is_none(),
        SchemaKey::new("network", "onion_address"),
        "enable the client_onion listener, or remove the onion lines",
    );
    // A listener for browsers is announced only if there is none for clients over TCP.
    let announced = if purposes.contains(&ListenerPurpose::ClientTls) {
        ListenerPurpose::ClientTls
    } else {
        ListenerPurpose::ClientWss
    };
    let own_key = config.listeners.iter().any(|listener| {
        listener.enabled && listener.purpose == announced && listener.makes_certificate()
    });
    let pinned = network
        .dns
        .as_ref()
        .is_some_and(|dns| dns.tls_spki_sha256.is_some());
    let key = SchemaKey::new("network", "dns_tls_spki_sha256");
    rules.require(
        pinned || !own_key,
        key,
        "set the SHA-256 of the relay's TLS key; clients cannot recognise a listener without tls_certificate_file otherwise",
    );
    rules.require(
        own_key || !pinned || !dns,
        key,
        "remove this; it is for the relay's own key, but the listener at this name has tls_certificate_file",
    );
}

/// The coordinator runs the account service. No other node may hold the keys for it.
fn account_files(config: &Config, rules: &mut Rules<'_>) {
    let accounts = &config.accounts;
    let needed = "name the file; the coordinator needs this key";
    let files = [
        (
            "account_service_private_key_file",
            &accounts.account_service_private_key_file,
            true,
            needed,
        ),
        (
            "opaque_server_setup_file",
            &accounts.opaque_server_setup_file,
            true,
            needed,
        ),
        (
            "opaque_fake_credential_key_file",
            &accounts.opaque_fake_credential_key_file,
            true,
            needed,
        ),
        (
            "invitation_key_file",
            &accounts.invitation_key_file,
            accounts.registration == RegistrationPolicy::Invite,
            "name the file, or set registration to \"open\" or \"closed\"",
        ),
    ];
    for (field, file, required, instruction) in files {
        let key = SchemaKey::new("accounts", field);
        match config.network.role {
            NodeRole::Coordinator => {
                rules.require(file.is_some() || !required, key, instruction);
            }
            NodeRole::Edge => rules.require(
                file.is_none(),
                key,
                "remove this; only the coordinator may hold this key",
            ),
        }
    }
}

/// The directories do not overlap, and no secret lies where the daemon writes by itself.
fn directories(config: &Config, rules: &mut Rules<'_>) {
    let data = config.server.data_dir.as_path();
    let runtime = config.server.runtime_dir.as_path();
    let state = config.storage.state_dir.as_path();
    let backup = config.storage.backup_dir.as_path();
    rules.require(
        is_within(state, data)
            && state != data
            && !overlaps(state, runtime)
            && !overlaps(state, backup),
        SchemaKey::new("storage", "state_dir"),
        STATE_DIR_RULE,
    );
    rules.require(
        !overlaps(backup, runtime) && backup != data,
        SchemaKey::new("storage", "backup_dir"),
        BACKUP_DIR_RULE,
    );
    rules.require(
        runtime != data,
        SchemaKey::new("server", "runtime_dir"),
        RUNTIME_DIR_RULE,
    );
    for (key, path) in config.secret_paths() {
        rules.require(
            ![state, backup, runtime]
                .iter()
                .any(|directory| is_within(&path, directory)),
            key,
            FILE_LOCATION_RULE,
        );
    }
}

fn overlaps(left: &Path, right: &Path) -> bool {
    is_within(left, right) || is_within(right, left)
}

fn listeners(config: &Config, rules: &mut Rules<'_>) {
    let listens_for_peers =
        config.federation.enabled && config.network.role == NodeRole::Coordinator;
    let mut names = HashSet::new();
    let mut addresses = HashSet::new();
    let mut federation = 0;
    for (index, listener) in config.listeners.iter().enumerate() {
        let key = |field| SchemaKey::indexed("listeners.endpoint", index_u16(index), field);
        rules.require(
            names.insert(&listener.name),
            key("name"),
            "choose another name; an earlier listener has this one",
        );
        rules.require(
            !listener.enabled || addresses.insert(&listener.bind),
            key("bind"),
            "choose another address; an earlier enabled listener has this one",
        );
        if listener.purpose.is_client() {
            rules.require(
                listener.max_connections <= config.limits.values.get(LimitKey::ClientConnections),
                key("max_connections"),
                "use at most the value of limits.client_connections",
            );
        } else {
            rules.require(
                listener.max_connections <= MAX_FEDERATION_OR_ADMIN_CONNECTIONS,
                key("max_connections"),
                "use at most 64",
            );
        }
        if let Some(wss) = &listener.wss {
            rules.require(
                wss.allow_missing_origin || !wss.allowed_origins.is_empty(),
                key("allowed_origins"),
                "name the web origins that may connect, or set allow_missing_origin = true",
            );
        }
        if listener.enabled && listener.purpose == ListenerPurpose::Federation {
            federation += 1;
            rules.require(
                listens_for_peers,
                key("enabled"),
                "disable this listener; only a coordinator with federation.enabled = true uses it",
            );
        }
    }
    let key = SchemaKey::new("listeners", "endpoint");
    rules.require(
        !listens_for_peers || federation == 1,
        key,
        "enable exactly one federation listener; the edges connect to it",
    );
    for purpose in [ListenerPurpose::AdminLocal, ListenerPurpose::AdminTls] {
        let count = config
            .listeners
            .iter()
            .filter(|listener| listener.purpose == purpose)
            .count();
        rules.require(
            count <= 1,
            key,
            "keep at most one admin_local and one admin_tls listener",
        );
    }
}

fn federation(config: &Config, rules: &mut Rules<'_>) {
    let federation = &config.federation;
    let key = |field| SchemaKey::new("federation", field);
    rules.require(
        !federation.enabled || federation.signing_private_key_file.is_some(),
        key("signing_private_key_file"),
        "name the file with the signing key of this node, or set enabled = false",
    );
    rules.require(
        !federation.enabled || federation.tls_private_key_file.is_some(),
        key("tls_private_key_file"),
        "name the file with the TLS key of this node, or set enabled = false",
    );
    let onion = federation
        .peers
        .iter()
        .flat_map(|peer| &peer.endpoints)
        .any(|endpoint| matches!(endpoint, PeerEndpoint::Onion { .. }));
    rules.require(
        !onion || federation.tor_socks_endpoint.is_some(),
        key("tor_socks_endpoint"),
        "set the SOCKS address of the local Tor; a peer has an onion endpoint",
    );
    rules.require(
        !federation.enabled
            || config.network.role == NodeRole::Coordinator
            || federation.peers.len() == 1,
        key("peer"),
        "keep exactly one peer, the coordinator; this node is an edge",
    );
}

fn peers(config: &Config, rules: &mut Rules<'_>) {
    let mut ids = HashSet::new();
    let mut names = HashSet::new();
    let mut tls_keys = HashSet::new();
    let mut signing_keys = HashSet::new();
    for (index, peer) in config.federation.peers.iter().enumerate() {
        let key = |field| SchemaKey::indexed("federation.peer", index_u16(index), field);
        rules.require(
            config.federation.enabled || !peer.enabled,
            key("enabled"),
            "disable this peer, or set federation.enabled = true",
        );
        rules.require(
            ids.insert(peer.server_id),
            key("server_id"),
            "correct this; an earlier peer has the same value",
        );
        rules.require(
            names.insert(&peer.server_name),
            key("server_name"),
            "correct this; an earlier peer has the same value",
        );
        rules.require(
            peer.server_name != config.server.name,
            key("server_name"),
            "use the name of the peer; this is the name of the local node",
        );
        rules.require(
            tls_keys.insert(peer.tls_spki_sha256),
            key("tls_spki_sha256"),
            "correct this; an earlier peer has the same value",
        );
        rules.require(
            signing_keys.insert(peer.signing_key_fingerprint),
            key("signing_key_fingerprint"),
            "correct this; an earlier peer has the same value",
        );
        rules.require(
            peer.signing_key_fingerprint != peer.tls_spki_sha256,
            key("signing_key_fingerprint"),
            "use the fingerprint of the signing key; this is the value of tls_spki_sha256",
        );
        match config.network.role {
            NodeRole::Coordinator => {
                rules.require(
                    peer.server_id != config.server.server_id,
                    key("server_id"),
                    "use the server_id of the peer; this is the one of the local node",
                );
                rules.require(
                    peer.role == NodeRole::Edge,
                    key("role"),
                    "use \"edge\"; this node is the coordinator",
                );
                rules.require(
                    peer.endpoints.is_empty(),
                    key("endpoints"),
                    "remove this; the edges connect to the coordinator",
                );
            }
            NodeRole::Edge => {
                rules.require(
                    peer.server_id == config.network.coordinator_server_id,
                    key("server_id"),
                    "use the value of network.coordinator_server_id",
                );
                rules.require(
                    peer.role == NodeRole::Coordinator,
                    key("role"),
                    "use \"coordinator\"; an edge has no other peers",
                );
                rules.require(
                    !peer.endpoints.is_empty(),
                    key("endpoints"),
                    "name an address of the coordinator's federation listener",
                );
                let is_onion =
                    |endpoint: &PeerEndpoint| matches!(endpoint, PeerEndpoint::Onion { .. });
                rules.require(
                    peer.endpoints.iter().all(is_onion) || !peer.endpoints.iter().any(is_onion),
                    key("endpoints"),
                    "use onion or tcp addresses, not both; when Tor fails, this edge would connect directly",
                );
            }
        }
    }
}

fn operators(config: &Config, rules: &mut Rules<'_>) {
    let local_admin = config
        .listeners
        .iter()
        .find_map(|listener| listener.local_admin.as_ref());
    let mut ids = HashSet::new();
    let mut signing_keys = HashSet::new();
    let mut tls_keys = HashSet::new();
    let mut uids = HashSet::new();
    let mut gids = HashSet::new();
    for (index, operator) in config.moderation.operators.iter().enumerate() {
        let key = |field| SchemaKey::indexed("moderation.operator", index_u16(index), field);
        rules.require(
            ids.insert(operator.operator_id),
            key("operator_id"),
            "correct this; an earlier operator has the same value",
        );
        rules.require(
            signing_keys.insert(operator.signing_key_fingerprint),
            key("signing_key_fingerprint"),
            "correct this; an earlier operator has the same value",
        );
        rules.require(
            operator
                .tls_spki_sha256
                .is_none_or(|tls_key| tls_keys.insert(tls_key)),
            key("tls_spki_sha256"),
            "correct this; an earlier operator has the same value",
        );
        rules.require(
            operator.tls_spki_sha256 != Some(operator.signing_key_fingerprint),
            key("signing_key_fingerprint"),
            "use the fingerprint of the signing key; this is the value of tls_spki_sha256",
        );
        rules.require(
            operator.local_uids.iter().all(|uid| uids.insert(*uid)),
            key("local_uids"),
            "remove the user that an earlier operator has; it would not be clear who acts",
        );
        rules.require(
            operator.local_gids.iter().all(|gid| gids.insert(*gid)),
            key("local_gids"),
            "remove the group that an earlier operator has; it would not be clear who acts",
        );
        if let Some(policy) = local_admin {
            rules.require(
                operator
                    .local_uids
                    .iter()
                    .all(|uid| policy.allowed_uids.contains(uid)),
                key("local_uids"),
                "add these users to allowed_uids of the admin_local listener",
            );
            rules.require(
                operator
                    .local_gids
                    .iter()
                    .all(|gid| policy.allowed_gids.contains(gid)),
                key("local_gids"),
                "add these groups to allowed_gids of the admin_local listener",
            );
        }
    }
    let remote_operator = config
        .moderation
        .operators
        .iter()
        .any(|operator| operator.enabled && operator.tls_spki_sha256.is_some());
    rules.require(
        remote_operator
            || !config
                .enabled_purposes()
                .contains(&ListenerPurpose::AdminTls),
        SchemaKey::new("moderation", "operator"),
        "set tls_spki_sha256 of an enabled operator, or disable the admin_tls listener",
    );
}

fn limits(config: &Config, rules: &mut Rules<'_>) {
    let get = |key| config.limits.values.get(key);
    let storage = &config.storage;
    let conversations = &config.conversations;
    rules.require(
        config.server.crypto_worker_threads
            <= get(LimitKey::ChannelKeyJobs).saturating_add(get(LimitKey::OpaqueJobs)),
        SchemaKey::new("server", "crypto_worker_threads"),
        "use at most limits.channel_key_jobs + limits.opaque_jobs",
    );
    rules.require(
        get(LimitKey::ClientControlOutputBytes).saturating_add(get(LimitKey::ResponseBatchBytes))
            <= get(LimitKey::ClientOutputBytes),
        SchemaKey::new("limits", "client_output_bytes"),
        "use at least client_control_output_bytes + response_batch_bytes; otherwise a large answer disconnects its client",
    );
    // A listener keeps a place for the handshake of its next client.
    let with_tls = config
        .listeners
        .iter()
        .filter(|listener| listener.enabled && listener.purpose != ListenerPurpose::AdminLocal)
        .count();
    rules.require(
        u64::try_from(with_tls).is_ok_and(|count| count <= get(LimitKey::TlsHandshakes)),
        SchemaKey::new("limits", "tls_handshakes"),
        "use at least the number of enabled listeners with TLS; otherwise one of them can hold back the others",
    );
    rules.require(
        get(LimitKey::InvitesPerChannel) <= get(LimitKey::InvitesGlobal),
        SchemaKey::new("limits", "invites_per_channel"),
        "use at most invites_global",
    );
    rules.require(
        get(LimitKey::InvitesPerPrincipal) <= get(LimitKey::InvitesGlobal),
        SchemaKey::new("limits", "invites_per_principal"),
        "use at most invites_global",
    );
    rules.require(
        get(LimitKey::QuerySnapshotRows) <= get(LimitKey::QuerySnapshotRowsGlobal),
        SchemaKey::new("limits", "query_snapshot_rows"),
        "use at most query_snapshot_rows_global",
    );
    // The answer has a line for every member and a last one.
    rules.require(
        get(LimitKey::MembersPerChannel) < get(LimitKey::QuerySnapshotRows),
        SchemaKey::new("limits", "members_per_channel"),
        "use less than query_snapshot_rows; otherwise nobody can list the members of a full channel",
    );
    rules.require(
        storage.database_max_bytes <= storage.backup_max_bytes,
        SchemaKey::new("storage", "database_max_bytes"),
        "use at most backup_max_bytes; a full database would not fit into a backup",
    );
    rules.require(
        conversations.conversation_max_bytes <= conversations.total_max_bytes,
        SchemaKey::new("conversations", "conversation_max_bytes"),
        "use at most total_max_bytes",
    );
    rules.require(
        conversations.total_max_bytes <= storage.database_max_bytes / 2,
        SchemaKey::new("conversations", "total_max_bytes"),
        "use at most half of storage.database_max_bytes",
    );
}

/// The memory budget has room for the largest connection and for the configured queries.
fn memory(config: &Config, rules: &mut Rules<'_>) {
    let server = &config.server;
    let budget = SchemaKey::new("server", "memory_budget_bytes");
    let pool = memory_pool(server.memory_budget_bytes, server.crypto_worker_threads);
    rules.require(
        pool.is_some(),
        budget,
        "raise this or lower crypto_worker_threads",
    );
    let Some(pool) = pool else {
        return;
    };
    let arena = config.limits.values.get(LimitKey::ParsedArenaBytes);
    let largest = config
        .enabled_purposes()
        .into_iter()
        .map(|purpose| working_set(purpose, arena))
        .try_fold(0_u64, |largest, set| set.map(|set| largest.max(set)));
    rules.require(
        largest.is_some_and(|largest| largest <= pool),
        budget,
        "raise this; the largest connection does not fit into it",
    );
    rules.require(
        config.limits.values.get(LimitKey::QuerySnapshotBytesGlobal) <= pool,
        SchemaKey::new("limits", "query_snapshot_bytes_global"),
        "lower this or raise server.memory_budget_bytes",
    );
}
