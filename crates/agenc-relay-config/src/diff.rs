//! Which settings differ between two configurations, and which of them need a restart.

use crate::accounts::AccountsConfig;
use crate::config::Config;
use crate::conversations::ConversationsConfig;
use crate::error::SchemaKey;
use crate::federation::{FederationConfig, PeerConfig};
use crate::limits::{LIMIT_ROWS, LimitKey, LimitsConfig, RATE_ROWS};
use crate::listeners::ListenerConfig;
use crate::moderation::{ModerationConfig, OperatorConfig};
use crate::network::NetworkConfig;
use crate::paths::index_u16;
use crate::privacy::PrivacyConfig;
use crate::server::ServerConfig;
use crate::storage::StorageConfig;

/// The limits that a relay reads when it prepares its links to other relays.
const LINK_LIMITS: [LimitKey; 3] = [
    LimitKey::FederationOutputBytes,
    LimitKey::BaseOutboxBytesPerEdge,
    LimitKey::BaseOutboxObjectsPerEdge,
];

/// The settings that have another value in the new configuration.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ConfigDiff {
    /// Those that a running relay takes over.
    pub reloadable: Vec<SchemaKey>,
    /// Those that need a restart.
    pub restart_only: Vec<SchemaKey>,
    /// The first of `[limits]` that a running relay would raise. An operator can do that, a
    /// signal cannot.
    pub raised_limit: Option<SchemaKey>,
}

impl ConfigDiff {
    /// Compares the configuration in effect with a new one.
    #[must_use]
    pub fn compute(active: &Config, candidate: &Config) -> Self {
        let mut diff = Self::default();
        diff.network(&active.network, &candidate.network);
        diff.server(&active.server, &candidate.server);
        diff.elements(
            ("listeners.endpoint", "name"),
            (&active.listeners, &candidate.listeners),
            |listener| &listener.name,
            Self::listener,
        );
        diff.federation(&active.federation, &candidate.federation);
        diff.elements(
            ("federation.peer", "server_id"),
            (&active.federation.peers, &candidate.federation.peers),
            |peer| &peer.server_id,
            Self::peer,
        );
        diff.storage(&active.storage, &candidate.storage);
        diff.accounts(&active.accounts, &candidate.accounts);
        diff.conversations(active.conversations, candidate.conversations);
        diff.limits(&active.limits, &candidate.limits);
        diff.privacy(&active.privacy, &candidate.privacy);
        diff.moderation(&active.moderation, &candidate.moderation);
        diff.elements(
            ("moderation.operator", "operator_id"),
            (
                &active.moderation.operators,
                &candidate.moderation.operators,
            ),
            |operator| &operator.operator_id,
            Self::operator,
        );
        diff
    }

    /// Whether the two are the same.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.reloadable.is_empty() && self.restart_only.is_empty()
    }

    fn table(&mut self, name: &'static str) -> TableDiff<'_> {
        TableDiff {
            diff: self,
            name,
            index: None,
        }
    }

    /// Compares the tables of an array. They have a name of their own, so their order has no
    /// meaning. To add or to remove one takes a restart.
    fn elements<T, Name: PartialEq>(
        &mut self,
        (array, name_field): (&'static str, &'static str),
        (from, to): (&[T], &[T]),
        name: impl Fn(&T) -> &Name,
        compare: impl Fn(&mut TableDiff<'_>, &T, &T),
    ) {
        for (index, new) in to.iter().enumerate() {
            let mut table = TableDiff {
                diff: self,
                name: array,
                index: Some(index_u16(index)),
            };
            match from.iter().find(|old| name(old) == name(new)) {
                Some(old) => compare(&mut table, old, new),
                None => table.changed_at_a_restart(name_field),
            }
        }
        if from.len() > to.len() {
            self.restart_only.push(SchemaKey::new(array, ""));
        }
    }

    fn network(&mut self, from: &NetworkConfig, to: &NetworkConfig) {
        let mut table = self.table("network");
        table.reload("display_name", &from.display_name, &to.display_name);
        table.restart("network_id", &from.network_id, &to.network_id);
        table.restart("role", from.role, to.role);
        table.restart(
            "coordinator_server_id",
            from.coordinator_server_id,
            to.coordinator_server_id,
        );
        let (old, new) = (from.dns.as_ref(), to.dns.as_ref());
        table.restart(
            "dns_name",
            old.map(|dns| &dns.name),
            new.map(|dns| &dns.name),
        );
        if let (Some(old), Some(new)) = (old, new) {
            table.restart("dns_port", old.port, new.port);
            table.restart(
                "dns_tls_spki_sha256",
                old.tls_spki_sha256,
                new.tls_spki_sha256,
            );
        }
        let (old, new) = (from.onion.as_ref(), to.onion.as_ref());
        table.restart(
            "onion_address",
            old.map(|onion| &onion.address),
            new.map(|onion| &onion.address),
        );
        if let (Some(old), Some(new)) = (old, new) {
            table.restart("onion_port", old.port, new.port);
            table.restart(
                "onion_tls_spki_sha256",
                old.tls_spki_sha256,
                new.tls_spki_sha256,
            );
        }
    }

    fn server(&mut self, from: &ServerConfig, to: &ServerConfig) {
        let mut table = self.table("server");
        table.restart("server_id", from.server_id, to.server_id);
        table.restart("name", &from.name, &to.name);
        table.restart("data_dir", &from.data_dir, &to.data_dir);
        table.restart("runtime_dir", &from.runtime_dir, &to.runtime_dir);
        table.restart(
            "memory_budget_bytes",
            from.memory_budget_bytes,
            to.memory_budget_bytes,
        );
        table.restart(
            "tokio_worker_threads",
            from.tokio_worker_threads,
            to.tokio_worker_threads,
        );
        table.restart(
            "crypto_worker_threads",
            from.crypto_worker_threads,
            to.crypto_worker_threads,
        );
        let (old, new) = (from.shutdown, to.shutdown);
        table.lower("quiesce_seconds", old.quiesce_seconds, new.quiesce_seconds);
        table.lower("drain_seconds", old.drain_seconds, new.drain_seconds);
        table.lower("flush_seconds", old.flush_seconds, new.flush_seconds);
        table.lower("stop_seconds", old.stop_seconds, new.stop_seconds);
        table.restart(
            "require_locked_secrets",
            from.require_locked_secrets,
            to.require_locked_secrets,
        );
    }

    fn listener(table: &mut TableDiff<'_>, from: &ListenerConfig, to: &ListenerConfig) {
        table.restart("enabled", from.enabled, to.enabled);
        table.restart("purpose", from.purpose, to.purpose);
        table.restart("bind", &from.bind, &to.bind);
        table.lower("max_connections", from.max_connections, to.max_connections);
        let (old, new) = (from.tls.as_ref(), to.tls.as_ref());
        table.restart(
            "tls_private_key_file",
            old.map(|files| &files.private_key_file),
            new.map(|files| &files.private_key_file),
        );
        let old = old.and_then(|files| files.certificate_file.as_ref());
        let new = new.and_then(|files| files.certificate_file.as_ref());
        // Next to a certificate, the other file holds another kind of key.
        if old.is_some() == new.is_some() {
            table.reload("tls_certificate_file", old, new);
        } else {
            table.restart("tls_certificate_file", old, new);
        }
        let (old, new) = (from.wss.as_ref(), to.wss.as_ref());
        table.reload(
            "allowed_origins",
            old.map(|policy| &policy.allowed_origins),
            new.map(|policy| &policy.allowed_origins),
        );
        table.reload(
            "allow_missing_origin",
            old.map(|policy| policy.allow_missing_origin),
            new.map(|policy| policy.allow_missing_origin),
        );
        let (old, new) = (from.local_admin.as_ref(), to.local_admin.as_ref());
        table.restart(
            "allowed_uids",
            old.map(|policy| &policy.allowed_uids),
            new.map(|policy| &policy.allowed_uids),
        );
        table.restart(
            "allowed_gids",
            old.map(|policy| &policy.allowed_gids),
            new.map(|policy| &policy.allowed_gids),
        );
    }

    fn federation(&mut self, from: &FederationConfig, to: &FederationConfig) {
        let mut table = self.table("federation");
        table.restart("enabled", from.enabled, to.enabled);
        table.restart(
            "signing_private_key_file",
            &from.signing_private_key_file,
            &to.signing_private_key_file,
        );
        table.restart(
            "tls_private_key_file",
            &from.tls_private_key_file,
            &to.tls_private_key_file,
        );
        table.restart(
            "tor_socks_endpoint",
            &from.tor_socks_endpoint,
            &to.tor_socks_endpoint,
        );
        table.restart(
            "connect_timeout_seconds",
            from.connect_timeout_seconds,
            to.connect_timeout_seconds,
        );
    }

    fn peer(table: &mut TableDiff<'_>, from: &PeerConfig, to: &PeerConfig) {
        table.restart("server_name", &from.server_name, &to.server_name);
        table.restart("role", from.role, to.role);
        table.restart(
            "signing_key_fingerprint",
            from.signing_key_fingerprint,
            to.signing_key_fingerprint,
        );
        table.restart("tls_spki_sha256", from.tls_spki_sha256, to.tls_spki_sha256);
        table.restart("endpoints", &from.endpoints, &to.endpoints);
        table.restart("enabled", from.enabled, to.enabled);
    }

    fn storage(&mut self, from: &StorageConfig, to: &StorageConfig) {
        let mut table = self.table("storage");
        table.restart("state_dir", &from.state_dir, &to.state_dir);
        table.restart(
            "master_key_file",
            &from.master_key_file,
            &to.master_key_file,
        );
        table.restart(
            "rollback_guard_key_file",
            &from.rollback_guard_key_file,
            &to.rollback_guard_key_file,
        );
        table.restart(
            "login_index_key_file",
            &from.login_index_key_file,
            &to.login_index_key_file,
        );
        table.restart(
            "login_index_previous_key_file",
            &from.login_index_previous_key_file,
            &to.login_index_previous_key_file,
        );
        table.restart("backup_dir", &from.backup_dir, &to.backup_dir);
        table.restart(
            "backup_signing_private_key_file",
            &from.backup_signing_private_key_file,
            &to.backup_signing_private_key_file,
        );
        table.restart(
            "backup_trust_manifest_file",
            &from.backup_trust_manifest_file,
            &to.backup_trust_manifest_file,
        );
        table.lower(
            "database_max_bytes",
            from.database_max_bytes,
            to.database_max_bytes,
        );
        table.reload(
            "backup_max_bytes",
            from.backup_max_bytes,
            to.backup_max_bytes,
        );
        table.restart(
            "disk_reserve_bytes",
            from.disk_reserve_bytes,
            to.disk_reserve_bytes,
        );
        table.restart(
            "disk_reserve_percent",
            from.disk_reserve_percent,
            to.disk_reserve_percent,
        );
        table.reload(
            "integrity_checkpoint_manifests",
            from.integrity_checkpoint_manifests,
            to.integrity_checkpoint_manifests,
        );
    }

    fn accounts(&mut self, from: &AccountsConfig, to: &AccountsConfig) {
        let mut table = self.table("accounts");
        table.reload("registration", from.registration, to.registration);
        table.restart(
            "account_service_public_key",
            &from.account_service_public_key,
            &to.account_service_public_key,
        );
        table.restart(
            "account_service_private_key_file",
            &from.account_service_private_key_file,
            &to.account_service_private_key_file,
        );
        table.restart(
            "invitation_key_file",
            &from.invitation_key_file,
            &to.invitation_key_file,
        );
        table.restart(
            "opaque_server_setup_file",
            &from.opaque_server_setup_file,
            &to.opaque_server_setup_file,
        );
        table.restart(
            "opaque_fake_credential_key_file",
            &from.opaque_fake_credential_key_file,
            &to.opaque_fake_credential_key_file,
        );
        table.restart(
            "access_token_key_file",
            &from.access_token_key_file,
            &to.access_token_key_file,
        );
        table.reload("allow_guests", from.allow_guests, to.allow_guests);
        table.reload(
            "default_public_presence",
            from.default_public_presence,
            to.default_public_presence,
        );
        table.reload(
            "default_allow_guest_dm",
            from.default_allow_guest_dm,
            to.default_allow_guest_dm,
        );
        table.reload(
            "default_direct_messages",
            from.default_direct_messages,
            to.default_direct_messages,
        );
        table.lower("max_contacts", from.max_contacts, to.max_contacts);
    }

    fn conversations(&mut self, from: ConversationsConfig, to: ConversationsConfig) {
        let mut table = self.table("conversations");
        table.reload("retention_days", from.retention_days, to.retention_days);
        table.reload(
            "conversation_max_bytes",
            from.conversation_max_bytes,
            to.conversation_max_bytes,
        );
        table.reload("total_max_bytes", from.total_max_bytes, to.total_max_bytes);
    }

    fn limits(&mut self, from: &LimitsConfig, to: &LimitsConfig) {
        for row in &LIMIT_ROWS {
            let (old, new) = (from.values.get(row.key), to.values.get(row.key));
            let mut table = self.table("limits");
            if LINK_LIMITS.contains(&row.key) {
                table.restart(row.name, old, new);
            } else {
                table.reload(row.name, old, new);
                if new > old {
                    let raised = table.key(row.name);
                    self.raised_limit.get_or_insert(raised);
                }
            }
        }
        let mut table = self.table("limits.rate");
        for row in &RATE_ROWS {
            table.reload(row.name, from.rates.get(row.key), to.rates.get(row.key));
        }
    }

    fn privacy(&mut self, from: &PrivacyConfig, to: &PrivacyConfig) {
        let mut table = self.table("privacy");
        table.lower(
            "log_retention_hours",
            from.log_retention_hours,
            to.log_retention_hours,
        );
        table.restart("history_enabled", from.history_enabled, to.history_enabled);
        table.restart("history_default", from.history_default, to.history_default);
        table.restart(
            "secret_lookup_floor_milliseconds",
            from.secret_lookup_floor_milliseconds,
            to.secret_lookup_floor_milliseconds,
        );
        table.restart("whowas_records", from.whowas_records, to.whowas_records);
        table.reload("motd_file", &from.motd_file, &to.motd_file);
        table.reload(
            "public_info_file",
            &from.public_info_file,
            &to.public_info_file,
        );
    }

    fn moderation(&mut self, from: &ModerationConfig, to: &ModerationConfig) {
        let mut table = self.table("moderation");
        table.restart(
            "audit_signing_private_key_file",
            &from.audit_signing_private_key_file,
            &to.audit_signing_private_key_file,
        );
        table.restart(
            "audit_trust_manifest_file",
            &from.audit_trust_manifest_file,
            &to.audit_trust_manifest_file,
        );
        table.restart(
            "audit_retention_days",
            from.audit_retention_days,
            to.audit_retention_days,
        );
    }

    fn operator(table: &mut TableDiff<'_>, from: &OperatorConfig, to: &OperatorConfig) {
        table.restart(
            "signing_key_fingerprint",
            from.signing_key_fingerprint,
            to.signing_key_fingerprint,
        );
        table.restart("tls_spki_sha256", from.tls_spki_sha256, to.tls_spki_sha256);
        table.restart("local_uids", &from.local_uids, &to.local_uids);
        table.restart("local_gids", &from.local_gids, &to.local_gids);
        table.reload("permissions", from.permissions, to.permissions);
        table.reload("enabled", from.enabled, to.enabled);
    }
}

/// The settings of one table.
struct TableDiff<'a> {
    diff: &'a mut ConfigDiff,
    name: &'static str,
    index: Option<u16>,
}

impl TableDiff<'_> {
    const fn key(&self, field: &'static str) -> SchemaKey {
        match self.index {
            Some(index) => SchemaKey::indexed(self.name, index, field),
            None => SchemaKey::new(self.name, field),
        }
    }

    fn changed_at_a_restart(&mut self, field: &'static str) {
        let key = self.key(field);
        self.diff.restart_only.push(key);
    }

    /// Compares a setting that a running relay takes over.
    fn reload<T: PartialEq>(&mut self, field: &'static str, from: T, to: T) {
        if from != to {
            let key = self.key(field);
            self.diff.reloadable.push(key);
        }
    }

    /// Compares a setting that needs a restart.
    fn restart<T: PartialEq>(&mut self, field: &'static str, from: T, to: T) {
        if from != to {
            self.changed_at_a_restart(field);
        }
    }

    /// Compares a setting that needs a restart only if it is higher than before.
    fn lower(&mut self, field: &'static str, from: u64, to: u64) {
        if to > from {
            self.changed_at_a_restart(field);
        } else {
            self.reload(field, from, to);
        }
    }
}
