//! The complete typed configuration tree and its ordered validation entry points.

use std::path::{Path, PathBuf};

use agenc_relay_client_support::onboarding::OnboardingDescriptor;
use toml::Table;

use crate::accounts::{self, AccountsConfig};
use crate::bounds::MAX_CONFIG_BYTES;
use crate::conversations::{self, ConversationsConfig};
use crate::cross;
use crate::document::{check_keys, parse_document, table, unsigned};
use crate::error::{ConfigError, ConfigReport, IssueSink, SchemaKey, ValidationStage};
use crate::federation::{self, FederationConfig};
use crate::limits::{self, LimitsConfig};
use crate::listeners::{self, ListenerConfig, ListenerPurpose, TlsFiles};
use crate::moderation::{self, ModerationConfig};
use crate::network::{self, NetworkConfig};
use crate::paths::{self, PathResolver, read_protected_text};
use crate::privacy::{self, PrivacyConfig};
use crate::server::{self, ServerConfig};
use crate::storage::{self, StorageConfig};

/// Required root keys: `config_version` and the ten tables.
pub(crate) const ROOT_KEYS: &[&str] = &[
    "accounts",
    "config_version",
    "conversations",
    "federation",
    "limits",
    "listeners",
    "moderation",
    "network",
    "privacy",
    "server",
    "storage",
];

/// The only supported document version.
pub const CONFIG_VERSION: u64 = 1;

/// How deep one validation run goes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ValidationDepth {
    /// Stages 1, 2, and 5 through 8: no host filesystem access beyond path syntax.
    Document,
    /// Adds stage 3 (directory and file-type checks). Stage 4 secret opening is
    /// performed separately by [`crate::SecretSet::load`].
    Host,
}

/// The validated configuration document.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Config {
    /// `[network]`.
    pub network: NetworkConfig,
    /// `[server]`.
    pub server: ServerConfig,
    /// `[[listeners.endpoint]]`.
    pub listeners: Vec<ListenerConfig>,
    /// `[federation]`.
    pub federation: FederationConfig,
    /// `[storage]`.
    pub storage: StorageConfig,
    /// `[accounts]`.
    pub accounts: AccountsConfig,
    /// `[conversations]`.
    pub conversations: ConversationsConfig,
    /// `[limits]`.
    pub limits: LimitsConfig,
    /// `[privacy]`.
    pub privacy: PrivacyConfig,
    /// `[moderation]`.
    pub moderation: ModerationConfig,
}

impl Config {
    /// Parses and validates one document in stage order.
    ///
    /// Structural failure (stages 1 and 2) returns before any later stage runs;
    /// otherwise every stage runs and all issues are returned together.
    pub fn parse_text(
        text: &str,
        resolver: &PathResolver,
        depth: ValidationDepth,
    ) -> Result<Self, ConfigReport> {
        let mut sink = IssueSink::default();
        let root = match parse_document(text) {
            Ok(root) => root,
            Err(error) => {
                sink.push(ValidationStage::RootSchema, SchemaKey::new("", ""), error);
                return Err(sink.into_report());
            }
        };
        let config = parse_tables(&root, resolver, &mut sink);
        let Some(config) = config else {
            return Err(sink.into_report());
        };
        if sink.has_structural_issue() {
            return Err(sink.into_report());
        }
        if depth == ValidationDepth::Host {
            paths::verify_host_paths(&config, &mut sink);
        }
        cross::validate(&config, &mut sink);
        sink.into_result(config)
    }

    /// The descriptor that the operator hands to users. It can only be rendered once the network
    /// has an endpoint.
    #[must_use]
    pub fn onboarding_descriptor(&self) -> OnboardingDescriptor {
        OnboardingDescriptor {
            network_id: self.network.network_id,
            server_name: self.server.name.clone(),
            dns: self.network.dns.clone(),
            onion: self.network.onion.clone(),
            account_service_public_key: self.accounts.account_service_public_key.clone(),
        }
    }

    /// Compares the TLS key that a listener presents with the one that the relay announces.
    ///
    /// Clients that know the relay by its key accept no other, so with the wrong one in the
    /// configuration nobody could connect. `dns_tls_spki_sha256` is the relay's own key. A listener
    /// with a certificate from an authority has another one, and its clients trust the authority.
    pub fn check_announced_key(
        &self,
        listener: &ListenerConfig,
        key_sha256: &[u8; 32],
    ) -> Result<(), ConfigReport> {
        let (field, announced) = match listener.purpose {
            ListenerPurpose::ClientTls | ListenerPurpose::ClientWss => (
                "dns_tls_spki_sha256",
                self.network
                    .dns
                    .as_ref()
                    .filter(|_| listener.makes_certificate())
                    .and_then(|dns| dns.tls_spki_sha256),
            ),
            ListenerPurpose::ClientOnion => (
                "onion_tls_spki_sha256",
                self.network
                    .onion
                    .as_ref()
                    .map(|onion| onion.tls_spki_sha256),
            ),
            ListenerPurpose::Federation
            | ListenerPurpose::AdminLocal
            | ListenerPurpose::AdminTls => return Ok(()),
        };
        let mut sink = IssueSink::default();
        if announced.is_some_and(|announced| announced != *key_sha256) {
            sink.push(
                ValidationStage::KeyParsing,
                SchemaKey::new("network", field),
                ConfigError::Conflict(
                    "this is not the key that the listener presents; `arcd identity` prints the right value",
                ),
            );
        }
        sink.into_result(())
    }

    /// Returns the enabled listener purposes in registry order without duplicates.
    #[must_use]
    pub fn enabled_purposes(&self) -> Vec<ListenerPurpose> {
        ListenerPurpose::ALL
            .iter()
            .copied()
            .filter(|purpose| {
                self.listeners
                    .iter()
                    .any(|listener| listener.enabled && listener.purpose == *purpose)
            })
            .collect()
    }

    /// Every secret file path with its schema key.
    pub(crate) fn secret_paths(&self) -> Vec<(SchemaKey, PathBuf)> {
        let mut paths = vec![
            (
                SchemaKey::new("storage", "master_key_file"),
                self.storage.master_key_file.clone(),
            ),
            (
                SchemaKey::new("storage", "rollback_guard_key_file"),
                self.storage.rollback_guard_key_file.clone(),
            ),
            (
                SchemaKey::new("storage", "login_index_key_file"),
                self.storage.login_index_key_file.clone(),
            ),
            (
                SchemaKey::new("storage", "backup_signing_private_key_file"),
                self.storage.backup_signing_private_key_file.clone(),
            ),
            (
                SchemaKey::new("moderation", "audit_signing_private_key_file"),
                self.moderation.audit_signing_private_key_file.clone(),
            ),
        ];
        push_optional(
            &mut paths,
            SchemaKey::new("storage", "login_index_previous_key_file"),
            self.storage.login_index_previous_key_file.as_ref(),
        );
        push_optional(
            &mut paths,
            SchemaKey::new("federation", "signing_private_key_file"),
            self.federation.signing_private_key_file.as_ref(),
        );
        push_optional(
            &mut paths,
            SchemaKey::new("federation", "tls_private_key_file"),
            self.federation.tls_private_key_file.as_ref(),
        );
        for (field, path) in self.account_secret_paths() {
            push_optional(&mut paths, SchemaKey::new("accounts", field), path);
        }
        for (index, _, tls) in self.enabled_tls_listeners() {
            paths.push((
                SchemaKey::indexed("listeners.endpoint", index, "tls_private_key_file"),
                tls.private_key_file.clone(),
            ));
        }
        paths
    }

    /// The enabled listeners with TLS files of their own, with their position in the document.
    pub(crate) fn enabled_tls_listeners(
        &self,
    ) -> impl Iterator<Item = (u16, &ListenerConfig, &TlsFiles)> {
        self.listeners
            .iter()
            .enumerate()
            .filter(|(_, listener)| listener.enabled)
            .filter_map(|(index, listener)| {
                Some((paths::index_u16(index), listener, listener.tls.as_ref()?))
            })
    }

    fn account_secret_paths(&self) -> [(&'static str, Option<&PathBuf>); 5] {
        [
            (
                "access_token_key_file",
                self.accounts.access_token_key_file.as_ref(),
            ),
            (
                "account_service_private_key_file",
                self.accounts.account_service_private_key_file.as_ref(),
            ),
            (
                "invitation_key_file",
                self.accounts.invitation_key_file.as_ref(),
            ),
            (
                "opaque_server_setup_file",
                self.accounts.opaque_server_setup_file.as_ref(),
            ),
            (
                "opaque_fake_credential_key_file",
                self.accounts.opaque_fake_credential_key_file.as_ref(),
            ),
        ]
    }

    /// Public text files: MOTD and public info.
    pub(crate) fn public_text_paths(&self) -> Vec<(SchemaKey, PathBuf)> {
        let mut paths = Vec::new();
        push_optional(
            &mut paths,
            SchemaKey::new("privacy", "motd_file"),
            self.privacy.motd_file.as_ref(),
        );
        push_optional(
            &mut paths,
            SchemaKey::new("privacy", "public_info_file"),
            self.privacy.public_info_file.as_ref(),
        );
        paths
    }

    /// The two trust manifests.
    pub(crate) fn trust_manifest_paths(&self) -> Vec<(SchemaKey, PathBuf)> {
        vec![
            (
                SchemaKey::new("storage", "backup_trust_manifest_file"),
                self.storage.backup_trust_manifest_file.clone(),
            ),
            (
                SchemaKey::new("moderation", "audit_trust_manifest_file"),
                self.moderation.audit_trust_manifest_file.clone(),
            ),
        ]
    }

    /// The certificates from an authority that enabled listeners present.
    pub(crate) fn certificate_paths(&self) -> Vec<(SchemaKey, PathBuf)> {
        let mut paths = Vec::new();
        for (index, _, tls) in self.enabled_tls_listeners() {
            push_optional(
                &mut paths,
                SchemaKey::indexed("listeners.endpoint", index, "tls_certificate_file"),
                tls.certificate_file.as_ref(),
            );
        }
        paths
    }
}

fn push_optional(paths: &mut Vec<(SchemaKey, PathBuf)>, key: SchemaKey, path: Option<&PathBuf>) {
    if let Some(path) = path {
        paths.push((key, path.clone()));
    }
}

/// Loads one protected configuration file and validates it to the given depth.
pub fn load_config(path: &Path, depth: ValidationDepth) -> Result<Config, ConfigReport> {
    let mut sink = IssueSink::default();
    let file = read_protected_text(path, MAX_CONFIG_BYTES)
        .and_then(|text| Ok((text, PathResolver::for_config_file(path)?)));
    match sink.field(SchemaKey::new("", ""), file) {
        Some((text, resolver)) => Config::parse_text(&text, &resolver, depth),
        None => Err(sink.into_report()),
    }
}

fn parse_tables(root: &Table, resolver: &PathResolver, sink: &mut IssueSink) -> Option<Config> {
    let root_key = |field| SchemaKey::new("", field);
    sink.field(root_key(""), check_keys(root, ROOT_KEYS))?;
    sink.field(root_key("config_version"), parse_version(root))?;
    let mut sub = |name: &'static str| sink.field(SchemaKey::new(name, ""), table(root, name));
    let tables = [
        sub("network"),
        sub("server"),
        sub("listeners"),
        sub("federation"),
        sub("storage"),
        sub("accounts"),
        sub("conversations"),
        sub("limits"),
        sub("privacy"),
        sub("moderation"),
    ];
    let [
        network_t,
        server_t,
        listeners_t,
        federation_t,
        storage_t,
        accounts_t,
        conversations_t,
        limits_t,
        privacy_t,
        moderation_t,
    ] = tables;
    let network = network_t.and_then(|t| network::parse(t, sink));
    let onion_only = network.as_ref().is_some_and(NetworkConfig::is_onion_only);
    let server = server_t.and_then(|t| server::parse(t, resolver, sink));
    let listeners = listeners_t.and_then(|t| listeners::parse(t, resolver, sink));
    let federation = federation_t.and_then(|t| federation::parse(t, resolver, sink));
    let storage = storage_t.and_then(|t| storage::parse(t, resolver, sink));
    let accounts = accounts_t.and_then(|t| accounts::parse(t, resolver, onion_only, sink));
    let conversations = conversations_t.and_then(|t| conversations::parse(t, sink));
    let limits = limits_t.and_then(|t| limits::parse(t, sink));
    let privacy = privacy_t.and_then(|t| privacy::parse(t, resolver, sink));
    let moderation = moderation_t.and_then(|t| moderation::parse(t, resolver, sink));
    Some(Config {
        network: network?,
        server: server?,
        listeners: listeners?,
        federation: federation?,
        storage: storage?,
        accounts: accounts?,
        conversations: conversations?,
        limits: limits?,
        privacy: privacy?,
        moderation: moderation?,
    })
}

fn parse_version(root: &Table) -> Result<(), ConfigError> {
    if unsigned(root, "config_version")? != CONFIG_VERSION {
        return Err(ConfigError::InvalidValue);
    }
    Ok(())
}

#[cfg(test)]
mod documentation;
