#![forbid(unsafe_code)]

//! The configuration of a relay: how it is read and checked, what `arcd init` writes, and what a
//! reload may change.

mod accounts;
mod bounds;
mod config;
mod conversations;
mod cross;
mod diff;
mod document;
mod error;
mod federation;
mod host;
mod limits;
mod listeners;
mod memory;
mod moderation;
mod network;
mod paths;
mod ports;
mod privacy;
mod scalar;
mod secrets;
mod server;
mod storage;
mod template;
mod trust;

pub use accounts::{AccountsConfig, DirectMessageDefault, RegistrationPolicy};
pub use agenc_relay_client_support::endpoint::{
    DnsEndpoint, DnsName, OnionAddress, OnionEndpoint, encode_base64url,
};
pub use agenc_relay_client_support::onboarding::{
    MAX_ONBOARDING_DESCRIPTOR_BYTES, OnboardingDescriptor,
};
pub use bounds::{
    BACKUP_MAX_BYTES, CRYPTO_WORKER_THREADS, DATABASE_MAX_BYTES, DEFAULT_REDB_CACHE_BYTES,
    DISK_RESERVE_BYTES, MAX_CONFIG_BYTES, MAX_CONTACTS, MAX_TRUST_MANIFEST_KEYS,
    MEMORY_BUDGET_BYTES,
};
pub use config::{CONFIG_VERSION, Config, ValidationDepth, load_config};
pub use conversations::ConversationsConfig;
pub use diff::ConfigDiff;
pub use error::{
    ConfigError, ConfigIssue, ConfigReport, FileFault, MAX_REPORTED_ISSUES, SchemaKey,
    ValidationStage,
};
pub use federation::{FederationConfig, PeerConfig};
pub use host::{
    ControlState, HardeningOutcome, HostControl, HostControlReport, HostLimit, HostReader,
    HostSource, SystemHostReader, apply_process_hardening, probe_host_controls,
};
pub use limits::{
    LIMIT_COUNT, LIMIT_ROWS, LimitKey, LimitRow, LimitValues, LimitsConfig, RATE_COUNT, RATE_ROWS,
    RateKey, RateRow, RateSpec, RateTable,
};
pub use listeners::{
    ListenerBind, ListenerConfig, ListenerName, ListenerPurpose, LocalAdminPolicy, TlsFiles,
    WssPolicy,
};
pub use memory::{
    ADMIN_CONNECTION_BASE_BYTES, ALLOCATION_BOOKKEEPING_BYTES, CLIENT_CONNECTION_BASE_BYTES,
    MEMORY_QUANTUM_BYTES, TLS_SETUP_INCREMENT_BYTES, WEBSOCKET_SETUP_INCREMENT_BYTES,
    allocation_charge, memory_pool, uncounted_memory,
};
pub use moderation::{ModerationConfig, OperatorConfig};
pub use network::{DisplayLabel, NetworkConfig, NodeRole};
pub use paths::{
    PathResolver, check_own_directory, check_private_directory, load_public_text,
    read_protected_bytes, trust_service_account,
};
pub use ports::{check_ports, privileged_ports};
pub use privacy::{HistoryDefault, PrivacyConfig};
pub use scalar::{Bound, HttpsOrigin, PeerEndpoint, SocksEndpoint};
pub use secrets::{
    MAX_TLS_PRIVATE_KEY_BYTES, SECRET_FILE_MODE, SecretLength, SecretSet, TlsPrivateKey,
    open_secret_file, open_secret_file_with_hook,
};
pub use server::{ServerConfig, ShutdownPhases};
pub use storage::StorageConfig;
pub use template::{InitProfile, InitValues, OperatorTemplate, PublicListener, render_template};
pub use trust::{
    TrustedKey, load_audit_trust_manifest, load_backup_trust_manifest, parse_audit_trust_manifest,
    parse_backup_trust_manifest,
};
