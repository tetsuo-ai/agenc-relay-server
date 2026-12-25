//! Named bounds, defaults, and fixed values.

use crate::scalar::Bound;

/// Largest configuration or manifest document accepted (1 MiB).
pub const MAX_CONFIG_BYTES: u64 = 1_048_576;
/// Largest MOTD or public-info file.
pub const MAX_PUBLIC_TEXT_BYTES: u64 = 65_536;
/// Most lines in a MOTD or public-info file.
pub const MAX_PUBLIC_TEXT_LINES: usize = 256;

/// `network.display_name` byte range.
pub const DISPLAY_NAME_BYTES: (usize, usize) = (1, 32);
/// `network.dns_port` and `network.onion_port`.
pub const ENDPOINT_PORT: Bound = Bound::new(1, 6_697, 65_535);
/// `server.memory_budget_bytes`.
pub const MEMORY_BUDGET_BYTES: Bound = Bound::new(536_870_912, 6_442_450_944, 1_099_511_627_776);
/// `server.tokio_worker_threads`.
pub const TOKIO_WORKER_THREADS: Bound = Bound::new(2, 4, 128);
/// `server.crypto_worker_threads`.
pub const CRYPTO_WORKER_THREADS: Bound = Bound::new(1, 4, 128);
/// `server.quiesce_seconds`.
pub const QUIESCE_SECONDS: Bound = Bound::new(1, 5, 30);
/// `server.drain_seconds`.
pub const DRAIN_SECONDS: Bound = Bound::new(1, 20, 60);
/// `server.flush_seconds`.
pub const FLUSH_SECONDS: Bound = Bound::new(1, 10, 30);
/// `server.stop_seconds`.
pub const STOP_SECONDS: Bound = Bound::new(1, 5, 30);
/// Sum ceiling of the four shutdown phases.
pub const MAX_SHUTDOWN_SECONDS: u64 = 120;

/// `[[listeners.endpoint]]` element count.
pub const LISTENER_COUNT: (usize, usize) = (1, 16);
/// Listener `name` byte range.
pub const LISTENER_NAME_BYTES: (usize, usize) = (1, 32);
/// `allowed_origins` element ceiling.
pub const MAX_ALLOWED_ORIGINS: usize = 64;
/// `allowed_uids` element range.
pub const ALLOWED_UIDS: (usize, usize) = (1, 64);
/// `allowed_gids` element ceiling.
pub const MAX_ALLOWED_GIDS: usize = 64;
/// Federation and admin listener `max_connections` ceiling.
pub const MAX_FEDERATION_OR_ADMIN_CONNECTIONS: u64 = 64;

/// `federation.connect_timeout_seconds`.
pub const CONNECT_TIMEOUT_SECONDS: Bound = Bound::new(1, 10, 30);
/// `[[federation.peer]]` element ceiling.
pub const MAX_PEER_RECORDS: usize = 64;
/// Peer `endpoints` element ceiling.
pub const MAX_PEER_ENDPOINTS: usize = 8;

/// `storage.database_max_bytes`.
pub const DATABASE_MAX_BYTES: Bound = Bound::new(1_073_741_824, 85_899_345_920, 1_099_511_627_776);
/// `storage.backup_max_bytes`.
pub const BACKUP_MAX_BYTES: Bound = Bound::new(1_073_741_824, 107_374_182_400, 1_099_511_627_776);
/// `storage.disk_reserve_bytes`.
pub const DISK_RESERVE_BYTES: Bound = Bound::new(67_108_864, 1_073_741_824, 1_099_511_627_776);
/// `storage.disk_reserve_percent`.
pub const DISK_RESERVE_PERCENT: Bound = Bound::new(1, 5, 25);
/// `storage.integrity_checkpoint_manifests`.
pub const INTEGRITY_CHECKPOINT_MANIFESTS: Bound = Bound::new(10_000, 100_000, 1_000_000);
/// Memory that the cache of the database may take.
pub const DEFAULT_REDB_CACHE_BYTES: usize = 67_108_864;
/// Most keys in one trust manifest. A row takes about 2,700 bytes, so all of them fit into
/// [`MAX_CONFIG_BYTES`].
pub const MAX_TRUST_MANIFEST_KEYS: usize = 256;

/// `accounts.max_contacts`.
pub const MAX_CONTACTS: Bound = Bound::new(1, 1_000, 1_000);

/// `conversations.retention_days`.
pub const CONVERSATION_RETENTION_DAYS: Bound = Bound::new(1, 30, 365);
/// `conversations.conversation_max_bytes`.
pub const CONVERSATION_MAX_BYTES: Bound = Bound::new(1_048_576, 268_435_456, 549_755_813_888);
/// `conversations.total_max_bytes`. The maximum is half of the largest database.
pub const CONVERSATIONS_TOTAL_MAX_BYTES: Bound =
    Bound::new(1_048_576, 42_949_672_960, 549_755_813_888);

/// `privacy.log_retention_hours`.
pub const LOG_RETENTION_HOURS: Bound = Bound::new(1, 24, 720);
/// `privacy.secret_lookup_floor_milliseconds`.
pub const SECRET_LOOKUP_FLOOR_MILLISECONDS: Bound = Bound::new(1, 5, 50);
/// `privacy.whowas_records`.
pub const WHOWAS_RECORDS: Bound = Bound::new(1, 10_000, 10_000);
/// `moderation.audit_retention_days`.
pub const AUDIT_RETENTION_DAYS: Bound = Bound::new(30, 30, 365);
/// `[[moderation.operator]]` element count.
pub const OPERATOR_COUNT: (usize, usize) = (1, 64);
/// Operator `local_uids` and `local_gids` element ceiling.
pub const MAX_OPERATOR_IDS: usize = 16;

/// Rate table field ranges.
pub const RATE_REFILL_TOKENS: Bound = Bound::new(1, 1, 1_000);
/// `refill_seconds` range.
pub const RATE_REFILL_SECONDS: Bound = Bound::new(1, 1, 3_600);
/// `burst` range.
pub const RATE_BURST: Bound = Bound::new(1, 1, 1_000);
