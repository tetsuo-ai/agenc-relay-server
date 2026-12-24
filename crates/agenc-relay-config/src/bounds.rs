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
/// `server.name` ceiling when federation is enabled.
pub const MAX_FEDERATED_SERVER_NAME_BYTES: usize = 127;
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

/// `tls.ticket_rotation_seconds`, fixed.
pub const TICKET_ROTATION_SECONDS: Bound = Bound::new(21_600, 21_600, 21_600);
/// `tls.ticket_lifetime_seconds`, fixed.
pub const TICKET_LIFETIME_SECONDS: Bound = Bound::new(86_400, 86_400, 86_400);
/// `federation.connect_timeout_seconds`.
pub const CONNECT_TIMEOUT_SECONDS: Bound = Bound::new(1, 10, 30);
/// `federation.reconnect_max_seconds`, fixed.
pub const RECONNECT_MAX_SECONDS: Bound = Bound::new(60, 60, 60);
/// `federation.max_peers`, fixed.
pub const MAX_PEERS: Bound = Bound::new(64, 64, 64);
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
/// Cache bytes handed to the offline redb owner by maintenance commands.
pub const DEFAULT_REDB_CACHE_BYTES: usize = 67_108_864;
/// Trust manifest key rows, mirroring `agenc_relay_storage::MAX_BACKUP_TRUST_KEYS`.
pub const MAX_TRUST_MANIFEST_KEYS: usize = 1_024;

/// `accounts.max_contacts`.
pub const MAX_CONTACTS: Bound = Bound::new(1, 1_000, 10_000);
/// `accounts.max_reserved_nicknames`, fixed.
pub const MAX_RESERVED_NICKNAMES: Bound = Bound::new(5, 5, 5);
/// `accounts.auth_transaction_seconds`, fixed.
pub const AUTH_TRANSACTION_SECONDS: Bound = Bound::new(30, 30, 30);
/// `accounts.create_transaction_seconds`, fixed.
pub const CREATE_TRANSACTION_SECONDS: Bound = Bound::new(60, 60, 60);
/// `accounts.credential_change_transaction_seconds`, fixed.
pub const CREDENTIAL_CHANGE_TRANSACTION_SECONDS: Bound = Bound::new(60, 60, 60);

/// `privacy.log_retention_hours`.
pub const LOG_RETENTION_HOURS: Bound = Bound::new(1, 24, 720);
/// `privacy.secret_lookup_floor_milliseconds`.
pub const SECRET_LOOKUP_FLOOR_MILLISECONDS: Bound = Bound::new(1, 5, 50);
/// `privacy.whowas_retention_seconds`, fixed.
pub const WHOWAS_RETENTION_SECONDS: Bound = Bound::new(900, 900, 900);
/// `privacy.whowas_records`.
pub const WHOWAS_RECORDS: Bound = Bound::new(1, 10_000, 10_000);
/// `moderation.audit_retention_days`.
pub const AUDIT_RETENTION_DAYS: Bound = Bound::new(30, 30, 365);
/// `moderation.session_sanction_hours`.
pub const SESSION_SANCTION_HOURS: Bound = Bound::new(1, 24, 720);
/// `moderation.account_sanction_days`.
pub const ACCOUNT_SANCTION_DAYS: Bound = Bound::new(1, 30, 365);
/// `moderation.free_reason_bytes`, fixed.
pub const FREE_REASON_BYTES: Bound = Bound::new(512, 512, 512);
/// `[[moderation.operator]]` element count.
pub const OPERATOR_COUNT: (usize, usize) = (1, 64);
/// Operator `display_label` byte range.
pub const OPERATOR_LABEL_BYTES: (usize, usize) = (1, 32);
/// Operator `local_uids` and `local_gids` element ceiling.
pub const MAX_OPERATOR_IDS: usize = 16;

/// Rate table field ranges.
pub const RATE_REFILL_TOKENS: Bound = Bound::new(1, 1, 1_000);
/// `refill_seconds` range.
pub const RATE_REFILL_SECONDS: Bound = Bound::new(1, 1, 3_600);
/// `burst` range.
pub const RATE_BURST: Bound = Bound::new(1, 1, 1_000);

/// Fixed runtime and allocator headroom floor.
pub const HEADROOM_FLOOR_BYTES: u64 = 268_435_456;
/// One storage handoff slot reservation.
pub const STORAGE_SLOT_BYTES: u64 = 58_720_240;
/// Number of storage handoff slots backed by `D`.
pub const STORAGE_SLOTS: u64 = 2;
/// One crypto worker reservation.
pub const CRYPTO_WORKER_BYTES: u64 = 75_497_472;
/// Allocation charge quantum and pad.
pub const ALLOCATION_QUANTUM: u64 = 4_096;
/// Fixed pad added to every nonzero allocation before rounding.
pub const ALLOCATION_PAD: u64 = 256;
/// Client base charge.
pub const CLIENT_BASE_CHARGE: u64 = 65_536;
/// Federation base charge.
pub const FEDERATION_BASE_CHARGE: u64 = 262_144;
/// Client physical line ceiling used by the working-set rows.
pub const CLIENT_PHYSICAL_LINE_BYTES: u64 = 8_703;
/// Client command ceiling used by the WSS working-set row.
pub const CLIENT_COMMAND_BYTES: u64 = 8_701;
/// Federation frame ceiling used by the working-set row.
pub const FEDERATION_FRAME_BYTES: u64 = 16_777_216;
/// Minimum TLS client working set beyond the arena.
pub const CLIENT_TLS_WORKING_SET_FLOOR: u64 = 262_144;
/// Minimum WSS client working set beyond the arena.
pub const CLIENT_WSS_WORKING_SET_FLOOR: u64 = 327_680;
/// Minimum federation working set.
pub const FEDERATION_WORKING_SET_FLOOR: u64 = 262_144;
/// Minimum admin TLS working set.
pub const ADMIN_TLS_WORKING_SET_FLOOR: u64 = 262_144;

/// Returns `4096 * ceil((n + 256) / 4096)` for nonzero `n` and zero for zero.
pub fn allocation_charge(bytes: u64) -> Option<u64> {
    if bytes == 0 {
        return Some(0);
    }
    let padded = bytes.checked_add(ALLOCATION_PAD)?;
    let quanta = padded.div_ceil(ALLOCATION_QUANTUM);
    quanta.checked_mul(ALLOCATION_QUANTUM)
}
