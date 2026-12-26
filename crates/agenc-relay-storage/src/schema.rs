//! The tables of the database, the keys of their rows, and the limits of one change.

use crate::StorageError;

/// The version of the header of the database.
pub(crate) const DATABASE_FORMAT: u16 = 1;
/// The version of what the tables hold. The relay opens no other one.
pub const SCHEMA_GENERATION: u64 = 1;
/// The largest length of a key.
pub const MAX_STORED_KEY_BYTES: usize = 4_096;
/// The largest length of a key in the tables whose rows only the runtime understands.
pub const MAX_OPAQUE_KEY_BYTES: usize = 64;
/// How many rows of tracked tables one batch may change.
pub const MAX_TRACKED_MUTATIONS: usize = 65_535;
/// How many rows of bulk tables one batch may change: one for every row to store or delete, and for
/// a range as many as its limit. So many have room in the growth of one operation wherever they lie,
/// although each of them may change every page on the way to its own.
pub const MAX_BULK_ROWS: usize = 4_096;
/// How many nonces may be drawn for one key.
pub const MAX_NONCE_DRAWS: u64 = 1_u64 << 40;
/// How much the files may grow by one operation: 256 MiB.
pub const MAX_STORAGE_TRANSACTION_PHYSICAL_GROWTH: u64 = 268_435_456;

/// The tables, with their numbers in the seal of each row.
///
/// A table is a control table (the key check, the counters and the integrity ledger), a tracked
/// table ([`Self::is_integrity_tracked`]) or a bulk table ([`Self::is_bulk`]).
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
#[repr(u16)]
pub enum TableId {
    /// A known value that shows whether the master key is the right one.
    KeyCheck = 0,
    /// Accounts.
    Account = 1,
    /// Which account a login name belongs to.
    LoginIndex = 2,
    /// The records with which a password is checked.
    OpaqueRecord = 3,
    /// Nicknames that belong to accounts.
    NicknameReservation = 4,
    /// Invitations that have created an account, until they could not be used any more anyway.
    SpentInvite = 5,
    /// Sessions, until they end.
    Session = 6,
    /// Channels.
    Channel = 7,
    /// Which channel a name belongs to.
    ChannelName = 8,
    /// Other relays, and how far the exchange with them has come.
    FederationPeer = 9,
    /// Client connections of edges.
    FederationOrigin = 10,
    /// Requests of edges with their results, so that each is carried out once.
    RequestResult = 11,
    /// The commit number and the byte sums of the database.
    StateMeta = 12,
    /// Which tracked rows each batch has changed.
    IntegrityManifest = 13,
    /// Number and digest of all tracked rows at one moment.
    IntegrityCheckpoint = 14,
    /// Events that an edge has not confirmed yet.
    EdgeOutbox = 15,
    /// What the clients of an edge may know.
    EdgeProjection = 16,
    /// Kept messages of channels, and the state of the history of each channel.
    History = 17,
    /// Events of the audit log.
    Audit = 18,
    /// Signed summaries in the place of old events of the audit log.
    AuditCheckpoint = 19,
    /// Which keys the login index uses.
    LoginIndexKeyState = 20,
    /// The mark of an unfinished restore.
    StorageConstruction = 21,
    /// Finished restores: from what the database was made.
    StorageOperation = 22,
    /// Signed device list of an account.
    Roster = 23,
    /// The part of an encrypted conversation that a restore keeps.
    Conversation = 24,
    /// Key package of a device that may be used more than once.
    KeyPackage = 25,
    /// The part of an encrypted conversation that changes with every message.
    ConversationState = 26,
    /// Log, groups and Welcomes of the encrypted conversations.
    ConversationData = 27,
    /// Key packages of a device that are each used once.
    OneTimeKeyPackage = 28,
}

impl TableId {
    /// All tables. The place of each one is its number.
    pub const ALL: [Self; 29] = [
        Self::KeyCheck,
        Self::Account,
        Self::LoginIndex,
        Self::OpaqueRecord,
        Self::NicknameReservation,
        Self::SpentInvite,
        Self::Session,
        Self::Channel,
        Self::ChannelName,
        Self::FederationPeer,
        Self::FederationOrigin,
        Self::RequestResult,
        Self::StateMeta,
        Self::IntegrityManifest,
        Self::IntegrityCheckpoint,
        Self::EdgeOutbox,
        Self::EdgeProjection,
        Self::History,
        Self::Audit,
        Self::AuditCheckpoint,
        Self::LoginIndexKeyState,
        Self::StorageConstruction,
        Self::StorageOperation,
        Self::Roster,
        Self::Conversation,
        Self::KeyPackage,
        Self::ConversationState,
        Self::ConversationData,
        Self::OneTimeKeyPackage,
    ];

    /// Finds a table by its number.
    pub fn from_u16(value: u16) -> Result<Self, StorageError> {
        Self::ALL
            .get(usize::from(value))
            .copied()
            .ok_or(StorageError::UnsupportedVersion)
    }

    /// Returns the number of the table.
    #[must_use]
    pub const fn as_u16(self) -> u16 {
        self as u16
    }

    /// Reports whether the integrity ledger covers the rows of the table: every change names the
    /// row it replaces, and nobody can put an older version of a row back unnoticed.
    #[must_use]
    pub const fn is_integrity_tracked(self) -> bool {
        matches!(self.as_u16(), 1..=11 | 15..=25)
    }

    /// Reports whether the table is a bulk table, for large data that changes all the time.
    ///
    /// Its rows are sealed like all others and written in the same transaction, but the start,
    /// the integrity ledger and the backup pass over them. A damaged row is noticed by whoever
    /// reads it, an older version of a row that somebody put back is not, and after a restore
    /// the table is empty.
    #[must_use]
    pub const fn is_bulk(self) -> bool {
        matches!(self.as_u16(), 26..=28)
    }

    /// Returns the name of the table in the file.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::KeyCheck => "key_check",
            Self::Account => "account",
            Self::LoginIndex => "login_index",
            Self::OpaqueRecord => "opaque_record",
            Self::NicknameReservation => "nickname_reservation",
            Self::SpentInvite => "spent_invite",
            Self::Session => "session",
            Self::Channel => "channel",
            Self::ChannelName => "channel_name",
            Self::FederationPeer => "federation_peer",
            Self::FederationOrigin => "federation_origin",
            Self::RequestResult => "request_result",
            Self::StateMeta => "state_meta",
            Self::IntegrityManifest => "integrity_manifest",
            Self::IntegrityCheckpoint => "integrity_checkpoint",
            Self::EdgeOutbox => "edge_outbox",
            Self::EdgeProjection => "edge_projection",
            Self::History => "history",
            Self::Audit => "audit",
            Self::AuditCheckpoint => "audit_checkpoint",
            Self::LoginIndexKeyState => "login_index_key_state",
            Self::StorageConstruction => "storage_construction",
            Self::StorageOperation => "storage_operation",
            Self::Roster => "roster",
            Self::Conversation => "conversation",
            Self::KeyPackage => "key_package",
            Self::ConversationState => "conversation_state",
            Self::ConversationData => "conversation_data",
            Self::OneTimeKeyPackage => "one_time_key_package",
        }
    }
}

/// The key of a row: at least one byte, and at most [`MAX_STORED_KEY_BYTES`].
#[derive(Clone, Eq, Ord, PartialEq, PartialOrd)]
pub struct StoredKey(Vec<u8>);

impl StoredKey {
    /// Takes a key.
    pub fn new(bytes: Vec<u8>) -> Result<Self, StorageError> {
        if bytes.is_empty() || bytes.len() > MAX_STORED_KEY_BYTES {
            return Err(StorageError::LimitExceeded);
        }
        Ok(Self(bytes))
    }

    /// Returns the bytes of the key.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}
