//! Closed table registry, stored keys and the size limits of the store.

use crate::StorageError;

/// Database format implemented by this crate.
pub(crate) const DATABASE_FORMAT: u16 = 1;
/// The only storage format generation this crate writes and opens.
pub const SCHEMA_GENERATION: u64 = 1;
/// Maximum stored key length.
pub const MAX_STORED_KEY_BYTES: usize = 4_096;
/// Maximum key length in the tables whose keys and contents the runtime defines.
pub const MAX_OPAQUE_KEY_BYTES: usize = 64;
/// Maximum integrity-tracked mutations in one manifest.
pub const MAX_TRACKED_MUTATIONS: usize = 65_535;
/// Maximum number of rows that the bulk writes of one batch may touch: one for every row to
/// store or delete, and for a range as many as its limit. So many rows fit the physical growth
/// of one transaction wherever they lie, although each may rewrite the whole path to its page.
pub const MAX_BULK_ROWS: usize = 4_096;
/// Maximum number of nonce draws under one storage key generation.
pub const MAX_NONCE_DRAWS: u64 = 1_u64 << 40;
/// Maximum combined growth admitted for one transaction and guard replacement.
pub const MAX_STORAGE_TRANSACTION_PHYSICAL_GROWTH: u64 = 268_435_456;

/// Closed numeric registry of every encrypted database table.
///
/// A table is a control table (the key check, the counters and the integrity ledger), a tracked
/// table ([`Self::is_integrity_tracked`]) or a bulk table ([`Self::is_bulk`]).
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
#[repr(u16)]
pub enum TableId {
    /// Database key-check object.
    KeyCheck = 0,
    /// Account authority and policy.
    Account = 1,
    /// Private keyed login lookup.
    LoginIndex = 2,
    /// OPAQUE registration records.
    OpaqueRecord = 3,
    /// Private nickname reservations.
    NicknameReservation = 4,
    /// Invitations that have created an account, until they could not be used any more anyway.
    SpentInvite = 5,
    /// Sessions, until they end.
    Session = 6,
    /// Channel instance state.
    Channel = 7,
    /// Private keyed channel-name lookup.
    ChannelName = 8,
    /// Federation peer state.
    FederationPeer = 9,
    /// Federation origin state.
    FederationOrigin = 10,
    /// Idempotent request results.
    RequestResult = 11,
    /// Authenticated global storage counters.
    StateMeta = 12,
    /// Mutation integrity ledger.
    IntegrityManifest = 13,
    /// Compact record-set checkpoints.
    IntegrityCheckpoint = 14,
    /// Durable edge delivery outbox.
    EdgeOutbox = 15,
    /// Edge projection generations.
    EdgeProjection = 16,
    /// Optional channel message history.
    History = 17,
    /// Signed security audit events.
    Audit = 18,
    /// Signed audit deletion checkpoints.
    AuditCheckpoint = 19,
    /// Current and previous login-index key state.
    LoginIndexKeyState = 20,
    /// Marker of an unfinished restore.
    StorageConstruction = 21,
    /// Completed storage operation provenance.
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
    /// Every table in numeric order; the numbers run from zero without a gap.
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

    /// Parses one registered table number.
    pub const fn from_u16(value: u16) -> Result<Self, StorageError> {
        match value {
            0 => Ok(Self::KeyCheck),
            1 => Ok(Self::Account),
            2 => Ok(Self::LoginIndex),
            3 => Ok(Self::OpaqueRecord),
            4 => Ok(Self::NicknameReservation),
            5 => Ok(Self::SpentInvite),
            6 => Ok(Self::Session),
            7 => Ok(Self::Channel),
            8 => Ok(Self::ChannelName),
            9 => Ok(Self::FederationPeer),
            10 => Ok(Self::FederationOrigin),
            11 => Ok(Self::RequestResult),
            12 => Ok(Self::StateMeta),
            13 => Ok(Self::IntegrityManifest),
            14 => Ok(Self::IntegrityCheckpoint),
            15 => Ok(Self::EdgeOutbox),
            16 => Ok(Self::EdgeProjection),
            17 => Ok(Self::History),
            18 => Ok(Self::Audit),
            19 => Ok(Self::AuditCheckpoint),
            20 => Ok(Self::LoginIndexKeyState),
            21 => Ok(Self::StorageConstruction),
            22 => Ok(Self::StorageOperation),
            23 => Ok(Self::Roster),
            24 => Ok(Self::Conversation),
            25 => Ok(Self::KeyPackage),
            26 => Ok(Self::ConversationState),
            27 => Ok(Self::ConversationData),
            28 => Ok(Self::OneTimeKeyPackage),
            _ => Err(StorageError::UnsupportedVersion),
        }
    }

    /// Returns the stable numeric table identifier.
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

    /// Returns the fixed redb table name.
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

/// A nonempty bounded canonical redb key.
#[derive(Clone, Eq, Ord, PartialEq, PartialOrd)]
pub struct StoredKey(Vec<u8>);

impl StoredKey {
    /// Validates and owns one complete stored key.
    pub fn new(bytes: Vec<u8>) -> Result<Self, StorageError> {
        if bytes.is_empty() || bytes.len() > MAX_STORED_KEY_BYTES {
            return Err(StorageError::LimitExceeded);
        }
        Ok(Self(bytes))
    }

    /// Borrows the canonical key bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}
