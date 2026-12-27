//! What a row of each table looks like: its key, and its content before it is sealed.

use std::cmp::Ordering;

use agenc_relay_crypto::MAX_STORAGE_PLAINTEXT_BYTES;
use agenc_relay_types::{AccountId, Nickname};
use zeroize::Zeroizing;

use crate::codec::{Decoder, Encoder};
use crate::construction::{STORAGE_CONSTRUCTION_KEY, StorageConstruction, StorageOperation};
use crate::domain_records::{
    AccountRecordBody, ChannelNameRecordBody, ChannelRecordBody, LIVE_RECORD_KIND,
    SessionRecordBody,
};
use crate::history_records::HISTORY_COORDINATOR_RESULT_KIND;
use crate::{
    IntegrityCheckpoint, IntegrityManifest, LoginIndexKeyState, LoginIndexStoredKey,
    LoginIndexValue, SealedRecord, StorageError, StorageSealContext, StoredKey, TableId,
};

/// How many other rows one row may name.
pub const MAX_RECORD_REFERENCES: usize = 4_096;
/// The key of the only row of `key_check`.
pub const KEY_CHECK_STORED_KEY: &[u8] = b"agenc-chat/key-check/v1";
/// The key of the only row of `state_meta`.
pub const STATE_META_STORED_KEY: &[u8] = b"agenc-chat/state-meta/v1";

const DOMAIN_RECORD_VERSION: u16 = 1;
/// The bytes of a [`PersistentRecordValue`] without references and body: version, kind, revision,
/// generation, time of the end, number of references, length of the body.
const DOMAIN_RECORD_FIXED_BYTES: usize = 38;
/// The bytes of a reference without its key: the table and the length of the key.
const RECORD_REFERENCE_FIXED_BYTES: usize = 6;
const FEDERATION_BODY_VERSION: u16 = 1;
/// The version of the protocol between relays that the objects belong to.
const FEDERATION_PROFILE: u16 = 1;
/// The bytes in front of the object in a [`federation_body`].
const FEDERATION_BODY_PREFIX_BYTES: usize = 12;

/// Makes the body of a row from an object of the federation. The body begins with the table and
/// the kind of the row, so that nobody can take it for the body of another one.
pub fn federation_body(table: TableId, kind: u16, object: &[u8]) -> Result<Vec<u8>, StorageError> {
    if !holds_federation_object(table) || object.is_empty() {
        return Err(StorageError::InvalidEncoding);
    }
    let bytes = FEDERATION_BODY_PREFIX_BYTES.saturating_add(object.len());
    let mut encoder = Encoder::with_capacity(bytes, MAX_STORAGE_PLAINTEXT_BYTES)?;
    encoder.put_u16(FEDERATION_BODY_VERSION)?;
    encoder.put_u16(table.as_u16())?;
    encoder.put_u16(kind)?;
    encoder.put_u16(FEDERATION_PROFILE)?;
    encoder.put_vector_u32(object)?;
    Ok(encoder.finish())
}

/// Returns the object in a body that [`federation_body`] has made for this table and kind.
pub fn federation_object(table: TableId, kind: u16, body: &[u8]) -> Result<&[u8], StorageError> {
    let mut decoder = Decoder::new(body);
    if decoder.u16()? != FEDERATION_BODY_VERSION {
        return Err(StorageError::UnsupportedVersion);
    }
    let prefix = (decoder.u16()?, decoder.u16()?, decoder.u16()?);
    let object = decoder.vector_u32(MAX_STORAGE_PLAINTEXT_BYTES)?;
    decoder.finish()?;
    if prefix != (table.as_u16(), kind, FEDERATION_PROFILE) || object.is_empty() {
        return Err(StorageError::InvalidEncoding);
    }
    Ok(object)
}

/// The keys that a table takes.
#[derive(Clone, Copy)]
enum KeyShape {
    /// The table has one row, under this key.
    Fixed(&'static [u8]),
    /// Every key has this length.
    Exact(usize),
    /// The length of a key is in this range, both ends included.
    Range(usize, usize),
}

impl KeyShape {
    fn accepts(self, key: &[u8]) -> bool {
        match self {
            Self::Fixed(expected) => key == expected,
            Self::Exact(length) => key.len() == length,
            Self::Range(shortest, longest) => (shortest..=longest).contains(&key.len()),
        }
    }
}

/// How the content of the rows of a table is written.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RecordCodecKind {
    /// In a way of its own, for what the storage needs for itself.
    Control,
    /// As a [`LoginIndexValue`].
    LoginIndex,
    /// As a [`PersistentRecordValue`].
    Domain,
    /// Only the runtime knows. This crate counts the bytes.
    Opaque,
}

/// What the rows of one table look like.
#[derive(Clone, Copy)]
pub struct TableSchema {
    table: TableId,
    key_shape: KeyShape,
    codec: RecordCodecKind,
}

impl TableSchema {
    /// Returns how the content of the rows is written.
    #[must_use]
    pub const fn codec(self) -> RecordCodecKind {
        self.codec
    }

    /// Checks that the table can have a row with this key.
    pub fn validate_key(self, key: &[u8]) -> Result<(), StorageError> {
        if !self.key_shape.accepts(key) {
            return Err(StorageError::InvalidEncoding);
        }
        if matches!(self.table, TableId::Account | TableId::OpaqueRecord) {
            let account =
                AccountId::parse_wire_bytes(key).map_err(|_| StorageError::InvalidEncoding)?;
            if account.to_text().as_bytes() != key {
                return Err(StorageError::InvalidEncoding);
            }
        }
        Ok(())
    }
}

/// Returns what the rows of a table look like.
#[must_use]
pub const fn table_schema(table: TableId) -> TableSchema {
    let (key_shape, codec) = match table {
        TableId::KeyCheck => (
            KeyShape::Fixed(KEY_CHECK_STORED_KEY),
            RecordCodecKind::Control,
        ),
        TableId::StateMeta => (
            KeyShape::Fixed(STATE_META_STORED_KEY),
            RecordCodecKind::Control,
        ),
        TableId::LoginIndexKeyState => (
            KeyShape::Fixed(crate::LOGIN_INDEX_KEY_STATE_KEY),
            RecordCodecKind::Control,
        ),
        TableId::StorageConstruction => (
            KeyShape::Fixed(STORAGE_CONSTRUCTION_KEY),
            RecordCodecKind::Control,
        ),
        TableId::IntegrityManifest | TableId::IntegrityCheckpoint => {
            (KeyShape::Exact(8), RecordCodecKind::Control)
        }
        TableId::StorageOperation => (KeyShape::Exact(32), RecordCodecKind::Control),
        TableId::LoginIndex => (KeyShape::Exact(36), RecordCodecKind::LoginIndex),
        TableId::Audit | TableId::AuditCheckpoint => (KeyShape::Exact(8), RecordCodecKind::Domain),
        TableId::SpentInvite | TableId::Session | TableId::Channel | TableId::FederationPeer => {
            (KeyShape::Exact(16), RecordCodecKind::Domain)
        }
        TableId::Account | TableId::OpaqueRecord | TableId::History => {
            (KeyShape::Exact(24), RecordCodecKind::Domain)
        }
        TableId::NicknameReservation | TableId::ChannelName | TableId::EdgeOutbox => {
            (KeyShape::Exact(32), RecordCodecKind::Domain)
        }
        TableId::FederationOrigin => (KeyShape::Exact(48), RecordCodecKind::Domain),
        TableId::RequestResult => (KeyShape::Exact(64), RecordCodecKind::Domain),
        // Without an ID it is the row about the whole copy, otherwise the ID has 16 or 32 bytes.
        TableId::EdgeProjection => (KeyShape::Range(26, 58), RecordCodecKind::Domain),
        TableId::Roster
        | TableId::Conversation
        | TableId::KeyPackage
        | TableId::ConversationState
        | TableId::ConversationData
        | TableId::OneTimeKeyPackage => (
            KeyShape::Range(1, crate::MAX_STORED_KEY_BYTES),
            RecordCodecKind::Opaque,
        ),
    };
    TableSchema {
        table,
        key_shape,
        codec,
    }
}

/// The name of another row, in a row that makes no sense without it.
#[derive(Clone, Eq, PartialEq)]
pub struct RecordReference {
    table: TableId,
    key: StoredKey,
}

impl RecordReference {
    /// Names a row of a tracked table.
    pub fn new(table: TableId, key: StoredKey) -> Result<Self, StorageError> {
        if !table.is_integrity_tracked() {
            return Err(StorageError::InvalidEncoding);
        }
        table_schema(table).validate_key(key.as_bytes())?;
        Ok(Self { table, key })
    }

    /// Returns the table of the named row.
    #[must_use]
    pub const fn table(&self) -> TableId {
        self.table
    }

    /// Returns the key of the named row.
    #[must_use]
    pub const fn key(&self) -> &StoredKey {
        &self.key
    }

    fn encode(&self, encoder: &mut Encoder) -> Result<(), StorageError> {
        encoder.put_u16(self.table.as_u16())?;
        encoder.put_vector_u32(self.key.as_bytes())
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, StorageError> {
        Self::new(
            TableId::from_u16(decoder.u16()?)?,
            StoredKey::new(decoder.vector_u32(crate::MAX_STORED_KEY_BYTES)?.to_vec())?,
        )
    }
}

/// What a row about accounts, chats, other relays or the audit log holds before it is sealed.
///
/// All of these rows begin in the same way, so that a start can check what each one names without
/// knowing its body.
pub struct PersistentRecordValue {
    table: TableId,
    record_kind: u16,
    revision: u64,
    generation: u64,
    expires_at: Option<u64>,
    references: Vec<RecordReference>,
    body: Zeroizing<Vec<u8>>,
}

impl PersistentRecordValue {
    /// Makes the content of a row, and checks that the table can have it. The references may come
    /// in any order.
    pub fn new(
        table: TableId,
        record_kind: u16,
        revision: u64,
        generation: u64,
        expires_at: Option<u64>,
        mut references: Vec<RecordReference>,
        body: Vec<u8>,
    ) -> Result<Self, StorageError> {
        if table_schema(table).codec != RecordCodecKind::Domain
            || !record_kind_is_valid(table, record_kind)
            || expires_at == Some(0)
            || references.len() > MAX_RECORD_REFERENCES
        {
            return Err(StorageError::InvalidEncoding);
        }
        validate_domain_body(table, record_kind, &body)?;
        references.sort_by(compare_references);
        if !references.is_sorted_by(|a, b| compare_references(a, b).is_lt()) {
            return Err(StorageError::InvalidEncoding);
        }
        validate_record_counters(table, revision, generation)?;
        if domain_record_bytes(&references, body.len())? > MAX_STORAGE_PLAINTEXT_BYTES {
            return Err(StorageError::LimitExceeded);
        }
        Ok(Self {
            table,
            record_kind,
            revision,
            generation,
            expires_at,
            references,
            body: Zeroizing::new(body),
        })
    }

    /// Reads the content of a row.
    pub fn decode(table: TableId, encoded: &[u8]) -> Result<Self, StorageError> {
        let mut decoder = Decoder::new(encoded);
        if decoder.u16()? != DOMAIN_RECORD_VERSION {
            return Err(StorageError::UnsupportedVersion);
        }
        let record_kind = decoder.u16()?;
        let revision = decoder.u64()?;
        let generation = decoder.u64()?;
        let expires_at = decode_record_expiry(&mut decoder)?;
        let reference_count =
            usize::try_from(decoder.u32()?).map_err(|_| StorageError::Overflow)?;
        if reference_count > MAX_RECORD_REFERENCES {
            return Err(StorageError::LimitExceeded);
        }
        let mut references = Vec::new();
        references
            .try_reserve_exact(reference_count)
            .map_err(|_| StorageError::AllocationFailed)?;
        for _ in 0..reference_count {
            let reference = RecordReference::decode(&mut decoder)?;
            if let Some(previous) = references.last()
                && compare_references(previous, &reference).is_ge()
            {
                return Err(StorageError::InvalidEncoding);
            }
            references.push(reference);
        }
        let body = decoder.vector_u32(MAX_STORAGE_PLAINTEXT_BYTES)?.to_vec();
        decoder.finish()?;
        Self::new(
            table,
            record_kind,
            revision,
            generation,
            expires_at,
            references,
            body,
        )
    }

    /// Writes the content of the row.
    pub fn encode(&self) -> Result<Vec<u8>, StorageError> {
        let bytes = domain_record_bytes(&self.references, self.body.len())?;
        let mut encoder = Encoder::with_capacity(bytes, MAX_STORAGE_PLAINTEXT_BYTES)?;
        encoder.put_u16(DOMAIN_RECORD_VERSION)?;
        encoder.put_u16(self.record_kind)?;
        encoder.put_u64(self.revision)?;
        encoder.put_u64(self.generation)?;
        match self.expires_at {
            None => {
                encoder.put_u16(0)?;
                encoder.put_u64(0)?;
            }
            Some(expires_at) => {
                encoder.put_u16(1)?;
                encoder.put_u64(expires_at)?;
            }
        }
        encoder.put_u32(
            u32::try_from(self.references.len()).map_err(|_| StorageError::LimitExceeded)?,
        )?;
        for reference in &self.references {
            reference.encode(&mut encoder)?;
        }
        encoder.put_vector_u32(&self.body)?;
        Ok(encoder.finish())
    }

    /// Returns the table of the row.
    #[must_use]
    pub const fn table(&self) -> TableId {
        self.table
    }

    /// Returns the kind of the row. A table can have more than one, with different bodies.
    #[must_use]
    pub const fn record_kind(&self) -> u16 {
        self.record_kind
    }

    /// Returns the revision of what the row stands for.
    #[must_use]
    pub const fn revision(&self) -> u64 {
        self.revision
    }

    /// Returns the generation. It is zero in tables that have none.
    #[must_use]
    pub const fn generation(&self) -> u64 {
        self.generation
    }

    /// Returns the second in which the time of the row is over, if it ever is.
    #[must_use]
    pub const fn expires_at(&self) -> Option<u64> {
        self.expires_at
    }

    /// Returns the rows that this one names, in the order of table and key.
    #[must_use]
    pub fn references(&self) -> &[RecordReference] {
        &self.references
    }

    /// Returns the body.
    #[must_use]
    pub fn body(&self) -> &[u8] {
        &self.body
    }
}

/// Returns the stored key of a row whose key is a keyed hash of its content, so that the
/// database file does not show nicknames and channel names. `None` stands for every other row.
pub(crate) fn hashed_row_key(
    value: &PersistentRecordValue,
    context: &StorageSealContext<'_>,
) -> Result<Option<StoredKey>, StorageError> {
    match value.table() {
        TableId::NicknameReservation => {
            let nickname = std::str::from_utf8(value.body())
                .map_err(|_| StorageError::InvalidEncoding)
                .and_then(|name| {
                    Nickname::parse(name).map_err(|_| StorageError::InvalidEncoding)
                })?;
            context
                .hashed_key(value.table(), nickname.canonical().as_bytes())
                .map(Some)
        }
        TableId::ChannelName => {
            let name = ChannelNameRecordBody::decode(value.body())?.name;
            context
                .hashed_key(value.table(), name.canonical().as_bytes())
                .map(Some)
        }
        _ => Ok(None),
    }
}

/// Checks that a table can have a row with this key and this content, and that the two belong
/// together.
pub fn validate_record_plaintext(
    table: TableId,
    stored_key: &StoredKey,
    record_schema: u32,
    plaintext: &[u8],
) -> Result<(), StorageError> {
    if record_schema != 1 {
        return Err(StorageError::UnsupportedVersion);
    }
    table_schema(table).validate_key(stored_key.as_bytes())?;
    match table {
        TableId::KeyCheck => validate_fixed_length(plaintext, 32),
        TableId::LoginIndex => {
            let key = LoginIndexStoredKey::decode(stored_key.as_bytes())?;
            LoginIndexValue::decode(plaintext, &key).map(|_| ())
        }
        TableId::StateMeta => validate_fixed_length(plaintext, crate::STATE_META_BYTES),
        TableId::IntegrityManifest => {
            let manifest = IntegrityManifest::decode(plaintext)?;
            if stored_key.as_bytes() == manifest.tbs().manifest_sequence.to_be_bytes() {
                Ok(())
            } else {
                Err(StorageError::StaleState)
            }
        }
        TableId::IntegrityCheckpoint => {
            let checkpoint = IntegrityCheckpoint::decode(plaintext)?;
            if stored_key.as_bytes() == checkpoint.tbs().cut_manifest_sequence.to_be_bytes() {
                Ok(())
            } else {
                Err(StorageError::StaleState)
            }
        }
        TableId::LoginIndexKeyState => LoginIndexKeyState::decode(plaintext).map(|_| ()),
        TableId::StorageConstruction => StorageConstruction::decode(plaintext).map(|_| ()),
        TableId::StorageOperation => {
            let operation = StorageOperation::decode(plaintext)?;
            if stored_key == &operation.stored_key()? {
                Ok(())
            } else {
                Err(StorageError::StaleState)
            }
        }
        TableId::RequestResult => {
            let value = PersistentRecordValue::decode(table, plaintext)?;
            if value.record_kind() == HISTORY_COORDINATOR_RESULT_KIND {
                crate::history_records::validate_result_binding(stored_key, &value)?;
            }
            Ok(())
        }
        TableId::History => {
            let value = PersistentRecordValue::decode(table, plaintext)?;
            crate::history_records::validate_binding(stored_key, &value)
        }
        TableId::Roster
        | TableId::Conversation
        | TableId::KeyPackage
        | TableId::ConversationState
        | TableId::ConversationData
        | TableId::OneTimeKeyPackage => Ok(()),
        _ => PersistentRecordValue::decode(table, plaintext).map(|_| ()),
    }
}

/// Checks what can be checked of a row without opening it.
pub(crate) fn validate_sealed_record<'a>(
    table: TableId,
    stored_key: &StoredKey,
    encoded: &'a [u8],
) -> Result<SealedRecord<'a>, StorageError> {
    table_schema(table).validate_key(stored_key.as_bytes())?;
    let sealed = SealedRecord::decode(encoded)?;
    if sealed.table() != table || sealed.record_schema() != 1 {
        return Err(StorageError::AuthenticationFailed);
    }
    Ok(sealed)
}

fn domain_record_bytes(
    references: &[RecordReference],
    body_bytes: usize,
) -> Result<usize, StorageError> {
    let reference_bytes = references.iter().try_fold(0_usize, |total, reference| {
        total
            .checked_add(RECORD_REFERENCE_FIXED_BYTES)
            .and_then(|value| value.checked_add(reference.key.as_bytes().len()))
            .ok_or(StorageError::Overflow)
    })?;
    DOMAIN_RECORD_FIXED_BYTES
        .checked_add(reference_bytes)
        .and_then(|value| value.checked_add(body_bytes))
        .ok_or(StorageError::Overflow)
}

fn validate_fixed_length(plaintext: &[u8], expected: usize) -> Result<(), StorageError> {
    if plaintext.len() == expected {
        Ok(())
    } else {
        Err(StorageError::InvalidEncoding)
    }
}

fn compare_references(left: &RecordReference, right: &RecordReference) -> Ordering {
    (left.table, left.key.as_bytes()).cmp(&(right.table, right.key.as_bytes()))
}

fn decode_record_expiry(decoder: &mut Decoder<'_>) -> Result<Option<u64>, StorageError> {
    let tag = decoder.u16()?;
    match tag {
        0 if decoder.u64()? == 0 => Ok(None),
        0 => Err(StorageError::InvalidEncoding),
        1 => Ok(Some(decoder.u64()?)),
        _ => Err(StorageError::UnsupportedVersion),
    }
}

fn validate_record_counters(
    table: TableId,
    revision: u64,
    generation: u64,
) -> Result<(), StorageError> {
    let needs_generation = matches!(table, TableId::Account | TableId::EdgeProjection);
    if revision == 0 || (needs_generation && generation == 0) {
        return Err(StorageError::InvalidEncoding);
    }
    Ok(())
}

fn validate_domain_body(table: TableId, record_kind: u16, body: &[u8]) -> Result<(), StorageError> {
    match (table, record_kind) {
        (TableId::History, kind) => crate::history_records::validate_body(kind, body),
        (TableId::RequestResult, HISTORY_COORDINATOR_RESULT_KIND) => {
            crate::history_records::HistoryCoordinatorResultRecord::decode(body).map(|_| ())
        }
        (TableId::NicknameReservation, 1) => std::str::from_utf8(body)
            .map_err(|_| StorageError::InvalidEncoding)
            .and_then(|name| Nickname::parse(name).map_err(|_| StorageError::InvalidEncoding))
            .map(|_| ()),
        (TableId::ChannelName, 1) => ChannelNameRecordBody::decode(body).map(|_| ()),
        (TableId::Account, LIVE_RECORD_KIND) => AccountRecordBody::decode(body).map(|_| ()),
        (TableId::Session, LIVE_RECORD_KIND) => SessionRecordBody::decode(body).map(|_| ()),
        (TableId::Channel, LIVE_RECORD_KIND) => ChannelRecordBody::decode(body).map(|_| ()),
        _ if holds_federation_object(table) => {
            federation_object(table, record_kind, body).map(|_| ())
        }
        // The other bodies are made and read outside of this crate.
        _ => Ok(()),
    }
}

const fn holds_federation_object(table: TableId) -> bool {
    matches!(
        table,
        TableId::FederationPeer
            | TableId::FederationOrigin
            | TableId::RequestResult
            | TableId::EdgeOutbox
            | TableId::EdgeProjection
    )
}

const fn record_kind_is_valid(table: TableId, kind: u16) -> bool {
    let maximum = match table {
        TableId::EdgeProjection | TableId::RequestResult | TableId::History | TableId::Audit => 2,
        TableId::Account
        | TableId::Channel
        | TableId::OpaqueRecord
        | TableId::NicknameReservation
        | TableId::SpentInvite
        | TableId::Session
        | TableId::ChannelName
        | TableId::FederationPeer
        | TableId::FederationOrigin
        | TableId::EdgeOutbox
        | TableId::AuditCheckpoint => 1,
        _ => 0,
    };
    kind != 0 && kind <= maximum
}

#[cfg(test)]
#[path = "records/tests/audit.rs"]
mod audit_tests;

#[cfg(test)]
mod tests {
    use agenc_relay_crypto::{DatabaseBinding, StorageDigest, StorageMasterKey};
    use agenc_relay_types::{AccountRandomId, DatabaseId, NetworkId, ServerId, ServerIncarnation};

    use super::*;
    use crate::{
        IntegrityCheckpoint, IntegrityCheckpointTbs, IntegrityManifest, IntegrityManifestTbs,
        IntegrityRecordMutation, IntegrityRecordVersion, StorageSealContext,
    };

    #[test]
    fn the_references_of_a_row_are_stored_in_order() -> Result<(), StorageError> {
        let reference = |table, key| RecordReference::new(table, StoredKey::new(vec![key; 16])?);
        let first = reference(TableId::Channel, 1)?;
        let second = reference(TableId::Channel, 2)?;
        let earlier_table = reference(TableId::SpentInvite, 1)?;
        let value = PersistentRecordValue::new(
            TableId::SpentInvite,
            1,
            1,
            0,
            None,
            vec![second.clone(), first.clone()],
            Vec::new(),
        )?;
        let canonical = value.encode()?;
        assert_eq!(
            PersistentRecordValue::decode(TableId::SpentInvite, &canonical)?.encode()?,
            canonical
        );
        for references in [
            [second, first.clone()],
            [first.clone(), first],
            [reference(TableId::Channel, 1)?, earlier_table],
        ] {
            let mut encoder = Encoder::with_capacity(0, 1_024)?;
            encoder.put_u16(DOMAIN_RECORD_VERSION)?;
            encoder.put_u16(1)?;
            encoder.put_u64(1)?;
            encoder.put_u64(0)?;
            encoder.put_u16(0)?;
            encoder.put_u64(0)?;
            encoder.put_u32(2)?;
            for reference in references {
                reference.encode(&mut encoder)?;
            }
            encoder.put_vector_u32(&[])?;
            assert_eq!(
                PersistentRecordValue::decode(TableId::SpentInvite, &encoder.finish()).map(|_| ()),
                Err(StorageError::InvalidEncoding)
            );
        }
        Ok(())
    }

    #[test]
    fn a_row_may_fill_its_seal_to_the_last_byte() -> Result<(), StorageError> {
        let reference = RecordReference::new(TableId::Channel, StoredKey::new(vec![1; 16])?)?;
        let row = |body_bytes| {
            let (references, body) = (vec![reference.clone()], vec![7; body_bytes]);
            PersistentRecordValue::new(TableId::SpentInvite, 1, 1, 0, None, references, body)
        };
        let fixed = DOMAIN_RECORD_FIXED_BYTES + RECORD_REFERENCE_FIXED_BYTES + 16;
        let longest = MAX_STORAGE_PLAINTEXT_BYTES - fixed;
        let content = row(longest)?.encode()?;
        assert_eq!(content.len(), MAX_STORAGE_PLAINTEXT_BYTES);
        PersistentRecordValue::decode(TableId::SpentInvite, &content)?;
        assert_eq!(
            row(longest + 1).map(|_| ()),
            Err(StorageError::LimitExceeded)
        );
        Ok(())
    }

    #[test]
    fn a_row_belongs_to_one_table_and_one_version() -> Result<(), StorageError> {
        assert_eq!(
            PersistentRecordValue::new(TableId::KeyCheck, 1, 1, 0, None, Vec::new(), Vec::new())
                .map(|_| ()),
            Err(StorageError::InvalidEncoding)
        );

        let valid = PersistentRecordValue::new(
            TableId::Account,
            1,
            1,
            1,
            None,
            Vec::new(),
            crate::domain_records::fixtures::live_body(TableId::Account, 1)?,
        )?
        .encode()?;
        let mut wrong_version = valid.clone();
        wrong_version
            .get_mut(..2)
            .ok_or(StorageError::InvalidEncoding)?
            .copy_from_slice(&2_u16.to_be_bytes());
        assert_eq!(
            PersistentRecordValue::decode(TableId::Account, &wrong_version).map(|_| ()),
            Err(StorageError::UnsupportedVersion)
        );

        let key = StoredKey::new(AccountRandomId::from_bytes([1; 16]).to_text().into_bytes())?;
        let binding = DatabaseBinding::new(
            NetworkId::from_bytes([2; 32]),
            ServerId::from_bytes([3; 16]),
            ServerIncarnation::from_bytes([4; 16]),
            DatabaseId::from_bytes([5; 16]),
        );
        let master_key = StorageMasterKey::from_bytes([6; 32]);
        let context = StorageSealContext::new(&master_key, binding, 1)?;
        let sealed = context
            .seal(TableId::Account, 1, [7; 24], &key, &valid)?
            .encode()?;
        assert!(validate_sealed_record(TableId::Account, &key, &sealed).is_ok());
        assert_eq!(
            validate_sealed_record(TableId::OpaqueRecord, &key, &sealed).map(|_| ()),
            Err(StorageError::AuthenticationFailed)
        );
        let wrong_schema = context
            .seal(TableId::Account, 2, [8; 24], &key, &valid)?
            .encode()?;
        assert_eq!(
            validate_sealed_record(TableId::Account, &key, &wrong_schema).map(|_| ()),
            Err(StorageError::AuthenticationFailed)
        );
        Ok(())
    }

    #[test]
    fn a_manifest_and_a_checkpoint_are_stored_under_their_numbers() -> Result<(), StorageError> {
        let mutation = IntegrityRecordMutation::new(
            TableId::Account,
            StoredKey::new(AccountRandomId::from_bytes([11; 16]).to_text().into_bytes())?,
            IntegrityRecordVersion::Absent,
            IntegrityRecordVersion::Present {
                record_schema: 1,
                sealed_record_id: StorageDigest::from_bytes([12; 32]),
            },
        )?;
        let manifest = IntegrityManifest::new(IntegrityManifestTbs::new(
            DatabaseId::from_bytes([13; 16]),
            1,
            1,
            0,
            0,
            StorageDigest::from_bytes([0; 32]),
            vec![mutation],
        )?)?;
        assert_eq!(
            validate_record_plaintext(
                TableId::IntegrityManifest,
                &StoredKey::new(2_u64.to_be_bytes().to_vec())?,
                1,
                &manifest.encode()?,
            ),
            Err(StorageError::StaleState),
        );

        let checkpoint = IntegrityCheckpoint::new(IntegrityCheckpointTbs {
            database_instance_id: DatabaseId::from_bytes([13; 16]),
            cut_storage_commit_sequence: 0,
            cut_manifest_sequence: 0,
            cut_state_generation: 0,
            cut_manifest_hash: StorageDigest::from_bytes([0; 32]),
            tracked_record_count: 0,
            tracked_state_digest: StorageDigest::from_bytes([0; 32]),
            previous_checkpoint_hash: StorageDigest::from_bytes([0; 32]),
            installation_storage_commit_sequence: 0,
            installation_manifest_sequence: 0,
        })?;
        assert_eq!(
            validate_record_plaintext(
                TableId::IntegrityCheckpoint,
                &StoredKey::new(1_u64.to_be_bytes().to_vec())?,
                1,
                &checkpoint.encode()?,
            ),
            Err(StorageError::StaleState),
        );
        Ok(())
    }
}
