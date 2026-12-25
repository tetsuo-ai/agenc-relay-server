//! Durable federation rows: peers, origins, request results, the edge outbox
//! and the edge projection.
//!
//! Every arm is a hand-written versioned codec wrapped in the table- and
//! kind-bound [`ProtocolRecordBody`] envelope, so a value accepted for one
//! table cannot be replayed as another. Keys are exact byte concatenations
//! whose layouts are documented on each builder. Protocol semantics stay in
//! the domain and federation crates; this module only fixes bytes.

use agenc_relay_types::{ServerId, ServerIncarnation};

use crate::codec::{Decoder, Encoder};
use crate::records::ProtocolRecordBody;
use crate::schema::{MAX_STORED_KEY_BYTES, StoredKey, TableId};
use crate::{MAX_PROTOCOL_BODY_BYTES, StorageError};

/// Record kind of the one live `federation_peer` arm.
pub const PEER_RECORD_KIND: u16 = 1;
/// Record kind of the one live `federation_origin` arm.
pub const ORIGIN_RECORD_KIND: u16 = 1;
/// Coordinator-side exact request result.
pub const COORDINATOR_RESULT_KIND: u16 = 1;
/// The one live `edge_outbox` arm.
pub const OUTBOX_EVENT_KIND: u16 = 1;
/// One standing projection entry.
pub const PROJECTION_ENTRY_KIND: u16 = 1;
/// The per-generation marker row of a projection.
pub const PROJECTION_MARKER_KIND: u16 = 2;

/// Version prefix shared by every federation body codec.
const FEDERATION_BODY_VERSION: u16 = 1;
/// A canonical `FederationOrigin` is at most this many bytes.
const MAX_ORIGIN_OBJECT_BYTES: usize = 512;
/// A canonical request or result object is at most this many bytes.
const MAX_OPERATION_OBJECT_BYTES: usize = 262_144;
/// A canonical `FederationEvent` is at most this many bytes.
const MAX_EVENT_OBJECT_BYTES: usize = 262_344;
/// A canonical `FederationProjectionEntry` is at most this many bytes.
const MAX_PROJECTION_ENTRY_BYTES: usize = 8_320;
const ID_BYTES: usize = 16;
const HASH_BYTES: usize = 32;
const REPLAY_KEY_BYTES: usize = 64;
const ORIGIN_KEY_BYTES: usize = 48;
const OUTBOX_KEY_BYTES: usize = 32;
const PROJECTION_KEY_PREFIX_BYTES: usize = 26;
/// The projection marker sorts before every entry of its generation.
const PROJECTION_MARKER_KIND_FIELD: u16 = 0;

/// The synchronization phase persisted for one peer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PeerPhase {
    /// The link completed READY and executes.
    Ready,
    /// The link was lost; a fresh grace interval starts at the next boot.
    Suspended,
    /// The grace interval passed and the expiry fence is committed.
    Expired,
    /// Everything about the edge has ended. It can start again.
    Clean,
}

impl PeerPhase {
    const fn wire_value(self) -> u16 {
        match self {
            Self::Ready => 1,
            Self::Suspended => 2,
            Self::Expired => 3,
            Self::Clean => 4,
        }
    }

    const fn from_wire(value: u16) -> Result<Self, StorageError> {
        match value {
            1 => Ok(Self::Ready),
            2 => Ok(Self::Suspended),
            3 => Ok(Self::Expired),
            4 => Ok(Self::Clean),
            _ => Err(StorageError::InvalidEncoding),
        }
    }
}

/// The durable cursor of one delivery stream.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DeliveryCursorRecord {
    /// The last acknowledged or applied delivery sequence.
    pub delivery_sequence: u64,
    /// The event identity at that sequence.
    pub event_id: [u8; ID_BYTES],
}

/// The one live `federation_peer` row.
///
/// A coordinator writes one per edge; an edge writes one for its coordinator.
/// Fields unused by a role are zero or absent.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FederationPeerRecord {
    /// The accepted peer incarnation.
    pub server_incarnation: [u8; ID_BYTES],
    /// The recovery epoch of the coordinator; a coordinator needs none of an edge.
    pub recovery_epoch: [u8; ID_BYTES],
    /// The link phase.
    pub phase: PeerPhase,
    /// The current projection generation, nonzero once one exists.
    pub projection_generation: u64,
    /// The next delivery sequence the coordinator will send.
    pub next_delivery_sequence: u64,
    /// The acknowledged (coordinator) or applied (edge) cursor.
    pub cursor: Option<DeliveryCursorRecord>,
    /// Standing entries in the active generation.
    pub active_entry_count: u64,
    /// A pending successor generation, if one is being built or installed.
    pub pending_generation: Option<u64>,
    /// Whether the active generation was fenced pending a snapshot.
    pub snapshot_required: bool,
    /// Whether an operator quarantined the peer.
    pub quarantined: bool,
}

impl FederationPeerRecord {
    /// Encodes the wrapped body.
    pub fn encode(&self) -> Result<Vec<u8>, StorageError> {
        let mut encoder = Encoder::with_capacity(256, MAX_PROTOCOL_BODY_BYTES)?;
        encoder.put_u16(FEDERATION_BODY_VERSION)?;
        encoder.put_fixed(&self.server_incarnation)?;
        encoder.put_fixed(&self.recovery_epoch)?;
        encoder.put_u16(self.phase.wire_value())?;
        encoder.put_u64(self.projection_generation)?;
        encoder.put_u64(self.next_delivery_sequence)?;
        put_cursor(&mut encoder, self.cursor)?;
        encoder.put_u64(self.active_entry_count)?;
        put_optional_u64(&mut encoder, self.pending_generation)?;
        put_bool(&mut encoder, self.snapshot_required)?;
        put_bool(&mut encoder, self.quarantined)?;
        wrap(TableId::FederationPeer, PEER_RECORD_KIND, encoder.finish())
    }

    /// Decodes one wrapped body.
    pub fn decode(body: &[u8]) -> Result<Self, StorageError> {
        let inner = unwrap(TableId::FederationPeer, PEER_RECORD_KIND, body)?;
        let mut decoder = Decoder::new(&inner);
        expect_version(&mut decoder)?;
        let record = Self {
            server_incarnation: decoder.array::<ID_BYTES>()?,
            recovery_epoch: decoder.array::<ID_BYTES>()?,
            phase: PeerPhase::from_wire(decoder.u16()?)?,
            projection_generation: decoder.u64()?,
            next_delivery_sequence: decoder.u64()?,
            cursor: take_cursor(&mut decoder)?,
            active_entry_count: decoder.u64()?,
            pending_generation: take_optional_u64(&mut decoder)?,
            snapshot_required: take_bool(&mut decoder)?,
            quarantined: take_bool(&mut decoder)?,
        };
        decoder.finish()?;
        Ok(record)
    }
}

/// The durable lifecycle status of one origin.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OriginRowStatus {
    /// Requests execute.
    Live,
    /// FORIGIN DEL was accepted; the row is a tombstone with its next sequence.
    Deleted,
    /// The incarnation, epoch, or grace fence ended the origin.
    Fenced,
}

impl OriginRowStatus {
    const fn wire_value(self) -> u16 {
        match self {
            Self::Live => 1,
            Self::Deleted => 2,
            Self::Fenced => 3,
        }
    }

    const fn from_wire(value: u16) -> Result<Self, StorageError> {
        match value {
            1 => Ok(Self::Live),
            2 => Ok(Self::Deleted),
            3 => Ok(Self::Fenced),
            _ => Err(StorageError::InvalidEncoding),
        }
    }
}

/// The one live `federation_origin` row.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FederationOriginRecord {
    /// The exact canonical `FederationOrigin` object of this generation.
    pub origin_object: Vec<u8>,
    /// The content identity of that object.
    pub origin_object_id: [u8; HASH_BYTES],
    /// The next expected operation sequence.
    pub next_sequence: u64,
    /// The lifecycle status.
    pub status: OriginRowStatus,
}

impl FederationOriginRecord {
    /// Encodes the wrapped body.
    pub fn encode(&self) -> Result<Vec<u8>, StorageError> {
        if self.origin_object.is_empty() || self.origin_object.len() > MAX_ORIGIN_OBJECT_BYTES {
            return Err(StorageError::LimitExceeded);
        }
        let mut encoder = Encoder::with_capacity(
            self.origin_object.len().saturating_add(64),
            MAX_PROTOCOL_BODY_BYTES,
        )?;
        encoder.put_u16(FEDERATION_BODY_VERSION)?;
        encoder.put_vector_u32(&self.origin_object)?;
        encoder.put_fixed(&self.origin_object_id)?;
        encoder.put_u64(self.next_sequence)?;
        encoder.put_u16(self.status.wire_value())?;
        wrap(
            TableId::FederationOrigin,
            ORIGIN_RECORD_KIND,
            encoder.finish(),
        )
    }

    /// Decodes one wrapped body.
    pub fn decode(body: &[u8]) -> Result<Self, StorageError> {
        let inner = unwrap(TableId::FederationOrigin, ORIGIN_RECORD_KIND, body)?;
        let mut decoder = Decoder::new(&inner);
        expect_version(&mut decoder)?;
        let origin_object = decoder.vector_u32(MAX_ORIGIN_OBJECT_BYTES)?.to_vec();
        if origin_object.is_empty() {
            return Err(StorageError::InvalidEncoding);
        }
        let record = Self {
            origin_object,
            origin_object_id: decoder.array::<HASH_BYTES>()?,
            next_sequence: decoder.u64()?,
            status: OriginRowStatus::from_wire(decoder.u16()?)?,
        };
        decoder.finish()?;
        Ok(record)
    }
}

/// The coordinator's exact stored outcome of one accepted request.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CoordinatorResultRecord {
    /// The accepted request identity.
    pub request_id: [u8; ID_BYTES],
    /// The accepted request object identity.
    pub request_object_id: [u8; HASH_BYTES],
    /// The identity of the stored result object.
    pub result_object_id: [u8; HASH_BYTES],
    /// The exact canonical `FederationResult` bytes replayed on retry.
    pub result_object: Vec<u8>,
}

impl CoordinatorResultRecord {
    /// Encodes the wrapped body.
    pub fn encode(&self) -> Result<Vec<u8>, StorageError> {
        if self.result_object.is_empty() || self.result_object.len() > MAX_OPERATION_OBJECT_BYTES {
            return Err(StorageError::LimitExceeded);
        }
        let mut encoder = Encoder::with_capacity(
            self.result_object.len().saturating_add(128),
            MAX_PROTOCOL_BODY_BYTES,
        )?;
        encoder.put_u16(FEDERATION_BODY_VERSION)?;
        encoder.put_fixed(&self.request_id)?;
        encoder.put_fixed(&self.request_object_id)?;
        encoder.put_fixed(&self.result_object_id)?;
        encoder.put_vector_u32(&self.result_object)?;
        wrap(
            TableId::RequestResult,
            COORDINATOR_RESULT_KIND,
            encoder.finish(),
        )
    }

    /// Decodes one wrapped body.
    pub fn decode(body: &[u8]) -> Result<Self, StorageError> {
        let inner = unwrap(TableId::RequestResult, COORDINATOR_RESULT_KIND, body)?;
        let mut decoder = Decoder::new(&inner);
        expect_version(&mut decoder)?;
        let request_id = decoder.array::<ID_BYTES>()?;
        let request_object_id = decoder.array::<HASH_BYTES>()?;
        let result_object_id = decoder.array::<HASH_BYTES>()?;
        let result_object = decoder.vector_u32(MAX_OPERATION_OBJECT_BYTES)?.to_vec();
        if result_object.is_empty() {
            return Err(StorageError::InvalidEncoding);
        }
        let record = Self {
            request_id,
            request_object_id,
            result_object_id,
            result_object,
        };
        decoder.finish()?;
        Ok(record)
    }
}

/// One durable outbox event awaiting its acknowledgement.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OutboxEventRecord {
    /// The event identity.
    pub event_id: [u8; ID_BYTES],
    /// The event object identity.
    pub event_object_id: [u8; HASH_BYTES],
    /// The exact canonical `FederationEvent` bytes.
    pub event_object: Vec<u8>,
}

impl OutboxEventRecord {
    /// Encodes the wrapped body.
    pub fn encode(&self) -> Result<Vec<u8>, StorageError> {
        if self.event_object.is_empty() || self.event_object.len() > MAX_EVENT_OBJECT_BYTES {
            return Err(StorageError::LimitExceeded);
        }
        let mut encoder = Encoder::with_capacity(
            self.event_object.len().saturating_add(160),
            MAX_PROTOCOL_BODY_BYTES,
        )?;
        encoder.put_u16(FEDERATION_BODY_VERSION)?;
        encoder.put_fixed(&self.event_id)?;
        encoder.put_fixed(&self.event_object_id)?;
        encoder.put_vector_u32(&self.event_object)?;
        wrap(TableId::EdgeOutbox, OUTBOX_EVENT_KIND, encoder.finish())
    }

    /// Decodes one wrapped body.
    pub fn decode(body: &[u8]) -> Result<Self, StorageError> {
        let inner = unwrap(TableId::EdgeOutbox, OUTBOX_EVENT_KIND, body)?;
        let mut decoder = Decoder::new(&inner);
        expect_version(&mut decoder)?;
        let event_id = decoder.array::<ID_BYTES>()?;
        let event_object_id = decoder.array::<HASH_BYTES>()?;
        let event_object = decoder.vector_u32(MAX_EVENT_OBJECT_BYTES)?.to_vec();
        if event_object.is_empty() {
            return Err(StorageError::InvalidEncoding);
        }
        let record = Self {
            event_id,
            event_object_id,
            event_object,
        };
        decoder.finish()?;
        Ok(record)
    }
}

/// One standing projection entry.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProjectionEntryRecord {
    /// The entry object identity.
    pub entry_object_id: [u8; HASH_BYTES],
    /// The exact canonical `FederationProjectionEntry` bytes.
    pub entry_object: Vec<u8>,
}

impl ProjectionEntryRecord {
    /// Encodes the wrapped body.
    pub fn encode(&self) -> Result<Vec<u8>, StorageError> {
        if self.entry_object.is_empty() || self.entry_object.len() > MAX_PROJECTION_ENTRY_BYTES {
            return Err(StorageError::LimitExceeded);
        }
        let mut encoder = Encoder::with_capacity(
            self.entry_object.len().saturating_add(64),
            MAX_PROTOCOL_BODY_BYTES,
        )?;
        encoder.put_u16(FEDERATION_BODY_VERSION)?;
        encoder.put_fixed(&self.entry_object_id)?;
        encoder.put_vector_u32(&self.entry_object)?;
        wrap(
            TableId::EdgeProjection,
            PROJECTION_ENTRY_KIND,
            encoder.finish(),
        )
    }

    /// Decodes one wrapped body.
    pub fn decode(body: &[u8]) -> Result<Self, StorageError> {
        let inner = unwrap(TableId::EdgeProjection, PROJECTION_ENTRY_KIND, body)?;
        let mut decoder = Decoder::new(&inner);
        expect_version(&mut decoder)?;
        let entry_object_id = decoder.array::<HASH_BYTES>()?;
        let entry_object = decoder.vector_u32(MAX_PROJECTION_ENTRY_BYTES)?.to_vec();
        decoder.finish()?;
        if entry_object.is_empty() {
            return Err(StorageError::InvalidEncoding);
        }
        Ok(Self {
            entry_object_id,
            entry_object,
        })
    }
}

/// The lifecycle state of one projection generation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProjectionGenerationState {
    /// Being built or verified; not readable by clients.
    Pending,
    /// The active generation.
    Active,
}

impl ProjectionGenerationState {
    const fn wire_value(self) -> u16 {
        match self {
            Self::Pending => 1,
            Self::Active => 2,
        }
    }

    const fn from_wire(value: u16) -> Result<Self, StorageError> {
        match value {
            1 => Ok(Self::Pending),
            2 => Ok(Self::Active),
            _ => Err(StorageError::InvalidEncoding),
        }
    }
}

/// The marker row that heads one projection generation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProjectionMarkerRecord {
    /// The generation state.
    pub state: ProjectionGenerationState,
    /// The coordinator state generation of the cut.
    pub state_generation: u64,
    /// The exact entry count.
    pub entry_count: u64,
    /// The checked sum of encoded entry bytes.
    pub entry_bytes: u64,
    /// The digest over the projection's entries.
    pub digest: [u8; HASH_BYTES],
    /// The snapshot token while a transfer is live.
    pub snapshot_token: Option<[u8; HASH_BYTES]>,
    /// The coordinator recovery epoch the generation was cut under.
    pub recovery_epoch: [u8; ID_BYTES],
}

impl ProjectionMarkerRecord {
    /// Encodes the wrapped body.
    pub fn encode(&self) -> Result<Vec<u8>, StorageError> {
        let mut encoder = Encoder::with_capacity(192, MAX_PROTOCOL_BODY_BYTES)?;
        encoder.put_u16(FEDERATION_BODY_VERSION)?;
        encoder.put_u16(self.state.wire_value())?;
        encoder.put_u64(self.state_generation)?;
        encoder.put_u64(self.entry_count)?;
        encoder.put_u64(self.entry_bytes)?;
        encoder.put_fixed(&self.digest)?;
        put_optional_fixed(&mut encoder, self.snapshot_token.as_ref().map(|t| &t[..]))?;
        encoder.put_fixed(&self.recovery_epoch)?;
        wrap(
            TableId::EdgeProjection,
            PROJECTION_MARKER_KIND,
            encoder.finish(),
        )
    }

    /// Decodes one wrapped body.
    pub fn decode(body: &[u8]) -> Result<Self, StorageError> {
        let inner = unwrap(TableId::EdgeProjection, PROJECTION_MARKER_KIND, body)?;
        let mut decoder = Decoder::new(&inner);
        expect_version(&mut decoder)?;
        let record = Self {
            state: ProjectionGenerationState::from_wire(decoder.u16()?)?,
            state_generation: decoder.u64()?,
            entry_count: decoder.u64()?,
            entry_bytes: decoder.u64()?,
            digest: decoder.array::<HASH_BYTES>()?,
            snapshot_token: take_optional_fixed::<HASH_BYTES>(&mut decoder)?,
            recovery_epoch: decoder.array::<ID_BYTES>()?,
        };
        decoder.finish()?;
        Ok(record)
    }
}

/// Builds the `federation_peer` key: the peer Server ID (16 bytes).
pub fn peer_key(peer: ServerId) -> Result<StoredKey, StorageError> {
    StoredKey::new(peer.as_bytes().to_vec())
}

/// Builds the `federation_origin` key: `peer || incarnation || origin`
/// (48 bytes).
pub fn origin_key(
    peer: ServerId,
    incarnation: ServerIncarnation,
    origin_id: [u8; ID_BYTES],
) -> Result<StoredKey, StorageError> {
    let mut key = Vec::with_capacity(ORIGIN_KEY_BYTES);
    key.extend_from_slice(peer.as_bytes());
    key.extend_from_slice(incarnation.as_bytes());
    key.extend_from_slice(&origin_id);
    StoredKey::new(key)
}

/// The parsed components of one origin key.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OriginKeyParts {
    /// The owning peer.
    pub peer: ServerId,
    /// The owning incarnation.
    pub incarnation: ServerIncarnation,
    /// The origin identity.
    pub origin_id: [u8; ID_BYTES],
}

/// Splits one origin key.
pub fn parse_origin_key(key: &StoredKey) -> Result<OriginKeyParts, StorageError> {
    let bytes = key.as_bytes();
    if bytes.len() != ORIGIN_KEY_BYTES {
        return Err(StorageError::InvalidEncoding);
    }
    Ok(OriginKeyParts {
        peer: ServerId::from_bytes(slice_array(bytes, 0)?),
        incarnation: ServerIncarnation::from_bytes(slice_array(bytes, 16)?),
        origin_id: slice_array(bytes, 32)?,
    })
}

/// Builds the `request_result` key from the complete 64-byte replay key.
pub fn request_result_key(replay_key: [u8; REPLAY_KEY_BYTES]) -> Result<StoredKey, StorageError> {
    StoredKey::new(replay_key.to_vec())
}

/// Builds the `edge_outbox` key: `target || projection_generation ||
/// delivery_sequence` (32 bytes).
pub fn outbox_key(
    target: ServerId,
    projection_generation: u64,
    delivery_sequence: u64,
) -> Result<StoredKey, StorageError> {
    let mut key = Vec::with_capacity(OUTBOX_KEY_BYTES);
    key.extend_from_slice(target.as_bytes());
    key.extend_from_slice(&projection_generation.to_be_bytes());
    key.extend_from_slice(&delivery_sequence.to_be_bytes());
    StoredKey::new(key)
}

/// The parsed components of one outbox key.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OutboxKeyParts {
    /// The target edge.
    pub target: ServerId,
    /// The projection generation.
    pub projection_generation: u64,
    /// The delivery sequence.
    pub delivery_sequence: u64,
}

/// Splits one outbox key.
pub fn parse_outbox_key(key: &StoredKey) -> Result<OutboxKeyParts, StorageError> {
    let bytes = key.as_bytes();
    if bytes.len() != OUTBOX_KEY_BYTES {
        return Err(StorageError::InvalidEncoding);
    }
    Ok(OutboxKeyParts {
        target: ServerId::from_bytes(slice_array(bytes, 0)?),
        projection_generation: u64::from_be_bytes(slice_array(bytes, 16)?),
        delivery_sequence: u64::from_be_bytes(slice_array(bytes, 24)?),
    })
}

/// The inclusive-start, exclusive-end key pair covering outbox sequences
/// `first..=last` of one target generation.
pub fn outbox_range(
    target: ServerId,
    projection_generation: u64,
    first: u64,
    last: u64,
) -> Result<(StoredKey, StoredKey), StorageError> {
    if first > last {
        return Err(StorageError::LimitExceeded);
    }
    let start = outbox_key(target, projection_generation, first)?;
    let end = match last.checked_add(1) {
        Some(next) => outbox_key(target, projection_generation, next)?,
        None => successor_key(&outbox_key(target, projection_generation, last)?)?,
    };
    Ok((start, end))
}

/// Builds the `edge_projection` entry key:
/// `target || generation || kind || primary` (26 + primary bytes).
pub fn projection_entry_key(
    target: ServerId,
    projection_generation: u64,
    kind: u16,
    primary: &[u8],
) -> Result<StoredKey, StorageError> {
    if kind == PROJECTION_MARKER_KIND_FIELD || primary.is_empty() {
        return Err(StorageError::InvalidEncoding);
    }
    let mut key = Vec::with_capacity(PROJECTION_KEY_PREFIX_BYTES.saturating_add(primary.len()));
    key.extend_from_slice(target.as_bytes());
    key.extend_from_slice(&projection_generation.to_be_bytes());
    key.extend_from_slice(&kind.to_be_bytes());
    key.extend_from_slice(primary);
    StoredKey::new(key)
}

/// Builds the marker key that sorts first within one projection generation.
pub fn projection_marker_key(
    target: ServerId,
    projection_generation: u64,
) -> Result<StoredKey, StorageError> {
    let mut key = Vec::with_capacity(PROJECTION_KEY_PREFIX_BYTES);
    key.extend_from_slice(target.as_bytes());
    key.extend_from_slice(&projection_generation.to_be_bytes());
    key.extend_from_slice(&PROJECTION_MARKER_KIND_FIELD.to_be_bytes());
    StoredKey::new(key)
}

/// The parsed components of one projection key.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProjectionKeyParts {
    /// The target edge.
    pub target: ServerId,
    /// The projection generation.
    pub projection_generation: u64,
    /// The projection kind, or zero for the marker.
    pub kind: u16,
    /// The primary identity bytes, empty for the marker.
    pub primary: Vec<u8>,
}

/// Splits one projection key.
pub fn parse_projection_key(key: &StoredKey) -> Result<ProjectionKeyParts, StorageError> {
    let bytes = key.as_bytes();
    if bytes.len() < PROJECTION_KEY_PREFIX_BYTES {
        return Err(StorageError::InvalidEncoding);
    }
    let kind = u16::from_be_bytes(slice_array(bytes, 24)?);
    let primary = bytes
        .get(PROJECTION_KEY_PREFIX_BYTES..)
        .ok_or(StorageError::InvalidEncoding)?
        .to_vec();
    if (kind == PROJECTION_MARKER_KIND_FIELD) != primary.is_empty() {
        return Err(StorageError::InvalidEncoding);
    }
    Ok(ProjectionKeyParts {
        target: ServerId::from_bytes(slice_array(bytes, 0)?),
        projection_generation: u64::from_be_bytes(slice_array(bytes, 16)?),
        kind,
        primary,
    })
}

/// The key pair covering the marker and every entry of one generation.
pub fn projection_range(
    target: ServerId,
    projection_generation: u64,
) -> Result<(StoredKey, StoredKey), StorageError> {
    let start = projection_marker_key(target, projection_generation)?;
    let end = match projection_generation.checked_add(1) {
        Some(next) => projection_marker_key(target, next)?,
        None => successor_key(&StoredKey::new({
            let mut key = target.as_bytes().to_vec();
            key.extend_from_slice(&[0xff; 8]);
            key.extend_from_slice(&[0xff; 2]);
            key
        })?)?,
    };
    Ok((start, end))
}

/// The smallest key strictly greater than every key with `key` as prefix.
fn successor_key(key: &StoredKey) -> Result<StoredKey, StorageError> {
    let mut bytes = key.as_bytes().to_vec();
    if bytes.len() >= MAX_STORED_KEY_BYTES {
        return Err(StorageError::LimitExceeded);
    }
    bytes.push(0xff);
    StoredKey::new(bytes)
}

fn slice_array<const N: usize>(bytes: &[u8], offset: usize) -> Result<[u8; N], StorageError> {
    let end = offset.checked_add(N).ok_or(StorageError::Overflow)?;
    bytes
        .get(offset..end)
        .and_then(|slice| slice.try_into().ok())
        .ok_or(StorageError::InvalidEncoding)
}

fn wrap(table: TableId, kind: u16, inner: Vec<u8>) -> Result<Vec<u8>, StorageError> {
    ProtocolRecordBody::new(table, kind, 1, inner)?.encode()
}

fn unwrap(table: TableId, kind: u16, body: &[u8]) -> Result<Vec<u8>, StorageError> {
    Ok(ProtocolRecordBody::decode(table, kind, body)?
        .canonical_object()
        .to_vec())
}

fn expect_version(decoder: &mut Decoder<'_>) -> Result<(), StorageError> {
    if decoder.u16()? != FEDERATION_BODY_VERSION {
        return Err(StorageError::UnsupportedVersion);
    }
    Ok(())
}

fn put_bool(encoder: &mut Encoder, value: bool) -> Result<(), StorageError> {
    encoder.put_u16(u16::from(value))
}

fn take_bool(decoder: &mut Decoder<'_>) -> Result<bool, StorageError> {
    match decoder.u16()? {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(StorageError::InvalidEncoding),
    }
}

fn put_optional_u64(encoder: &mut Encoder, value: Option<u64>) -> Result<(), StorageError> {
    put_bool(encoder, value.is_some())?;
    encoder.put_u64(value.unwrap_or(0))
}

fn take_optional_u64(decoder: &mut Decoder<'_>) -> Result<Option<u64>, StorageError> {
    let present = take_bool(decoder)?;
    let value = decoder.u64()?;
    if !present && value != 0 {
        return Err(StorageError::InvalidEncoding);
    }
    Ok(present.then_some(value))
}

fn put_optional_fixed(encoder: &mut Encoder, value: Option<&[u8]>) -> Result<(), StorageError> {
    encoder.put_vector_u32(value.unwrap_or(&[]))
}

fn take_optional_fixed<const N: usize>(
    decoder: &mut Decoder<'_>,
) -> Result<Option<[u8; N]>, StorageError> {
    let bytes = decoder.vector_u32(N)?;
    if bytes.is_empty() {
        return Ok(None);
    }
    bytes
        .try_into()
        .map(Some)
        .map_err(|_| StorageError::InvalidEncoding)
}

fn put_cursor(
    encoder: &mut Encoder,
    cursor: Option<DeliveryCursorRecord>,
) -> Result<(), StorageError> {
    put_bool(encoder, cursor.is_some())?;
    let cursor = cursor.unwrap_or(DeliveryCursorRecord {
        delivery_sequence: 0,
        event_id: [0; ID_BYTES],
    });
    encoder.put_u64(cursor.delivery_sequence)?;
    encoder.put_fixed(&cursor.event_id)
}

fn take_cursor(decoder: &mut Decoder<'_>) -> Result<Option<DeliveryCursorRecord>, StorageError> {
    let present = take_bool(decoder)?;
    let delivery_sequence = decoder.u64()?;
    let event_id = decoder.array::<ID_BYTES>()?;
    if !present && (delivery_sequence != 0 || event_id != [0; ID_BYTES]) {
        return Err(StorageError::InvalidEncoding);
    }
    Ok(present.then_some(DeliveryCursorRecord {
        delivery_sequence,
        event_id,
    }))
}
