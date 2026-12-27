//! The rows about the links between relays: other relays, their clients, their requests, and what an
//! edge still has to hear or already knows.
//!
//! The objects in these rows are the bytes that went over the link. What they mean is written in
//! the crates that make them.

use agenc_relay_crypto::MAX_STORAGE_PLAINTEXT_BYTES;
use agenc_relay_types::{ServerId, ServerIncarnation};

use crate::StorageError;
use crate::codec::{Decoder, Encoder};
use crate::records::{federation_body, federation_object};
use crate::schema::{StoredKey, TableId};

/// The kind of the rows of `federation_peer`.
pub const PEER_RECORD_KIND: u16 = 1;
/// The kind of the rows of `federation_origin`.
pub const ORIGIN_RECORD_KIND: u16 = 1;
/// The kind of a row of `request_result` that holds the whole result.
pub const COORDINATOR_RESULT_KIND: u16 = 1;
/// The kind of the rows of `edge_outbox`.
pub const OUTBOX_EVENT_KIND: u16 = 1;
/// The kind of a row of `edge_projection` for one thing that an edge knows.
pub const PROJECTION_ENTRY_KIND: u16 = 1;
/// The kind of the row of `edge_projection` about the whole copy.
pub const PROJECTION_MARKER_KIND: u16 = 2;

/// The version of all of these bodies.
const FEDERATION_ROW_VERSION: u16 = 1;
/// The longest declaration of a client connection.
const MAX_ORIGIN_OBJECT_BYTES: usize = 512;
/// The longest result.
const MAX_RESULT_OBJECT_BYTES: usize = 262_144;
/// The longest event.
const MAX_EVENT_OBJECT_BYTES: usize = 262_344;
/// The longest entry of the copy of an edge.
const MAX_PROJECTION_ENTRY_BYTES: usize = 8_320;
const ID_BYTES: usize = 16;
const HASH_BYTES: usize = 32;
const REPLAY_KEY_BYTES: usize = 64;
const ORIGIN_KEY_BYTES: usize = 48;
const OUTBOX_KEY_BYTES: usize = 32;
const PROJECTION_KEY_PREFIX_BYTES: usize = 26;
/// Stands in the key of the row about the whole copy, which so comes before all entries.
const PROJECTION_MARKER_KIND_FIELD: u16 = 0;

/// What is known of another relay.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PeerPhase {
    /// The link is up.
    Ready,
    /// The link is down, but the sessions of the edge wait for it.
    Suspended,
    /// The edge was away for too long, and its sessions are being ended.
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

/// How far an edge has come with the events of the coordinator.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DeliveryCursorRecord {
    /// The number of the last event that the edge has stored.
    pub delivery_sequence: u64,
    /// The ID of this event.
    pub event_id: [u8; ID_BYTES],
}

/// A row of `federation_peer`.
///
/// A coordinator has one for each edge, an edge has one for its coordinator. What a side does not
/// need is zero or absent.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FederationPeerRecord {
    /// The incarnation of the other relay, or zeros if there was no link yet.
    pub server_incarnation: [u8; ID_BYTES],
    /// The recovery epoch of the coordinator. A coordinator needs none of an edge.
    pub recovery_epoch: [u8; ID_BYTES],
    /// What is known of the other relay.
    pub phase: PeerPhase,
    /// The number of the copy that the edge has. Each new copy has a higher one.
    pub projection_generation: u64,
    /// The number of the next event for the edge.
    pub next_delivery_sequence: u64,
    /// The last event that the edge has stored.
    pub cursor: Option<DeliveryCursorRecord>,
    /// How many entries the copy has.
    pub active_entry_count: u64,
    /// The number of the copy that takes the place of the present one, if there is one.
    pub pending_generation: Option<u64>,
    /// Whether the edge needs a new copy before it can get more events.
    pub snapshot_required: bool,
    /// Whether an operator has locked the edge out.
    pub quarantined: bool,
}

impl FederationPeerRecord {
    /// Writes the body of the row.
    pub fn encode(&self) -> Result<Vec<u8>, StorageError> {
        let mut encoder = begin(256)?;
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
        federation_body(TableId::FederationPeer, PEER_RECORD_KIND, &encoder.finish())
    }

    /// Reads the body of the row.
    pub fn decode(body: &[u8]) -> Result<Self, StorageError> {
        let mut decoder = open(TableId::FederationPeer, PEER_RECORD_KIND, body)?;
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

/// Whether requests of a client connection of an edge are carried out.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OriginRowStatus {
    /// They are.
    Live,
    /// The edge has taken the connection back. The row stays for a while, so that nothing that is
    /// late begins it anew.
    Deleted,
    /// The coordinator has ended the connection.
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

/// A row of `federation_origin`: a client connection of an edge.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FederationOriginRecord {
    /// The object `FederationOrigin` with which the edge has declared it.
    pub origin_object: Vec<u8>,
    /// The ID of this object.
    pub origin_object_id: [u8; HASH_BYTES],
    /// The number of the next request.
    pub next_sequence: u64,
    /// Whether requests are carried out.
    pub status: OriginRowStatus,
}

impl FederationOriginRecord {
    /// Writes the body of the row.
    pub fn encode(&self) -> Result<Vec<u8>, StorageError> {
        if self.origin_object.is_empty() || self.origin_object.len() > MAX_ORIGIN_OBJECT_BYTES {
            return Err(StorageError::LimitExceeded);
        }
        let mut encoder = begin(self.origin_object.len())?;
        encoder.put_vector_u32(&self.origin_object)?;
        encoder.put_fixed(&self.origin_object_id)?;
        encoder.put_u64(self.next_sequence)?;
        encoder.put_u16(self.status.wire_value())?;
        federation_body(
            TableId::FederationOrigin,
            ORIGIN_RECORD_KIND,
            &encoder.finish(),
        )
    }

    /// Reads the body of the row.
    pub fn decode(body: &[u8]) -> Result<Self, StorageError> {
        let mut decoder = open(TableId::FederationOrigin, ORIGIN_RECORD_KIND, body)?;
        let record = Self {
            origin_object: take_object(&mut decoder, MAX_ORIGIN_OBJECT_BYTES)?,
            origin_object_id: decoder.array::<HASH_BYTES>()?,
            next_sequence: decoder.u64()?,
            status: OriginRowStatus::from_wire(decoder.u16()?)?,
        };
        decoder.finish()?;
        Ok(record)
    }
}

/// A row of `request_result`: a request of an edge that the coordinator has carried out.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CoordinatorResultRecord {
    /// The ID of the request.
    pub request_id: [u8; ID_BYTES],
    /// The ID of the object with the request.
    pub request_object_id: [u8; HASH_BYTES],
    /// The ID of the object with the result.
    pub result_object_id: [u8; HASH_BYTES],
    /// The object `FederationResult`. An edge that asks again gets the same bytes.
    pub result_object: Vec<u8>,
}

impl CoordinatorResultRecord {
    /// Writes the body of the row.
    pub fn encode(&self) -> Result<Vec<u8>, StorageError> {
        if self.result_object.is_empty() || self.result_object.len() > MAX_RESULT_OBJECT_BYTES {
            return Err(StorageError::LimitExceeded);
        }
        let mut encoder = begin(self.result_object.len())?;
        encoder.put_fixed(&self.request_id)?;
        encoder.put_fixed(&self.request_object_id)?;
        encoder.put_fixed(&self.result_object_id)?;
        encoder.put_vector_u32(&self.result_object)?;
        federation_body(
            TableId::RequestResult,
            COORDINATOR_RESULT_KIND,
            &encoder.finish(),
        )
    }

    /// Reads the body of the row.
    pub fn decode(body: &[u8]) -> Result<Self, StorageError> {
        let mut decoder = open(TableId::RequestResult, COORDINATOR_RESULT_KIND, body)?;
        let record = Self {
            request_id: decoder.array::<ID_BYTES>()?,
            request_object_id: decoder.array::<HASH_BYTES>()?,
            result_object_id: decoder.array::<HASH_BYTES>()?,
            result_object: take_object(&mut decoder, MAX_RESULT_OBJECT_BYTES)?,
        };
        decoder.finish()?;
        Ok(record)
    }
}

/// A row of `edge_outbox`: an event that an edge has not confirmed yet.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OutboxEventRecord {
    /// The ID of the event.
    pub event_id: [u8; ID_BYTES],
    /// The ID of the object with the event.
    pub event_object_id: [u8; HASH_BYTES],
    /// The object `FederationEvent`.
    pub event_object: Vec<u8>,
}

impl OutboxEventRecord {
    /// Writes the body of the row.
    pub fn encode(&self) -> Result<Vec<u8>, StorageError> {
        if self.event_object.is_empty() || self.event_object.len() > MAX_EVENT_OBJECT_BYTES {
            return Err(StorageError::LimitExceeded);
        }
        let mut encoder = begin(self.event_object.len())?;
        encoder.put_fixed(&self.event_id)?;
        encoder.put_fixed(&self.event_object_id)?;
        encoder.put_vector_u32(&self.event_object)?;
        federation_body(TableId::EdgeOutbox, OUTBOX_EVENT_KIND, &encoder.finish())
    }

    /// Reads the body of the row.
    pub fn decode(body: &[u8]) -> Result<Self, StorageError> {
        let mut decoder = open(TableId::EdgeOutbox, OUTBOX_EVENT_KIND, body)?;
        let record = Self {
            event_id: decoder.array::<ID_BYTES>()?,
            event_object_id: decoder.array::<HASH_BYTES>()?,
            event_object: take_object(&mut decoder, MAX_EVENT_OBJECT_BYTES)?,
        };
        decoder.finish()?;
        Ok(record)
    }
}

/// A row of `edge_projection`: something that the clients of an edge may know.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProjectionEntryRecord {
    /// The ID of the object.
    pub entry_object_id: [u8; HASH_BYTES],
    /// The object `FederationProjectionEntry`.
    pub entry_object: Vec<u8>,
}

impl ProjectionEntryRecord {
    /// Writes the body of the row.
    pub fn encode(&self) -> Result<Vec<u8>, StorageError> {
        if self.entry_object.is_empty() || self.entry_object.len() > MAX_PROJECTION_ENTRY_BYTES {
            return Err(StorageError::LimitExceeded);
        }
        let mut encoder = begin(self.entry_object.len())?;
        encoder.put_fixed(&self.entry_object_id)?;
        encoder.put_vector_u32(&self.entry_object)?;
        federation_body(
            TableId::EdgeProjection,
            PROJECTION_ENTRY_KIND,
            &encoder.finish(),
        )
    }

    /// Reads the body of the row.
    pub fn decode(body: &[u8]) -> Result<Self, StorageError> {
        let mut decoder = open(TableId::EdgeProjection, PROJECTION_ENTRY_KIND, body)?;
        let record = Self {
            entry_object_id: decoder.array::<HASH_BYTES>()?,
            entry_object: take_object(&mut decoder, MAX_PROJECTION_ENTRY_BYTES)?,
        };
        decoder.finish()?;
        Ok(record)
    }
}

/// Whether the edge uses a copy.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProjectionGenerationState {
    /// Not yet: it is not complete or not checked.
    Pending,
    /// It does.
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

/// The row of `edge_projection` about a whole copy.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProjectionMarkerRecord {
    /// Whether the edge uses it.
    pub state: ProjectionGenerationState,
    /// The state generation of the coordinator at which it was made.
    pub state_generation: u64,
    /// How many entries it had then.
    pub entry_count: u64,
    /// The bytes of these entries.
    pub entry_bytes: u64,
    /// The digest of these entries.
    pub digest: [u8; HASH_BYTES],
    /// The token under which it was sent.
    pub snapshot_token: Option<[u8; HASH_BYTES]>,
    /// The recovery epoch of the coordinator.
    pub recovery_epoch: [u8; ID_BYTES],
}

impl ProjectionMarkerRecord {
    /// Writes the body of the row.
    pub fn encode(&self) -> Result<Vec<u8>, StorageError> {
        let mut encoder = begin(192)?;
        encoder.put_u16(self.state.wire_value())?;
        encoder.put_u64(self.state_generation)?;
        encoder.put_u64(self.entry_count)?;
        encoder.put_u64(self.entry_bytes)?;
        encoder.put_fixed(&self.digest)?;
        put_optional_fixed(&mut encoder, self.snapshot_token.as_ref().map(|t| &t[..]))?;
        encoder.put_fixed(&self.recovery_epoch)?;
        federation_body(
            TableId::EdgeProjection,
            PROJECTION_MARKER_KIND,
            &encoder.finish(),
        )
    }

    /// Reads the body of the row.
    pub fn decode(body: &[u8]) -> Result<Self, StorageError> {
        let mut decoder = open(TableId::EdgeProjection, PROJECTION_MARKER_KIND, body)?;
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

/// The key of a row of `federation_peer`: the ID of the other relay.
pub fn peer_key(peer: ServerId) -> Result<StoredKey, StorageError> {
    StoredKey::new(peer.as_bytes().to_vec())
}

/// The key of a row of `federation_origin`: the edge, its incarnation, the ID of the connection.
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

/// What an [`origin_key`] says.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OriginKeyParts {
    /// The edge.
    pub peer: ServerId,
    /// Its incarnation.
    pub incarnation: ServerIncarnation,
    /// The ID of the connection.
    pub origin_id: [u8; ID_BYTES],
}

/// Takes an [`origin_key`] apart.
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

/// The key of a row of `request_result`: the replay key of the request.
pub fn request_result_key(replay_key: [u8; REPLAY_KEY_BYTES]) -> Result<StoredKey, StorageError> {
    StoredKey::new(replay_key.to_vec())
}

/// The key of a row of `edge_outbox`: the edge, the number of its copy, the number of the event.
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

/// What an [`outbox_key`] says.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OutboxKeyParts {
    /// The edge.
    pub target: ServerId,
    /// The number of its copy.
    pub projection_generation: u64,
    /// The number of the event.
    pub delivery_sequence: u64,
}

/// Takes an [`outbox_key`] apart.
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

/// The key of a row of `edge_projection`: the edge, the number of the copy, the kind of the entry,
/// and what the entry is about.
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

/// The key of the row about the whole copy. It comes before the keys of all entries.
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

/// What the key of a row of `edge_projection` says.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProjectionKeyParts {
    /// The edge.
    pub target: ServerId,
    /// The number of the copy.
    pub projection_generation: u64,
    /// The kind of the entry, or zero for the row about the whole copy.
    pub kind: u16,
    /// What the entry is about. Empty for the row about the whole copy.
    pub primary: Vec<u8>,
}

/// Takes the key of a row of `edge_projection` apart.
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

fn slice_array<const N: usize>(bytes: &[u8], offset: usize) -> Result<[u8; N], StorageError> {
    let end = offset.checked_add(N).ok_or(StorageError::Overflow)?;
    bytes
        .get(offset..end)
        .and_then(|slice| slice.try_into().ok())
        .ok_or(StorageError::InvalidEncoding)
}

/// Begins a body. An object of `object_bytes` and the other fields will fit into it.
fn begin(object_bytes: usize) -> Result<Encoder, StorageError> {
    let bytes = object_bytes.saturating_add(128);
    let mut encoder = Encoder::with_capacity(bytes, MAX_STORAGE_PLAINTEXT_BYTES)?;
    encoder.put_u16(FEDERATION_ROW_VERSION)?;
    Ok(encoder)
}

fn open(table: TableId, kind: u16, body: &[u8]) -> Result<Decoder<'_>, StorageError> {
    let mut decoder = Decoder::new(federation_object(table, kind, body)?);
    if decoder.u16()? != FEDERATION_ROW_VERSION {
        return Err(StorageError::UnsupportedVersion);
    }
    Ok(decoder)
}

/// Every object has at least one byte.
fn take_object(decoder: &mut Decoder<'_>, longest: usize) -> Result<Vec<u8>, StorageError> {
    let object = decoder.vector_u32(longest)?;
    if object.is_empty() {
        return Err(StorageError::InvalidEncoding);
    }
    Ok(object.to_vec())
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
