//! The objects that lines carry, with types for their fields.
//!
//! A [`SchemaObject`] has the fields of its structure by their names. Here are the types for what
//! both ends of a link read from requests, results, events, connections of clients and the entries
//! of a copy, and the hashes over objects.

use agenc_relay_types::{
    AccountId, EventId, FHELLO_BYTES, FederationEventKind, FederationOpcode,
    FederationProjectionKind, FederationResultKind, FederationRole, NetworkId, OriginId,
    PROFILE_VERSION, RecoveryEpoch, RegistryValueError, RequestId, SNAPSHOT_ENTRIES, ServerId,
    ServerIncarnation, SessionId, UserId,
};
use sha2::{Digest as _, Sha256};

use crate::codec::{
    CanonicalBytes, CanonicalEncode as _, CodecError, DecodeBudget, SchemaObject, WireValue, opaque,
};
use crate::text::FederationHash32;

/// Stands before an object when its ID is calculated.
pub const FEDERATION_OBJECT_HASH_LABEL: &[u8] = b"agenc-chat federation object v1";
/// Stands before a copy when its digest is calculated.
pub const FEDERATION_SNAPSHOT_HASH_LABEL: &[u8] = b"agenc-chat federation snapshot v1";
/// The label for the TLS exporter (RFC 8446, section 7.5) that binds a hello to its connection.
pub const FEDERATION_EXPORTER_LABEL: &[u8] = b"EXPORTER-agenc-chat-federation-v1";
/// How long the context for the TLS exporter is.
pub const FEDERATION_EXPORTER_CONTEXT_BYTES: usize = 64;
/// Length of the public key in a hello.
pub const HELLO_SIGNING_KEY_BYTES: usize = 1_984;
/// Length of the signature in a hello.
pub const HELLO_SIGNATURE_BYTES: usize = 3_373;

const HELLO_TBS_SCHEMA: &str = "FederationHelloTBS";
const HELLO_SCHEMA: &str = "FederationHello";
const REQUEST_SCHEMA: &str = "FederationRequest";
const RESULT_SCHEMA: &str = "FederationResult";
const EVENT_SCHEMA: &str = "FederationEvent";
const ORIGIN_SCHEMA: &str = "FederationOrigin";
const PROJECTION_ENTRY_SCHEMA: &str = "FederationProjectionEntry";
const PROJECTION_VALUE_SCHEMA: &str = "FederationProjectionValue";
const REPLY_SCHEMA: &str = "FederationReply";
const SNAPSHOT_ENTRY_COUNT_PREFIX_BYTES: usize = 3;

/// The ID of an encoded object.
#[must_use]
pub fn federation_object_id(encoded: &[u8]) -> FederationHash32 {
    let mut hasher = Sha256::new();
    hasher.update(FEDERATION_OBJECT_HASH_LABEL);
    hasher.update(encoded);
    FederationHash32::from_bytes(hasher.finalize().into())
}

/// The context for the TLS exporter: the network and both relays, the smaller ID first, so that both
/// ends calculate the same.
#[must_use]
pub fn exporter_context(
    network_id: &NetworkId,
    first: &ServerId,
    second: &ServerId,
) -> [u8; FEDERATION_EXPORTER_CONTEXT_BYTES] {
    let (low, high) = if first.as_bytes() <= second.as_bytes() {
        (first, second)
    } else {
        (second, first)
    };
    let mut context = [0_u8; FEDERATION_EXPORTER_CONTEXT_BYTES];
    let (network, servers) = context.split_at_mut(32);
    network.copy_from_slice(network_id.as_bytes());
    let (first_slot, second_slot) = servers.split_at_mut(16);
    first_slot.copy_from_slice(low.as_bytes());
    second_slot.copy_from_slice(high.as_bytes());
    context
}

/// The digest of a copy, from the IDs of its entries in their order.
pub fn snapshot_digest(
    recovery_epoch: &RecoveryEpoch,
    projection_generation: u64,
    state_generation: u64,
    ordered_entry_object_ids: &[FederationHash32],
) -> Result<FederationHash32, CodecError> {
    let count = u64::try_from(ordered_entry_object_ids.len()).map_err(|_| CodecError::Overflow)?;
    if count > SNAPSHOT_ENTRIES {
        return Err(CodecError::LengthAboveMaximum);
    }
    let count_bytes = count.to_be_bytes();
    let count_prefix = count_bytes
        .get(count_bytes.len() - SNAPSHOT_ENTRY_COUNT_PREFIX_BYTES..)
        .ok_or(CodecError::Overflow)?;
    let mut hasher = Sha256::new();
    hasher.update(FEDERATION_SNAPSHOT_HASH_LABEL);
    hasher.update(recovery_epoch.as_bytes());
    hasher.update(projection_generation.to_be_bytes());
    hasher.update(state_generation.to_be_bytes());
    hasher.update(count_prefix);
    for object_id in ordered_entry_object_ids {
        hasher.update(object_id.as_bytes());
    }
    Ok(FederationHash32::from_bytes(hasher.finalize().into()))
}

/// What a relay signs in its hello.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HelloTbs {
    /// The network of the sender.
    pub network_id: NetworkId,
    /// The sender.
    pub sender_server_id: ServerId,
    /// The relay that the hello is meant for.
    pub expected_peer_server_id: ServerId,
    /// The identity of the database of the sender.
    pub server_incarnation: ServerIncarnation,
    /// The identity of the unbroken history of the sender.
    pub recovery_epoch: RecoveryEpoch,
    /// The role of the sender.
    pub role: FederationRole,
    /// Random and new for each connection. The `FREADY` of the receiver repeats it.
    pub hello_nonce: [u8; 32],
    /// The hash of the registry that the sender was built with.
    pub profile_hash: [u8; 32],
    /// What the TLS exporter gives for this connection.
    pub tls_exporter: [u8; 32],
}

impl HelloTbs {
    /// The object with these fields.
    pub fn to_object(&self) -> Result<SchemaObject, CodecError> {
        SchemaObject::new(
            HELLO_TBS_SCHEMA,
            vec![
                WireValue::Unsigned(PROFILE_VERSION),
                opaque(self.network_id.as_bytes())?,
                opaque(self.sender_server_id.as_bytes())?,
                opaque(self.expected_peer_server_id.as_bytes())?,
                opaque(self.server_incarnation.as_bytes())?,
                opaque(self.recovery_epoch.as_bytes())?,
                WireValue::Unsigned(u64::from(self.role.wire_value())),
                opaque(&self.hello_nonce)?,
                opaque(&self.profile_hash)?,
                opaque(&self.tls_exporter)?,
            ],
        )
    }

    /// The fields of the object.
    pub fn from_object(object: &SchemaObject) -> Result<Self, CodecError> {
        expect_schema(object, HELLO_TBS_SCHEMA)?;
        Ok(Self {
            network_id: NetworkId::from_bytes(fixed(object, "network_id")?),
            sender_server_id: ServerId::from_bytes(fixed(object, "sender_server_id")?),
            expected_peer_server_id: ServerId::from_bytes(fixed(
                object,
                "expected_peer_server_id",
            )?),
            server_incarnation: ServerIncarnation::from_bytes(fixed(object, "server_incarnation")?),
            recovery_epoch: RecoveryEpoch::from_bytes(fixed(object, "recovery_epoch")?),
            role: FederationRole::from_wire(unsigned_u16(object, "role")?)
                .map_err(registry_error)?,
            hello_nonce: fixed(object, "hello_nonce")?,
            profile_hash: fixed(object, "profile_hash")?,
            tls_exporter: fixed(object, "tls_exporter")?,
        })
    }

    /// The bytes that the sender signs.
    pub fn encode(&self) -> Result<CanonicalBytes, CodecError> {
        self.to_object()?.encode_canonical()
    }
}

/// The hello of a relay. It brings the key that signed it, because a peer is configured with the
/// fingerprint of this key only.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FederationHello {
    /// The signed fields.
    pub tbs: HelloTbs,
    /// The sender's public signing key.
    pub signing_key: Box<[u8; HELLO_SIGNING_KEY_BYTES]>,
    /// The signature of [`HelloTbs::encode`].
    pub signature: Box<[u8; HELLO_SIGNATURE_BYTES]>,
}

impl FederationHello {
    /// The object with these fields.
    pub fn to_object(&self) -> Result<SchemaObject, CodecError> {
        SchemaObject::new(
            HELLO_SCHEMA,
            vec![
                WireValue::Structure(self.tbs.to_object()?),
                opaque(&*self.signing_key)?,
                opaque(&*self.signature)?,
            ],
        )
    }

    /// The fields of the object.
    pub fn from_object(object: &SchemaObject) -> Result<Self, CodecError> {
        expect_schema(object, HELLO_SCHEMA)?;
        Ok(Self {
            tbs: HelloTbs::from_object(structure(object, "tbs")?)?,
            signing_key: Box::new(fixed(object, "signing_key")?),
            signature: Box::new(fixed(object, "signature")?),
        })
    }

    /// Encodes the hello, which always has the same length.
    pub fn encode(&self) -> Result<CanonicalBytes, CodecError> {
        let bytes = self.to_object()?.encode_canonical()?;
        if u64::try_from(bytes.as_slice().len()).map_err(|_| CodecError::Overflow)? != FHELLO_BYTES
        {
            return Err(CodecError::Overflow);
        }
        Ok(bytes)
    }

    /// Decodes a hello.
    pub fn decode(encoded: &[u8]) -> Result<Self, CodecError> {
        if u64::try_from(encoded.len()).map_err(|_| CodecError::Overflow)? != FHELLO_BYTES {
            return Err(CodecError::LengthAboveMaximum);
        }
        let mut budget = DecodeBudget::new(encoded.len(), 64);
        let object = SchemaObject::decode_exact(HELLO_SCHEMA, encoded, &mut budget)?;
        Self::from_object(&object)
    }
}

/// Names an operation of a connection of a client. The coordinator carries out each only once and
/// gives the same result again.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct ReplayKey {
    /// The edge of the client.
    pub home_server_id: ServerId,
    /// The identity of the database of this edge.
    pub server_incarnation: ServerIncarnation,
    /// The connection of the client.
    pub origin_id: OriginId,
    /// 0 before the client has a session, 1 with it.
    pub origin_generation: u64,
    /// Counts the operations of the generation from 0.
    pub operation_sequence: u64,
}

impl ReplayKey {
    /// The length of [`Self::to_bytes`].
    pub const BYTES: usize = 64;

    /// All fields in their order. The keys sort like these bytes.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; Self::BYTES] {
        let mut bytes = [0_u8; Self::BYTES];
        let (home, rest) = bytes.split_at_mut(16);
        home.copy_from_slice(self.home_server_id.as_bytes());
        let (incarnation, rest) = rest.split_at_mut(16);
        incarnation.copy_from_slice(self.server_incarnation.as_bytes());
        let (origin, rest) = rest.split_at_mut(16);
        origin.copy_from_slice(self.origin_id.as_bytes());
        let (generation, sequence) = rest.split_at_mut(8);
        generation.copy_from_slice(&self.origin_generation.to_be_bytes());
        sequence.copy_from_slice(&self.operation_sequence.to_be_bytes());
        bytes
    }

    /// Reads [`Self::to_bytes`].
    #[must_use]
    pub fn from_bytes(bytes: [u8; Self::BYTES]) -> Self {
        let mut rest = bytes.into_iter();
        Self {
            home_server_id: ServerId::from_bytes(take(&mut rest)),
            server_incarnation: ServerIncarnation::from_bytes(take(&mut rest)),
            origin_id: OriginId::from_bytes(take(&mut rest)),
            origin_generation: u64::from_be_bytes(take(&mut rest)),
            operation_sequence: u64::from_be_bytes(take(&mut rest)),
        }
    }
}

/// The next field of the key.
fn take<const N: usize>(bytes: &mut impl Iterator<Item = u8>) -> [u8; N] {
    std::array::from_fn(|_| bytes.next().unwrap_or_default())
}

/// A `FederationRequest` without its operation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RequestHeader {
    /// The network of both relays.
    pub network_id: NetworkId,
    /// Which operation this is.
    pub replay_key: ReplayKey,
    /// The lowest number of an operation of this generation whose result the edge still needs, at
    /// most that of this request. The coordinator deletes the results of all earlier operations of
    /// the connection.
    pub first_unanswered: u64,
    /// A random name that the edge has chosen.
    pub request_id: RequestId,
    /// The kind of the operation.
    pub opcode: FederationOpcode,
}

impl RequestHeader {
    /// Reads the fields of the object.
    pub fn from_object(object: &SchemaObject) -> Result<Self, CodecError> {
        expect_schema(object, REQUEST_SCHEMA)?;
        Ok(Self {
            network_id: NetworkId::from_bytes(fixed(object, "network_id")?),
            replay_key: replay_key(object)?,
            first_unanswered: unsigned(object, "first_unanswered")?,
            request_id: RequestId::from_bytes(fixed(object, "request_id")?),
            opcode: FederationOpcode::from_wire(unsigned_u16(object, "opcode")?)
                .map_err(registry_error)?,
        })
    }

    /// The request with this operation.
    pub fn build(&self, operation: &SchemaObject) -> Result<SchemaObject, CodecError> {
        expect_schema(operation, operation_schema_name(self.opcode))?;
        let encoded = operation.encode_canonical()?;
        SchemaObject::new(
            REQUEST_SCHEMA,
            vec![
                WireValue::Unsigned(PROFILE_VERSION),
                opaque(self.network_id.as_bytes())?,
                opaque(self.replay_key.home_server_id.as_bytes())?,
                opaque(self.replay_key.server_incarnation.as_bytes())?,
                opaque(self.replay_key.origin_id.as_bytes())?,
                WireValue::Unsigned(self.replay_key.origin_generation),
                WireValue::Unsigned(self.replay_key.operation_sequence),
                WireValue::Unsigned(self.first_unanswered),
                opaque(self.request_id.as_bytes())?,
                WireValue::Unsigned(u64::from(self.opcode.wire_value())),
                opaque(encoded.as_slice())?,
            ],
        )
    }
}

/// The operation in a request.
pub fn decode_request_operation(
    request: &SchemaObject,
    budget: &mut DecodeBudget,
) -> Result<SchemaObject, CodecError> {
    let header = RequestHeader::from_object(request)?;
    let encoded = opaque_field(request, "operation")?;
    SchemaObject::decode_exact(operation_schema_name(header.opcode), encoded, budget)
}

/// A `FederationResult` without the result itself and its replies.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ResultHeader {
    /// The network of both relays.
    pub network_id: NetworkId,
    /// Which operation this is about.
    pub replay_key: ReplayKey,
    /// The random name that the edge has chosen for the request.
    pub request_id: RequestId,
    /// The object ID of the request.
    pub request_object_id: FederationHash32,
    /// The kind of the result.
    pub result_kind: FederationResultKind,
}

impl ResultHeader {
    /// Reads the fields of the object.
    pub fn from_object(object: &SchemaObject) -> Result<Self, CodecError> {
        expect_schema(object, RESULT_SCHEMA)?;
        Ok(Self {
            network_id: NetworkId::from_bytes(fixed(object, "network_id")?),
            replay_key: replay_key(object)?,
            request_id: RequestId::from_bytes(fixed(object, "request_id")?),
            request_object_id: FederationHash32::from_bytes(fixed(object, "request_object_id")?),
            result_kind: FederationResultKind::from_wire(unsigned_u16(object, "result_kind")?)
                .map_err(registry_error)?,
        })
    }

    /// The result with this content and these replies.
    pub fn build(
        &self,
        result: &SchemaObject,
        replies: Vec<SchemaObject>,
    ) -> Result<SchemaObject, CodecError> {
        expect_schema(result, result_schema_name(self.result_kind))?;
        for reply in &replies {
            expect_schema(reply, REPLY_SCHEMA)?;
        }
        let encoded = result.encode_canonical()?;
        SchemaObject::new(
            RESULT_SCHEMA,
            vec![
                WireValue::Unsigned(PROFILE_VERSION),
                opaque(self.network_id.as_bytes())?,
                opaque(self.replay_key.home_server_id.as_bytes())?,
                opaque(self.replay_key.server_incarnation.as_bytes())?,
                opaque(self.replay_key.origin_id.as_bytes())?,
                WireValue::Unsigned(self.replay_key.origin_generation),
                WireValue::Unsigned(self.replay_key.operation_sequence),
                opaque(self.request_id.as_bytes())?,
                opaque(self.request_object_id.as_bytes())?,
                WireValue::Unsigned(u64::from(self.result_kind.wire_value())),
                opaque(encoded.as_slice())?,
                WireValue::Vector(replies),
            ],
        )
    }
}

/// The content of a result.
pub fn decode_result_arm(
    result: &SchemaObject,
    budget: &mut DecodeBudget,
) -> Result<SchemaObject, CodecError> {
    let header = ResultHeader::from_object(result)?;
    let encoded = opaque_field(result, "result")?;
    SchemaObject::decode_exact(result_schema_name(header.result_kind), encoded, budget)
}

/// A `FederationEvent` without the event itself.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EventHeader {
    /// The network of both relays.
    pub network_id: NetworkId,
    /// The edge that the event is for.
    pub target_server_id: ServerId,
    /// The generation of the copy that the event changes.
    pub projection_generation: u64,
    /// The state generation of the coordinator for the change.
    pub coordinator_state_generation: u64,
    /// Counts the events for this copy from 0, without a gap.
    pub delivery_sequence: u64,
    /// A random name, another one for each edge.
    pub event_id: EventId,
    /// The kind of the event.
    pub event_kind: FederationEventKind,
}

impl EventHeader {
    /// Reads the fields of the object.
    pub fn from_object(object: &SchemaObject) -> Result<Self, CodecError> {
        expect_schema(object, EVENT_SCHEMA)?;
        Ok(Self {
            network_id: NetworkId::from_bytes(fixed(object, "network_id")?),
            target_server_id: ServerId::from_bytes(fixed(object, "target_server_id")?),
            projection_generation: unsigned(object, "projection_generation")?,
            coordinator_state_generation: unsigned(object, "coordinator_state_generation")?,
            delivery_sequence: unsigned(object, "delivery_sequence")?,
            event_id: EventId::from_bytes(fixed(object, "event_id")?),
            event_kind: FederationEventKind::from_wire(unsigned_u16(object, "event_kind")?)
                .map_err(registry_error)?,
        })
    }

    /// The object with this event.
    pub fn build(&self, event: &SchemaObject) -> Result<SchemaObject, CodecError> {
        expect_schema(event, event_schema_name(self.event_kind))?;
        let encoded = event.encode_canonical()?;
        SchemaObject::new(
            EVENT_SCHEMA,
            vec![
                WireValue::Unsigned(PROFILE_VERSION),
                opaque(self.network_id.as_bytes())?,
                opaque(self.target_server_id.as_bytes())?,
                WireValue::Unsigned(self.projection_generation),
                WireValue::Unsigned(self.coordinator_state_generation),
                WireValue::Unsigned(self.delivery_sequence),
                opaque(self.event_id.as_bytes())?,
                WireValue::Unsigned(u64::from(self.event_kind.wire_value())),
                opaque(encoded.as_slice())?,
            ],
        )
    }
}

/// The event itself.
pub fn decode_event_arm(
    event: &SchemaObject,
    budget: &mut DecodeBudget,
) -> Result<SchemaObject, CodecError> {
    let header = EventHeader::from_object(event)?;
    let encoded = opaque_field(event, "event")?;
    SchemaObject::decode_exact(event_schema_name(header.event_kind), encoded, budget)
}

/// The session of a connection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OriginSession {
    /// The session, as only relays know it.
    pub session_id: SessionId,
    /// The session, as other clients know it.
    pub user_id: UserId,
}

/// The account of a connection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OriginAccount {
    /// The account.
    pub account_id: AccountId,
    /// Goes up when the account gets a new password. All its sessions end then.
    pub account_session_generation: u64,
}

/// A `FederationOrigin`: a connection of a client to an edge.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OriginRecord {
    /// The network of both relays.
    pub network_id: NetworkId,
    /// The edge of the client.
    pub home_server_id: ServerId,
    /// The identity of the database of this edge.
    pub server_incarnation: ServerIncarnation,
    /// The connection.
    pub origin_id: OriginId,
    /// 0 without a session, 1 with it.
    pub generation: u64,
    /// The session of the client, if it has registered.
    pub session: Option<OriginSession>,
    /// The account of the client, if it has logged in.
    pub account: Option<OriginAccount>,
}

impl OriginRecord {
    /// The fields of the object.
    pub fn from_object(object: &SchemaObject) -> Result<Self, CodecError> {
        expect_schema(object, ORIGIN_SCHEMA)?;
        let session = match (
            optional_fixed::<16>(object, "session_id")?,
            optional_fixed::<16>(object, "user_id")?,
        ) {
            (None, None) => None,
            (Some(session_id), Some(user_id)) => Some(OriginSession {
                session_id: SessionId::from_bytes(session_id),
                user_id: UserId::from_bytes(user_id),
            }),
            _ => return Err(CodecError::CrossReference),
        };
        let account = match opaque_field(object, "account_id")? {
            [] => None,
            bytes => Some(OriginAccount {
                account_id: AccountId::parse_wire_bytes(bytes)
                    .map_err(|_| CodecError::CrossReference)?,
                account_session_generation: unsigned(object, "account_session_generation")?,
            }),
        };
        Ok(Self {
            network_id: NetworkId::from_bytes(fixed(object, "network_id")?),
            home_server_id: ServerId::from_bytes(fixed(object, "home_server_id")?),
            server_incarnation: ServerIncarnation::from_bytes(fixed(object, "server_incarnation")?),
            origin_id: OriginId::from_bytes(fixed(object, "origin_id")?),
            generation: unsigned(object, "generation")?,
            session,
            account,
        })
    }

    /// The object with these fields.
    pub fn to_object(&self) -> Result<SchemaObject, CodecError> {
        let (session_id, user_id) = match &self.session {
            None => (&[][..], &[][..]),
            Some(session) => (
                &session.session_id.as_bytes()[..],
                &session.user_id.as_bytes()[..],
            ),
        };
        let (account_text, account_generation) = match &self.account {
            None => (String::new(), 0),
            Some(account) => (
                account.account_id.to_text(),
                account.account_session_generation,
            ),
        };
        SchemaObject::new(
            ORIGIN_SCHEMA,
            vec![
                WireValue::Unsigned(PROFILE_VERSION),
                opaque(self.network_id.as_bytes())?,
                opaque(self.home_server_id.as_bytes())?,
                opaque(self.server_incarnation.as_bytes())?,
                opaque(self.origin_id.as_bytes())?,
                WireValue::Unsigned(self.generation),
                opaque(session_id)?,
                opaque(user_id)?,
                opaque(account_text.as_bytes())?,
                WireValue::Unsigned(account_generation),
            ],
        )
    }
}

/// A `FederationProjectionEntry` without what it says: one entry of a copy.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProjectionEntryHeader {
    /// The network of both relays.
    pub network_id: NetworkId,
    /// The edge that gets the copy.
    pub target_server_id: ServerId,
    /// The generation of the copy.
    pub projection_generation: u64,
    /// What the entry is about.
    pub projection_kind: FederationProjectionKind,
}

impl ProjectionEntryHeader {
    /// Reads the fields of the object.
    pub fn from_object(object: &SchemaObject) -> Result<Self, CodecError> {
        expect_schema(object, PROJECTION_ENTRY_SCHEMA)?;
        Ok(Self {
            network_id: NetworkId::from_bytes(fixed(object, "network_id")?),
            target_server_id: ServerId::from_bytes(fixed(object, "target_server_id")?),
            projection_generation: unsigned(object, "projection_generation")?,
            projection_kind: projection_kind(structure(object, "projection")?)?,
        })
    }

    /// The entry that says this.
    pub fn build(&self, arm: &SchemaObject) -> Result<SchemaObject, CodecError> {
        expect_schema(arm, projection_schema_name(self.projection_kind))?;
        let encoded = arm.encode_canonical()?;
        let value = SchemaObject::new(
            PROJECTION_VALUE_SCHEMA,
            vec![
                WireValue::Unsigned(u64::from(self.projection_kind.wire_value())),
                opaque(encoded.as_slice())?,
            ],
        )?;
        SchemaObject::new(
            PROJECTION_ENTRY_SCHEMA,
            vec![
                WireValue::Unsigned(PROFILE_VERSION),
                opaque(self.network_id.as_bytes())?,
                opaque(self.target_server_id.as_bytes())?,
                WireValue::Unsigned(self.projection_generation),
                WireValue::Structure(value),
            ],
        )
    }
}

/// What an entry of a copy says.
pub fn decode_projection_arm(
    entry: &SchemaObject,
    budget: &mut DecodeBudget,
) -> Result<SchemaObject, CodecError> {
    expect_schema(entry, PROJECTION_ENTRY_SCHEMA)?;
    decode_projection_value(structure(entry, "projection")?, budget)
}

pub(crate) fn decode_projection_value(
    projection: &SchemaObject,
    budget: &mut DecodeBudget,
) -> Result<SchemaObject, CodecError> {
    let schema_name = projection_schema_name(projection_kind(projection)?);
    SchemaObject::decode_exact(schema_name, opaque_field(projection, "value")?, budget)
}

fn projection_kind(projection: &SchemaObject) -> Result<FederationProjectionKind, CodecError> {
    let kind = unsigned_u16(projection, "projection_kind")?;
    FederationProjectionKind::from_wire(kind).map_err(registry_error)
}

/// The structure of an operation.
#[must_use]
pub const fn operation_schema_name(opcode: FederationOpcode) -> &'static str {
    match opcode {
        FederationOpcode::SessionOpen => "operation.session_open",
        FederationOpcode::SessionClose => "operation.session_close",
        FederationOpcode::Command => "operation.command",
        FederationOpcode::Login => "operation.login",
    }
}

/// The structure of a result.
#[must_use]
pub const fn result_schema_name(kind: FederationResultKind) -> &'static str {
    match kind {
        FederationResultKind::Failed => "result.failed",
        FederationResultKind::SessionRegistered => "result.session_registered",
        FederationResultKind::LoginAnswered => "result.login_answered",
        FederationResultKind::ReplyPage => "result.reply_page",
        FederationResultKind::Answered => "result.answered",
        FederationResultKind::HistoryPage => "result.history_page",
        FederationResultKind::HistoryExpired => "result.history_expired",
    }
}

/// The structure of an event.
#[must_use]
pub const fn event_schema_name(kind: FederationEventKind) -> &'static str {
    match kind {
        FederationEventKind::SessionVisible => "event.session_visible",
        FederationEventKind::SessionHidden => "event.session_hidden",
        FederationEventKind::NicknameChanged => "event.nickname_changed",
        FederationEventKind::ChannelVisible => "event.channel_visible",
        FederationEventKind::ChannelHidden => "event.channel_hidden",
        FederationEventKind::MemberJoined => "event.member_joined",
        FederationEventKind::MemberParted => "event.member_parted",
        FederationEventKind::ChannelModesChanged => "event.channel_modes_changed",
        FederationEventKind::TopicChanged => "event.topic_changed",
        FederationEventKind::Invited => "event.invited",
        FederationEventKind::Kicked => "event.kicked",
        FederationEventKind::AwayChanged => "event.away_changed",
        FederationEventKind::DisplayNameChanged => "event.display_name_changed",
        FederationEventKind::MessageDelivered => "event.message_delivered",
        FederationEventKind::ChannelDestroyed => "event.channel_destroyed",
        FederationEventKind::AccountLabelChanged => "event.account_label_changed",
        FederationEventKind::ChannelPolicyChanged => "event.channel_policy_changed",
        FederationEventKind::AccountStateChanged => "event.account_state_changed",
        FederationEventKind::InviteRemoved => "event.invite_removed",
        FederationEventKind::PresenceChanged => "event.presence_changed",
    }
}

/// The structure of an entry of a copy.
#[must_use]
pub const fn projection_schema_name(kind: FederationProjectionKind) -> &'static str {
    match kind {
        FederationProjectionKind::Session => "FederationSessionProjection",
        FederationProjectionKind::ChannelDetail => "FederationChannelDetail",
        FederationProjectionKind::Membership => "FederationMembership",
        FederationProjectionKind::Invite => "FederationInviteProjection",
        FederationProjectionKind::Account => "FederationAccountProjection",
    }
}

/// Whether an operation can have a result of this kind.
#[must_use]
pub const fn result_kind_permitted(opcode: FederationOpcode, kind: FederationResultKind) -> bool {
    use FederationResultKind::{
        Answered, Failed, HistoryExpired, HistoryPage, LoginAnswered, ReplyPage, SessionRegistered,
    };
    match opcode {
        FederationOpcode::SessionOpen => matches!(kind, Failed | SessionRegistered),
        FederationOpcode::SessionClose => matches!(kind, Failed | Answered),
        FederationOpcode::Command => matches!(
            kind,
            Failed | Answered | ReplyPage | HistoryPage | HistoryExpired
        ),
        FederationOpcode::Login => matches!(kind, Failed | LoginAnswered),
    }
}

fn replay_key(object: &SchemaObject) -> Result<ReplayKey, CodecError> {
    Ok(ReplayKey {
        home_server_id: ServerId::from_bytes(fixed(object, "home_server_id")?),
        server_incarnation: ServerIncarnation::from_bytes(fixed(object, "server_incarnation")?),
        origin_id: OriginId::from_bytes(fixed(object, "origin_id")?),
        origin_generation: unsigned(object, "origin_generation")?,
        operation_sequence: unsigned(object, "operation_sequence")?,
    })
}

pub(crate) fn registry_error(_: RegistryValueError) -> CodecError {
    CodecError::UnknownDiscriminant
}

/// Refuses an object of another structure.
pub fn expect_schema(object: &SchemaObject, name: &str) -> Result<(), CodecError> {
    if object.schema().name == name {
        return Ok(());
    }
    Err(CodecError::SchemaMismatch)
}

/// The field with this name.
pub fn field<'a>(object: &'a SchemaObject, name: &str) -> Result<&'a WireValue, CodecError> {
    object
        .schema()
        .fields
        .iter()
        .zip(object.fields())
        .find_map(|(descriptor, value)| (descriptor.name == name).then_some(value))
        .ok_or(CodecError::SchemaMismatch)
}

/// A field with bytes.
pub fn opaque_field<'a>(object: &'a SchemaObject, name: &str) -> Result<&'a [u8], CodecError> {
    match field(object, name)? {
        WireValue::Opaque(bytes) => Ok(bytes),
        _ => Err(CodecError::TypeMismatch),
    }
}

/// A field with another structure.
pub fn structure<'a>(object: &'a SchemaObject, name: &str) -> Result<&'a SchemaObject, CodecError> {
    match field(object, name)? {
        WireValue::Structure(nested) => Ok(nested),
        _ => Err(CodecError::TypeMismatch),
    }
}

/// A field with a list.
pub fn vector<'a>(object: &'a SchemaObject, name: &str) -> Result<&'a [SchemaObject], CodecError> {
    match field(object, name)? {
        WireValue::Vector(items) => Ok(items),
        _ => Err(CodecError::TypeMismatch),
    }
}

/// A field with a number or a value of an enumeration.
pub fn unsigned(object: &SchemaObject, name: &str) -> Result<u64, CodecError> {
    match field(object, name)? {
        WireValue::Unsigned(value) => Ok(*value),
        _ => Err(CodecError::TypeMismatch),
    }
}

/// A field with a number of 16 bits.
pub fn unsigned_u16(object: &SchemaObject, name: &str) -> Result<u16, CodecError> {
    u16::try_from(unsigned(object, name)?).map_err(|_| CodecError::IntegerOutOfRange)
}

/// A field with a number of 32 bits.
pub fn unsigned_u32(object: &SchemaObject, name: &str) -> Result<u32, CodecError> {
    u32::try_from(unsigned(object, name)?).map_err(|_| CodecError::IntegerOutOfRange)
}

/// A field that always has this many bytes.
pub fn fixed<const LENGTH: usize>(
    object: &SchemaObject,
    name: &str,
) -> Result<[u8; LENGTH], CodecError> {
    opaque_field(object, name)?
        .try_into()
        .map_err(|_| CodecError::CrossReference)
}

/// A field that has this many bytes or is empty.
pub fn optional_fixed<const LENGTH: usize>(
    object: &SchemaObject,
    name: &str,
) -> Result<Option<[u8; LENGTH]>, CodecError> {
    match opaque_field(object, name)? {
        [] => Ok(None),
        bytes => bytes
            .try_into()
            .map(Some)
            .map_err(|_| CodecError::CrossReference),
    }
}

/// A field with a text.
pub fn text<'a>(object: &'a SchemaObject, name: &str) -> Result<&'a str, CodecError> {
    std::str::from_utf8(opaque_field(object, name)?).map_err(|_| CodecError::CrossReference)
}

#[cfg(test)]
#[path = "tests/objects.rs"]
mod tests;
