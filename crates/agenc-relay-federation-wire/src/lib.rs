#![forbid(unsafe_code)]

//! What relays send each other: the lines, the objects in them, and the greeting.
//!
//! The formats are those of `docs/federation-protocol.md`. The registry in
//! `protocol/federation.registry` has the structures, and code is generated from it. This crate
//! knows no connections, no time and no keys. The runtime has those.

mod assembly;
mod codec;
mod frames;
mod hashes;
mod hello;
mod history;
mod objects;
mod schema;
mod semantics;
mod text;

pub use assembly::{
    AssembledObject, AssemblyError, AssemblyProgress, FragmentAssembler, FragmentDescriptorKey,
    split_fragments,
};

pub use codec::{
    CanonicalBytes, CanonicalEncode, CodecError, DecodeBudget, SchemaObject, WireValue,
};
pub use frames::{
    DeliveryCursor, EventDescriptor, FederationFrame, FederationFrameKind, FederationLine,
    FederationLineText, FrameError, OperationDescriptor, OriginDescriptor, SnapshotIdentity,
};
pub use hashes::{BASE_FEDERATION_PROFILE_SHA256, BASE_FEDERATION_PROFILE_TOKEN};
pub use hello::{HelloExpectation, HelloRejection, verify_hello_tuple};
pub use history::HistoryPage;
pub use objects::{
    EventHeader, FEDERATION_EXPORTER_CONTEXT_BYTES, FEDERATION_EXPORTER_LABEL,
    FEDERATION_OBJECT_HASH_LABEL, FEDERATION_SNAPSHOT_HASH_LABEL, FederationHello,
    HELLO_SIGNATURE_BYTES, HELLO_SIGNING_KEY_BYTES, HelloTbs, OriginAccount, OriginRecord,
    OriginSession, ProjectionEntryHeader, ReplayKey, RequestHeader, ResultHeader, decode_event_arm,
    decode_projection_arm, decode_request_operation, decode_result_arm, event_schema_name,
    exporter_context, federation_object_id, operation_schema_name, projection_schema_name,
    result_kind_permitted, result_schema_name, snapshot_digest,
};
/// Reads the fields of an object by their names.
pub mod access {
    pub use crate::codec::opaque;
    pub use crate::objects::{
        expect_schema, field, fixed, opaque_field, optional_fixed, structure, text, unsigned,
        unsigned_u16, unsigned_u32, vector,
    };
}
pub use schema::{
    FieldDescriptor, FieldKind, LengthWidth, SCHEMA_REGISTRY, SchemaDescriptor, schema_by_name,
};
pub use text::{
    FEDERATION_COMMAND_FORMS, FEDERATION_FRAGMENT_TAG_NAME, FederationCommandDescriptor,
    FederationFragment, FederationHash32, FederationTextError, FragmentTagPolicy,
};
