//! What the relays of a network know of each other: the connections that the edges declare, what
//! each edge may know, the copy that an edge keeps, and the cursors of long answers.
//!
//! Nothing here reads a clock, draws random numbers, stores or sends anything. The runtime does.

pub mod origin;
pub mod projection;
pub mod query_cursor;
pub mod record;
pub mod replica;

pub use origin::{
    EdgeLink, EdgePhase, OperationKey, OriginDeclaration, OriginEntry, OriginError, OriginKey,
    OriginStatus, OriginTable, ReplayDecision, RetainedRequest,
};
pub use projection::{
    CoordinatorProjection, EdgeDelta, EdgeStanding, MAX_EDGE_ENTRIES, MutationContext,
    MutationProjection, channel_detail_from, session_record_from, simple_mode_bits,
};
pub use query_cursor::{
    ContinuationRequest, CursorCollision, CursorCounter, CursorRejection, LiveCursor,
    QueryCursorBinding, QueryCursorTable,
};
pub use record::{
    AccountRecord, ActorView, ChannelDetailRecord, DeliveredMessageRecord, DeliveryTarget,
    InviteRecord, InviteRemovalKind, MembershipRecord, MembershipView, ProjectedEvent,
    ProjectedModeChange, ProjectionKey, ProjectionRecord, SessionEventView, SessionHideKind,
    SessionRecord, SourceView, generic_reason,
};
pub use replica::{ApplyOutcome, EdgeReplica, ReplicaError};
