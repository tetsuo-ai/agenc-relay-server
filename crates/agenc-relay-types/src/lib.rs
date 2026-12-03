#![forbid(unsafe_code)]

//! Validated shared types and frozen protocol registries.
//!
//! Constructors validate hostile input before allocation. Domain-separated
//! identifiers, units, names, and masks do not provide implicit cross-domain
//! conversions.

mod admin;
mod bounded;
mod errors;
mod identifiers;
mod initial_root;
mod masks;
mod names;
mod quantities;
mod registries;

pub use admin::{AdminPermission, AdminPermissionSet};
pub use bounded::{BoundedBytes, BoundedUtf8, ControlPolicy};
pub use errors::{ClockError, EntropyError, SafeContext, ValidationError};
pub use identifiers::{
    AccountDeletionToken, AccountId, AccountRandomId, AuthGrantId, ChannelInstanceId, ConnectionId,
    DatabaseId, EntryId, EventId, InviteId, MessageId, NetworkId, OpaqueCredentialId, OperatorId,
    OriginId, RecoveryEpoch, RequestId, ServerId, ServerIncarnation, SessionId, TransactionId,
    UserId,
};
pub use initial_root::{
    BOUND_RESERVATION_CAPABILITY, BOUND_RESERVATION_PROFILE_SHA256,
    BOUND_RESERVATION_PROFILE_TOKEN, INITIAL_ROOT_CAPABILITY, INITIAL_ROOT_PROFILE_SHA256,
    INITIAL_ROOT_PROFILE_TOKEN, TERMINAL_ROOT_CAPABILITY, TERMINAL_ROOT_PROFILE_SHA256,
    TERMINAL_ROOT_PROFILE_TOKEN,
};
pub use masks::{CompiledGlob, MAX_GLOB_BYTES, MAX_TYPED_MASK_BYTES, MaskSubject, TypedMask};
pub use names::{
    AccountLabel, ChannelName, DisplayName, MAX_DISPLAY_NAME_BYTES, MAX_PRECIS_INPUT_BYTES,
    Nickname, NormalizedLogin, PublicCloak, ServerName,
};
pub use quantities::{
    ByteCount, DurationMilliseconds, EntropySource, Generation, MonotonicClock, MonotonicTick,
    ObjectCount, QueueDemand, Quota, Revision, SequenceNumber, UnixMilliseconds, UtcSecond,
    WallClock,
};
pub use registries::*;
