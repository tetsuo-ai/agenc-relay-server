#![forbid(unsafe_code)]

//! Validated shared types and the protocol registries.
//!
//! Constructors validate hostile input before allocation. Domain-separated
//! identifiers, units, names, and masks do not provide implicit cross-domain
//! conversions.

mod admin;
mod bounded;
mod device;
mod errors;
mod identifiers;
mod login;
mod masks;
mod names;
mod quantities;
mod registries;

pub use admin::{AdminPermission, AdminPermissionSet};
pub use bounded::{BoundedUtf8, ControlPolicy};
pub use device::{AccountDevice, DeviceList, MAX_DEVICES_PER_ACCOUNT};
pub use errors::{ClockError, EntropyError, ValidationError};
pub use identifiers::{
    AccountId, AccountRandomId, ChannelInstanceId, DatabaseId, DeviceId, EntryId, EventId,
    InviteId, MessageId, NetworkId, OpaqueCredentialId, OperatorId, OriginId, RecoveryEpoch,
    RequestId, ServerId, ServerIncarnation, SessionId, TransactionId, UserId,
};
pub use masks::{CompiledGlob, MAX_GLOB_BYTES, MAX_TYPED_MASK_BYTES, MaskSubject, TypedMask};
pub use names::{
    AccountLabel, ChannelName, DisplayName, MAX_CHANNEL_NAME_BYTES, MAX_DISPLAY_NAME_BYTES,
    MAX_PRECIS_INPUT_BYTES, Nickname, NormalizedLogin, PublicCloak, ServerName, validate_dns_name,
};
pub use quantities::{
    EntropySource, Generation, MonotonicClock, MonotonicTick, Revision, UtcMillisecond, UtcSecond,
    WallClock,
};
pub use registries::*;
