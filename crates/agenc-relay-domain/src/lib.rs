#![forbid(unsafe_code)]

//! Pure protocol state, authorization, plans, projections, and events.
//!
//! This crate owns no sockets, executors, storage handles, clocks, or random
//! generators. Callers provide validated commands and explicit external
//! values, then apply the resulting revision-bound plans.

mod command;
mod decision;
mod error;
pub mod federation;
mod history;
mod model;
mod modes;
mod persist;
mod presence;
mod projection;

pub use command::{
    AccountCommand, CanonicalCommand, CanonicalCommandView, ChannelCommand, ChannelTarget,
    CommandEnvelope, DepartureReason, DomainCommandKind, InformationQuery, MaskList,
    MessageCommand, MessageKind, MessageTarget, MessageText, ModeChange, ModeCommand,
    ModeOperation, PresenceCommand, UserQuery, VisibilityMode, WhoTarget,
};
pub use decision::{
    ApplyReceipt, AuthorizationFailure, AuthorizedCommand, DomainEvent, EntropyPurpose,
    ExternalInputRequest, ExternalInputs, FailedTarget, MessageBatch, MessageRoute, MutationPlan,
    PlanDecision, QueryPlan, RateBucket, RateCharge, RecipientSet, RejectedPlan,
    ResolvedMessageTarget, TargetFailure, is_expensive_query,
};
pub use error::DomainError;
pub use history::{
    HistoryError, HistoryPosition, HistoryQuery, HistoryReference, HistorySelection,
    HistorySelector, HistoryTimestamp, MAX_HISTORY_RESULTS, select_history, select_history_iter,
};
pub use model::{
    AccountLabelValue, AccountState, AwayText, ChannelKeyVerifier, ChannelModes, ChannelNameValue,
    ChannelState, ChannelTopic, DirectMessagePolicy, DisplayNameValue, DomainState,
    GuestDirectMessagePolicy, HistoryPolicy, ListEntry, MAX_CHANNELS, MAX_CHANNELS_PER_SESSION,
    MAX_CONTACTS_PER_ACCOUNT, MAX_INVITES_PER_CHANNEL, MAX_MASK_ENTRIES_PER_LIST,
    MAX_MEMBERS_PER_CHANNEL, MAX_MONITORED_NICKNAMES, MAX_RESERVED_NICKNAMES,
    MAX_ROLE_GRANTS_PER_CHANNEL, MAX_SESSIONS_PER_ACCOUNT, Membership, NicknameValue,
    OperationalLimitValues, OperationalLimits, OperationalUsage, PersistencePolicy, PresencePolicy,
    Principal, Role, SessionSeed, SessionState, TopicText, Visibility,
};
pub use persist::{
    DurableAccount, DurableChannel, DurableInvite, DurableListEntry, DurableMembership,
    DurableSession, DurableTopic, DurableWrite,
};
pub use presence::PresenceChange;
pub use projection::{
    ChannelListProjection, ChannelListScan, ChannelProjection, LIST_RECORDS_PER_QUERY_TOKEN,
    MAX_LIST_SCAN_RECORDS, MemberProjection, PresenceProjection, ProjectionDecision,
    SessionProjection,
};
