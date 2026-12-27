#![forbid(unsafe_code)]

//! The rules of plain chat: who may do what, what it changes, and who hears of it.
//!
//! Nothing here talks to a network, a disk or a clock, and nothing here is random. A command
//! becomes a plan for the present state. Whoever uses the crate stores what the plan writes, and
//! applies it.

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
    ApplyReceipt, AuthorizedCommand, DomainEvent, EntropyPurpose, ExternalInputRequest,
    ExternalInputs, FailedTarget, MessageBatch, MessageRoute, MutationPlan, PlanDecision,
    QueryPlan, RateBucket, RateCharge, RecipientSet, RejectedPlan, ResolvedMessageTarget,
    TargetFailure, is_expensive_query,
};
pub use error::DomainError;
pub use history::{
    HistoryError, HistoryPosition, HistoryQuery, HistoryReference, HistorySelection,
    HistorySelector, MAX_HISTORY_RESULTS, select_history,
};
pub use model::{
    AccountState, AwayText, ChannelKeyVerifier, ChannelModes, ChannelState, ChannelTopic,
    DirectMessagePolicy, DomainState, GuestDirectMessagePolicy, HistoryPolicy, ListEntry,
    MAX_CHANNELS, MAX_CHANNELS_PER_SESSION, MAX_CONTACTS_PER_ACCOUNT, MAX_INVITES_PER_CHANNEL,
    MAX_MASK_ENTRIES_PER_LIST, MAX_MEMBERS_PER_CHANNEL, MAX_MONITORED_NICKNAMES,
    MAX_RESERVED_NICKNAMES, MAX_ROLE_GRANTS_PER_CHANNEL, MAX_SESSIONS_PER_ACCOUNT, Membership,
    OperationalLimitValues, OperationalLimits, PersistencePolicy, PresencePolicy, Principal, Role,
    SessionSeed, SessionState, TopicText, Visibility,
};
pub use persist::{
    DurableAccount, DurableChannel, DurableInvite, DurableListEntry, DurableMembership,
    DurableSession, DurableTopic, DurableWrite,
};
pub use presence::PresenceChange;
pub use projection::{ChannelListProjection, SessionProjection};
