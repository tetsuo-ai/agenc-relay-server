//! The entries of an edge's copy, and the events that change it.
//!
//! They have only what the coordinator may tell an edge: no login names, addresses or keys of
//! channels, nothing that only operators may know, and nothing about an account that has no session
//! at the edge. The runtime writes them as the objects that go over a link.

/// Why an edge loses its copy of an invitation.
pub use agenc_relay_types::FederationInviteRemovalKind as InviteRemovalKind;
pub use agenc_relay_types::FederationSessionHideKind as SessionHideKind;
use agenc_relay_types::{
    AccountId, AccountLabel, ChannelInstanceId, ChannelMode, ChannelName, DisplayName,
    FederationEventKind, FederationProjectionKind, Generation, InviteId, MessageId, ModeDirection,
    Nickname, PublicCloak, Revision, ServerId, SessionId, UserId, UtcSecond,
};

use crate::{
    DomainEvent, HistoryPolicy, MessageKind, PersistencePolicy, PresenceChange, Principal, Role,
    Visibility,
};

/// Why a plan with these events ends sessions. `None` if they end by themselves.
pub(crate) fn session_hide_kind(events: &[DomainEvent]) -> Option<SessionHideKind> {
    events.iter().find_map(|event| match event {
        DomainEvent::AccountDeleted(_) => Some(SessionHideKind::AccountDeleted),
        DomainEvent::AccountCredentialReplaced(_)
        | DomainEvent::AccountRootReplaced(_)
        | DomainEvent::DeviceDropped(_, _) => Some(SessionHideKind::SecurityFenced),
        DomainEvent::SessionOpened(_) => Some(SessionHideKind::SessionReplaced),
        _ => None,
    })
}

/// What others read when a session ends and its client has not said why. It does not tell that an
/// operator did it.
#[must_use]
pub const fn generic_reason(kind: SessionHideKind) -> &'static str {
    match kind {
        SessionHideKind::ClientQuit => "",
        SessionHideKind::TransportLost
        | SessionHideKind::OriginExpired
        | SessionHideKind::OperatorRemoved
        | SessionHideKind::SecurityFenced
        | SessionHideKind::SessionReplaced => "connection closed",
        SessionHideKind::AccountDeleted => "account deleted",
    }
}

/// What others see of a user.
#[derive(Clone, Eq, PartialEq)]
pub struct SourceView {
    /// The user ID.
    pub user_id: UserId,
    /// The nickname.
    pub nickname: Nickname,
    /// The public cloak.
    pub public_cloak: PublicCloak,
    /// The label of the account, if it has one.
    pub account_label: Option<AccountLabel>,
}

/// A session. Only the edge to which its client is connected has it.
#[derive(Clone, Eq, PartialEq)]
pub struct SessionRecord {
    /// The session ID.
    pub session_id: SessionId,
    /// The user ID.
    pub user_id: UserId,
    /// The edge to which the client is connected.
    pub home_server_id: ServerId,
    /// The revision of the last change.
    pub session_revision: Revision,
    /// The account and its session generation, if the client has logged in.
    pub account: Option<(AccountId, Generation)>,
    /// The nickname.
    pub nickname: Nickname,
    /// The display name.
    pub display_name: DisplayName,
    /// The public cloak.
    pub public_cloak: PublicCloak,
    /// The label of the account, if it has one.
    pub account_label: Option<AccountLabel>,
    /// The away text, if the user is away.
    pub away: Option<String>,
}

impl SessionRecord {
    /// What others see of the user.
    #[must_use]
    pub fn source_view(&self) -> SourceView {
        SourceView {
            user_id: self.user_id,
            nickname: self.nickname.clone(),
            public_cloak: self.public_cloak,
            account_label: self.account_label.clone(),
        }
    }
}

/// A channel. The edges of its members and of those who are invited have it.
#[derive(Clone, Eq, PartialEq)]
pub struct ChannelDetailRecord {
    /// The channel ID.
    pub channel_id: ChannelInstanceId,
    /// The name.
    pub name: ChannelName,
    /// The revision of the last change.
    pub channel_revision: Revision,
    /// Who can find it.
    pub visibility: Visibility,
    /// Whether it stays without members.
    pub persistence: PersistencePolicy,
    /// Bits 0 to 5 for the modes `i,m,n,p,s,t`. Bit 2 is always set.
    pub simple_mode_bits: u16,
    /// How long it keeps messages.
    pub history: HistoryPolicy,
}

/// A membership. Only the edge of the member has it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MembershipRecord {
    /// The channel.
    pub channel_id: ChannelInstanceId,
    /// The member.
    pub user_id: UserId,
    /// The role.
    pub role: Role,
    /// The state revision with which the user joined. Another role does not change it.
    pub membership_revision: Revision,
    /// When the user joined.
    pub joined_at: UtcSecond,
}

/// An invitation. Only the edges of the invited person have it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct InviteRecord {
    /// The channel.
    pub channel_id: ChannelInstanceId,
    /// The invitation ID.
    pub invite_id: InviteId,
    /// Who is invited.
    pub target: Principal,
    /// Who has invited.
    pub inviter_user_id: UserId,
    /// The state revision with which it was made.
    pub creation_revision: Revision,
    /// When it ends.
    pub expires_at: UtcSecond,
}

/// An account. The edges with a session of the account have it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AccountRecord {
    /// The account ID.
    pub account_id: AccountId,
    /// The session generation. All open sessions of the account have it.
    pub account_session_generation: Generation,
    /// The revision of the last change.
    pub account_revision: Revision,
}

/// An entry of a copy.
#[derive(Clone, Eq, PartialEq)]
pub enum ProjectionRecord {
    /// A session.
    Session(SessionRecord),
    /// A channel.
    ChannelDetail(ChannelDetailRecord),
    /// A membership.
    Membership(MembershipRecord),
    /// An invitation.
    Invite(InviteRecord),
    /// An account.
    Account(AccountRecord),
}

/// What tells an entry of a copy apart from all others. The entries are sorted by it: first by
/// their kinds, and then by the bytes of the IDs.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum ProjectionKey {
    /// A session.
    Session(UserId),
    /// A channel.
    ChannelDetail(ChannelInstanceId),
    /// The membership of a user in a channel.
    Membership(ChannelInstanceId, UserId),
    /// An invitation to a channel.
    Invite(ChannelInstanceId, InviteId),
    /// An account.
    Account(AccountId),
}

impl ProjectionKey {
    /// The number of the kind of the entry.
    #[must_use]
    pub const fn kind(&self) -> u16 {
        let kind = match self {
            Self::Session(_) => FederationProjectionKind::Session,
            Self::ChannelDetail(_) => FederationProjectionKind::ChannelDetail,
            Self::Membership(..) => FederationProjectionKind::Membership,
            Self::Invite(..) => FederationProjectionKind::Invite,
            Self::Account(_) => FederationProjectionKind::Account,
        };
        kind.wire_value()
    }

    /// The bytes of the IDs, one behind the other.
    #[must_use]
    pub fn primary(&self) -> Vec<u8> {
        match self {
            Self::Session(user) => user.as_bytes().to_vec(),
            Self::ChannelDetail(channel) => channel.as_bytes().to_vec(),
            Self::Membership(channel, user) => [*channel.as_bytes(), *user.as_bytes()].concat(),
            Self::Invite(channel, invite) => [*channel.as_bytes(), *invite.as_bytes()].concat(),
            Self::Account(account) => account.random().as_bytes().to_vec(),
        }
    }
}

impl ProjectionRecord {
    /// What tells this entry apart from all others.
    #[must_use]
    pub fn key(&self) -> ProjectionKey {
        match self {
            Self::Session(record) => ProjectionKey::Session(record.user_id),
            Self::ChannelDetail(record) => ProjectionKey::ChannelDetail(record.channel_id),
            Self::Membership(record) => {
                ProjectionKey::Membership(record.channel_id, record.user_id)
            }
            Self::Invite(record) => ProjectionKey::Invite(record.channel_id, record.invite_id),
            Self::Account(record) => ProjectionKey::Account(record.account_id),
        }
    }
}

/// Who did something, or nobody if a server did it or the session is gone.
#[derive(Clone, Eq, PartialEq)]
pub struct ActorView(pub Option<SourceView>);

/// A session as one edge learns of its change.
#[derive(Clone, Eq, PartialEq)]
pub struct SessionEventView {
    /// What others see of the user.
    pub source: SourceView,
    /// The session itself, if this is its edge.
    pub home_projection: Option<SessionRecord>,
    /// The session's channels with a member on that edge, in ascending order.
    pub channels: Vec<ChannelInstanceId>,
}

/// A membership, with what others see of the member.
#[derive(Clone, Eq, PartialEq)]
pub struct MembershipView {
    /// The membership.
    pub membership: MembershipRecord,
    /// The member.
    pub source: SourceView,
}

/// A change of a mode, as an edge learns of it.
#[derive(Clone, Eq, PartialEq)]
pub enum ProjectedModeChange {
    /// A mask was added to a list, or removed from it.
    List {
        /// The direction.
        direction: ModeDirection,
        /// The list.
        mode: ChannelMode,
        /// The mask.
        mask: String,
    },
    /// The key was set or removed. No edge learns the key itself.
    Key {
        /// The direction.
        direction: ModeDirection,
        /// Whether the channel has a key now.
        present: bool,
    },
    /// The member limit was set or removed.
    Limit {
        /// The direction.
        direction: ModeDirection,
        /// The limit now, or 0 for none.
        limit: u32,
    },
    /// A mode without an argument changed.
    Simple {
        /// The direction.
        direction: ModeDirection,
        /// The mode.
        mode: ChannelMode,
    },
    /// The role of a member changed.
    Prefix {
        /// The direction.
        direction: ModeDirection,
        /// The role that was given or taken.
        mode: ChannelMode,
        /// The member with the new role.
        view: MembershipView,
    },
}

impl ProjectedModeChange {
    /// The mode that has changed.
    #[must_use]
    pub const fn mode(&self) -> ChannelMode {
        match self {
            Self::Key { .. } => ChannelMode::Key,
            Self::Limit { .. } => ChannelMode::MemberLimit,
            Self::List { mode, .. } | Self::Simple { mode, .. } | Self::Prefix { mode, .. } => {
                *mode
            }
        }
    }

    /// Whether the mode was set or removed.
    #[must_use]
    pub const fn direction(&self) -> ModeDirection {
        match self {
            Self::List { direction, .. }
            | Self::Key { direction, .. }
            | Self::Limit { direction, .. }
            | Self::Simple { direction, .. }
            | Self::Prefix { direction, .. } => *direction,
        }
    }
}

/// Where a message goes.
#[derive(Clone, Eq, PartialEq)]
pub enum DeliveryTarget {
    /// To a channel.
    Channel(ChannelInstanceId),
    /// To a user. The edge of the sender may not know the user, but the echo has the nickname.
    User(UserId, Nickname),
}

/// A message, as an edge gets it for its clients.
#[derive(Clone, Eq, PartialEq)]
pub struct DeliveredMessageRecord {
    /// The message ID.
    pub message_id: MessageId,
    /// Whether it is a `PRIVMSG`, a `NOTICE` or a `TAGMSG`.
    pub kind: MessageKind,
    /// Where it goes.
    pub target: DeliveryTarget,
    /// Who has sent it.
    pub sender: SourceView,
    /// The revision of the channel, or of the session that a direct message goes to.
    pub target_revision: Revision,
    /// When the coordinator took it, in milliseconds since 1970.
    pub received_unix_milliseconds: u64,
    /// The client-only tags, sorted.
    pub tags: Vec<(String, String)>,
    /// The text. A `TAGMSG` has none.
    pub body: String,
}

/// An event, as one edge gets it.
#[derive(Clone, Eq, PartialEq)]
pub enum ProjectedEvent {
    /// A session has begun.
    SessionVisible(SessionEventView),
    /// A session has ended.
    SessionHidden {
        /// Whose session.
        source: SourceView,
        /// The revision of the session before it ended.
        last_revision: Revision,
        /// Why it has ended.
        kind: SessionHideKind,
        /// The channels of the user with a member on this edge, and their new revisions.
        channels: Vec<(ChannelInstanceId, Revision)>,
        /// What others read as the reason.
        reason: String,
    },
    /// A user has another nickname.
    NicknameChanged {
        /// The one before.
        old_nickname: Nickname,
        /// The session after the change.
        view: SessionEventView,
    },
    /// The edge gets its first member or invitation of a channel.
    ChannelVisible(ChannelDetailRecord),
    /// The edge has lost the last one.
    ChannelHidden {
        /// The channel.
        channel_id: ChannelInstanceId,
        /// The revision of the change. The channel keeps its own.
        last_revision: Revision,
    },
    /// Somebody has joined a channel.
    MemberJoined {
        /// The new membership.
        view: MembershipView,
        /// The new revision of the session, if this is its edge.
        home_session_revision: Option<Revision>,
        /// The display name, for `extended-join`.
        display_name: DisplayName,
    },
    /// Somebody has left a channel.
    MemberParted {
        /// The channel.
        channel_id: ChannelInstanceId,
        /// Who has left.
        source: SourceView,
        /// The new revision of the channel.
        resulting_revision: Revision,
        /// The new revision of the session, if this is its edge.
        home_session_revision: Option<Revision>,
        /// The reason, if the member gave one.
        reason: Option<String>,
    },
    /// Modes of a channel have changed.
    ChannelModesChanged {
        /// The channel.
        channel_id: ChannelInstanceId,
        /// The new revision of the channel.
        resulting_revision: Revision,
        /// Who did it.
        actor: ActorView,
        /// The changes, in the order of the command.
        changes: Vec<ProjectedModeChange>,
    },
    /// A channel has another topic, or none any more.
    TopicChanged {
        /// The channel.
        channel_id: ChannelInstanceId,
        /// The new revision of the channel.
        resulting_revision: Revision,
        /// Who did it.
        actor: SourceView,
        /// The text, with the time and the ID of the change.
        topic: Option<(String, UtcSecond, MessageId)>,
    },
    /// Somebody was invited, or somebody with an invitation has the first session on this edge.
    Invited {
        /// The channel.
        channel_id: ChannelInstanceId,
        /// The invitation.
        invite_id: InviteId,
        /// The new revision of the channel. An earlier invitation has not changed it.
        resulting_revision: Revision,
        /// The invitation itself, if this is an edge of the invited person.
        local_projection: Option<InviteRecord>,
        /// Who has invited. An earlier invitation can be from somebody who has gone.
        inviter: ActorView,
        /// Who is invited.
        named_target: SourceView,
    },
    /// An invitation is gone from the copy.
    InviteRemoved {
        /// The channel.
        channel_id: ChannelInstanceId,
        /// The invitation.
        invite_id: InviteId,
        /// The revision of the change. The channel keeps its own if the invitation stays on the
        /// coordinator.
        resulting_revision: Revision,
        /// Why it is gone.
        kind: InviteRemovalKind,
    },
    /// Somebody was thrown out of a channel.
    Kicked {
        /// The channel.
        channel_id: ChannelInstanceId,
        /// Who did it.
        actor: ActorView,
        /// Who was thrown out.
        target: SourceView,
        /// The new revision of the channel.
        resulting_revision: Revision,
        /// The new revision of the session, if this is its edge.
        target_home_session_revision: Option<Revision>,
        /// The reason, if there is one.
        reason: Option<String>,
    },
    /// Somebody is away, or back.
    AwayChanged {
        /// The session after the change.
        view: SessionEventView,
        /// The away text, or nothing for somebody who is back.
        away: Option<String>,
    },
    /// A user has another display name.
    DisplayNameChanged {
        /// The session after the change.
        view: SessionEventView,
        /// The new display name.
        display_name: DisplayName,
    },
    /// Somebody has sent a message.
    MessageDelivered(DeliveredMessageRecord),
    /// A channel is gone, with its members and invitations.
    ChannelDestroyed {
        /// The channel.
        channel_id: ChannelInstanceId,
        /// The revision of the change.
        final_revision: Revision,
    },
    /// The account of a user has another label, or none any more.
    AccountLabelChanged(SessionEventView),
    /// The entry of a channel has changed.
    ChannelPolicyChanged(ChannelDetailRecord),
    /// The entry of an account has changed.
    AccountStateChanged(AccountRecord),
    /// Nicknames that clients of this edge watch are in use now, or no longer.
    PresenceChanged(PresenceChange),
}

/// The place of an event among the events of one part of a change. An event never names a session
/// or a channel that the edge does not have.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(crate) enum EventPhase {
    /// What the edge has to know first: a session or a channel.
    Arrival,
    /// The change itself.
    Change,
    /// The end of a session or an invitation.
    Departure,
    /// The end of a channel.
    ChannelEnd,
}

impl ProjectedEvent {
    /// The kind of the event.
    #[must_use]
    pub const fn kind(&self) -> FederationEventKind {
        match self {
            Self::SessionVisible(_) => FederationEventKind::SessionVisible,
            Self::SessionHidden { .. } => FederationEventKind::SessionHidden,
            Self::NicknameChanged { .. } => FederationEventKind::NicknameChanged,
            Self::ChannelVisible(_) => FederationEventKind::ChannelVisible,
            Self::ChannelHidden { .. } => FederationEventKind::ChannelHidden,
            Self::MemberJoined { .. } => FederationEventKind::MemberJoined,
            Self::MemberParted { .. } => FederationEventKind::MemberParted,
            Self::ChannelModesChanged { .. } => FederationEventKind::ChannelModesChanged,
            Self::TopicChanged { .. } => FederationEventKind::TopicChanged,
            Self::Invited { .. } => FederationEventKind::Invited,
            Self::InviteRemoved { .. } => FederationEventKind::InviteRemoved,
            Self::Kicked { .. } => FederationEventKind::Kicked,
            Self::AwayChanged { .. } => FederationEventKind::AwayChanged,
            Self::DisplayNameChanged { .. } => FederationEventKind::DisplayNameChanged,
            Self::MessageDelivered(_) => FederationEventKind::MessageDelivered,
            Self::ChannelDestroyed { .. } => FederationEventKind::ChannelDestroyed,
            Self::AccountLabelChanged(_) => FederationEventKind::AccountLabelChanged,
            Self::ChannelPolicyChanged(_) => FederationEventKind::ChannelPolicyChanged,
            Self::AccountStateChanged(_) => FederationEventKind::AccountStateChanged,
            Self::PresenceChanged(_) => FederationEventKind::PresenceChanged,
        }
    }

    /// The place of the event among those of one part of a change.
    pub(crate) const fn phase(&self) -> EventPhase {
        match self {
            Self::SessionVisible(_) | Self::ChannelVisible(_) => EventPhase::Arrival,
            Self::SessionHidden { .. } | Self::InviteRemoved { .. } => EventPhase::Departure,
            Self::ChannelHidden { .. } | Self::ChannelDestroyed { .. } => EventPhase::ChannelEnd,
            _ => EventPhase::Change,
        }
    }

    /// What the event is about. Events with the same place are sorted by this.
    pub(crate) fn subject_key(&self) -> Vec<u8> {
        match self {
            Self::SessionVisible(view)
            | Self::NicknameChanged { view, .. }
            | Self::AwayChanged { view, .. }
            | Self::DisplayNameChanged { view, .. }
            | Self::AccountLabelChanged(view) => view.source.user_id.as_bytes().to_vec(),
            Self::SessionHidden { source, .. } => source.user_id.as_bytes().to_vec(),
            Self::ChannelVisible(detail) | Self::ChannelPolicyChanged(detail) => {
                detail.channel_id.as_bytes().to_vec()
            }
            Self::ChannelHidden { channel_id, .. }
            | Self::ChannelDestroyed { channel_id, .. }
            | Self::ChannelModesChanged { channel_id, .. }
            | Self::TopicChanged { channel_id, .. } => channel_id.as_bytes().to_vec(),
            Self::MemberJoined { view, .. } => concat(
                view.membership.channel_id.as_bytes(),
                view.membership.user_id.as_bytes(),
            ),
            Self::MemberParted {
                channel_id, source, ..
            } => concat(channel_id.as_bytes(), source.user_id.as_bytes()),
            Self::Kicked {
                channel_id, target, ..
            } => concat(channel_id.as_bytes(), target.user_id.as_bytes()),
            Self::Invited {
                channel_id,
                invite_id,
                ..
            }
            | Self::InviteRemoved {
                channel_id,
                invite_id,
                ..
            } => concat(channel_id.as_bytes(), invite_id.as_bytes()),
            Self::MessageDelivered(message) => {
                let (kind, target): (u16, &[u8; 16]) = match &message.target {
                    DeliveryTarget::Channel(id) => (1, id.as_bytes()),
                    DeliveryTarget::User(id, _) => (2, id.as_bytes()),
                };
                let mut key = kind.to_be_bytes().to_vec();
                key.extend_from_slice(target);
                key.extend_from_slice(message.message_id.as_bytes());
                key
            }
            Self::AccountStateChanged(record) => record.account_id.to_text().into_bytes(),
            Self::PresenceChanged(_) => Vec::new(),
        }
    }
}

fn concat(first: &[u8; 16], second: &[u8; 16]) -> Vec<u8> {
    let mut key = first.to_vec();
    key.extend_from_slice(second);
    key
}

#[cfg(test)]
mod tests {
    use agenc_relay_types::AccountRandomId;

    use super::*;

    /// The rows of a copy are read in the order of these bytes.
    #[test]
    fn keys_are_sorted_like_their_kinds_and_bytes() {
        let mut keys = Vec::new();
        for byte in [0, 1, 60, 215, 255] {
            let (user, other) = (UserId::from_bytes([byte; 16]), UserId::from_bytes([7; 16]));
            let channel = ChannelInstanceId::from_bytes([byte; 16]);
            let account = AccountRandomId::from_bytes([byte; 16]);
            keys.extend([
                ProjectionKey::Account(AccountId::from_random(account)),
                ProjectionKey::Invite(channel, InviteId::from_bytes([byte; 16])),
                ProjectionKey::Membership(channel, user),
                ProjectionKey::Membership(channel, other),
                ProjectionKey::ChannelDetail(channel),
                ProjectionKey::Session(user),
            ]);
        }
        let mut sorted = keys.clone();
        sorted.sort_unstable();
        keys.sort_by_key(|key| (key.kind(), key.primary()));
        assert_eq!(keys, sorted);
    }

    #[test]
    fn a_departure_does_not_tell_how_the_connection_ended() {
        for kind in [
            SessionHideKind::TransportLost,
            SessionHideKind::OriginExpired,
            SessionHideKind::OperatorRemoved,
            SessionHideKind::SecurityFenced,
            SessionHideKind::SessionReplaced,
        ] {
            assert_eq!(generic_reason(kind), "connection closed");
        }
    }

    #[test]
    fn a_client_that_quits_and_a_deleted_account_have_their_own_words() {
        assert_eq!(generic_reason(SessionHideKind::ClientQuit), "");
        let deleted = generic_reason(SessionHideKind::AccountDeleted);
        assert_eq!(deleted, "account deleted");
    }
}
