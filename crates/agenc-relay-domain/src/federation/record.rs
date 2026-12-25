//! Least-information projection records and event values.
//!
//! These are pure domain values. They name exactly the fields the coordinator
//! may disclose to one target edge and nothing else: no login identifier,
//! source address, join key, admin evidence, or remote account state. The
//! runtime maps them onto the federation wire objects; this module never
//! encodes bytes.

use std::cmp::Ordering;

/// Why an edge loses its copy of an invitation.
pub use agenc_relay_types::FederationInviteRemovalKind as InviteRemovalKind;
pub use agenc_relay_types::FederationSessionHideKind as SessionHideKind;
use agenc_relay_types::{
    AccountId, ChannelInstanceId, ChannelMode, FederationEventKind, FederationProjectionKind,
    Generation, InviteId, MessageId, ModeDirection, PublicCloak, Revision, ServerId, SessionId,
    UserId, UtcSecond,
};

use crate::{
    AccountLabelValue, ChannelNameValue, DisplayNameValue, DomainEvent, HistoryPolicy, MessageKind,
    NicknameValue, PersistencePolicy, PresenceChange, Principal, Role, Visibility,
};

/// Why a plan with these events ends sessions. `None` if they end by themselves.
#[must_use]
pub fn session_hide_kind(events: &[DomainEvent]) -> Option<SessionHideKind> {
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

/// The complete event-scoped pseudonymous identity of one live session.
#[derive(Clone, Eq, PartialEq)]
pub struct SourceView {
    /// The routing identity.
    pub user_id: UserId,
    /// The nickname at event acceptance.
    pub nickname: NicknameValue,
    /// The public cloak at event acceptance.
    pub public_cloak: PublicCloak,
    /// The public account label, if any.
    pub account_label: Option<AccountLabelValue>,
}

/// The standing session projection held only by the session's home edge.
#[derive(Clone, Eq, PartialEq)]
pub struct SessionRecord {
    /// The authoritative session identity.
    pub session_id: SessionId,
    /// The routing identity.
    pub user_id: UserId,
    /// The edge that owns the connection.
    pub home_server_id: ServerId,
    /// The state revision of the last session change.
    pub session_revision: Revision,
    /// The account and its session generation for an authenticated session.
    pub account: Option<(AccountId, Generation)>,
    /// The current nickname.
    pub nickname: NicknameValue,
    /// The prepared display name.
    pub display_name: DisplayNameValue,
    /// The public cloak.
    pub public_cloak: PublicCloak,
    /// The public account label, if any.
    pub account_label: Option<AccountLabelValue>,
    /// The away text when the session is away.
    pub away: Option<String>,
}

impl SessionRecord {
    /// Derives the event-scoped source view of this session.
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

/// The standing channel detail held by every entitled edge.
#[derive(Clone, Eq, PartialEq)]
pub struct ChannelDetailRecord {
    /// The immutable channel creation identity.
    pub channel_id: ChannelInstanceId,
    /// The canonical and display name.
    pub name: ChannelNameValue,
    /// The state revision of the last channel change.
    pub channel_revision: Revision,
    /// Discovery policy.
    pub visibility: Visibility,
    /// Lifetime policy.
    pub persistence: PersistencePolicy,
    /// Bits 0..5 for `i,m,n,p,s,t`; bit 2 always set.
    pub simple_mode_bits: u16,
    /// Message history policy.
    pub history: HistoryPolicy,
}

/// One local membership held by the member's home edge.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MembershipRecord {
    /// The channel.
    pub channel_id: ChannelInstanceId,
    /// The member.
    pub user_id: UserId,
    /// The effective role.
    pub role: Role,
    /// The state revision that accepted or last changed the membership.
    pub membership_revision: Revision,
    /// The accepted join second.
    pub joined_at: UtcSecond,
}

/// One standing invite copy held by an edge hosting its target.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct InviteRecord {
    /// The channel.
    pub channel_id: ChannelInstanceId,
    /// The invite identity.
    pub invite_id: InviteId,
    /// The invited principal.
    pub target: Principal,
    /// The inviting user.
    pub inviter_user_id: UserId,
    /// The state revision that created the invite.
    pub creation_revision: Revision,
    /// The absolute expiry.
    pub expires_at: UtcSecond,
}

/// The standing account projection held while an edge hosts the account.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AccountRecord {
    /// The account identity.
    pub account_id: AccountId,
    /// The current account-session generation.
    pub account_session_generation: Generation,
    /// The state revision of the last account change.
    pub account_revision: Revision,
}

/// One standing projection entry.
#[derive(Clone, Eq, PartialEq)]
pub enum ProjectionRecord {
    /// A home-edge session projection.
    Session(SessionRecord),
    /// An entitled-edge channel detail.
    ChannelDetail(ChannelDetailRecord),
    /// A home-edge membership.
    Membership(MembershipRecord),
    /// A target-edge invite copy.
    Invite(InviteRecord),
    /// A hosting-edge account projection.
    Account(AccountRecord),
}

/// The unique `(kind, primary-ID bytes)` key that orders a projection.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct ProjectionKey {
    kind: u16,
    primary: Vec<u8>,
}

impl ProjectionKey {
    /// The `session` projection kind discriminant.
    pub const SESSION: u16 = FederationProjectionKind::Session.wire_value();
    /// The `channel_detail` projection kind discriminant.
    pub const CHANNEL_DETAIL: u16 = FederationProjectionKind::ChannelDetail.wire_value();
    /// The `membership` projection kind discriminant.
    pub const MEMBERSHIP: u16 = FederationProjectionKind::Membership.wire_value();
    /// The `invite` projection kind discriminant.
    pub const INVITE: u16 = FederationProjectionKind::Invite.wire_value();
    /// The `account` projection kind discriminant.
    pub const ACCOUNT: u16 = FederationProjectionKind::Account.wire_value();

    /// Keys a session projection by User ID.
    #[must_use]
    pub fn session(user_id: UserId) -> Self {
        Self {
            kind: Self::SESSION,
            primary: user_id.as_bytes().to_vec(),
        }
    }

    /// Keys a channel detail by Channel ID.
    #[must_use]
    pub fn channel_detail(channel_id: ChannelInstanceId) -> Self {
        Self {
            kind: Self::CHANNEL_DETAIL,
            primary: channel_id.as_bytes().to_vec(),
        }
    }

    /// Keys a membership by Channel ID then User ID.
    #[must_use]
    pub fn membership(channel_id: ChannelInstanceId, user_id: UserId) -> Self {
        let mut primary = channel_id.as_bytes().to_vec();
        primary.extend_from_slice(user_id.as_bytes());
        Self {
            kind: Self::MEMBERSHIP,
            primary,
        }
    }

    /// Keys an invite by Channel ID then Invite ID.
    #[must_use]
    pub fn invite(channel_id: ChannelInstanceId, invite_id: InviteId) -> Self {
        let mut primary = channel_id.as_bytes().to_vec();
        primary.extend_from_slice(invite_id.as_bytes());
        Self {
            kind: Self::INVITE,
            primary,
        }
    }

    /// Keys an account projection by Account ID text.
    #[must_use]
    pub fn account(account_id: AccountId) -> Self {
        Self {
            kind: Self::ACCOUNT,
            primary: account_id.to_text().into_bytes(),
        }
    }

    /// Returns the projection kind discriminant.
    #[must_use]
    pub const fn kind(&self) -> u16 {
        self.kind
    }

    /// Borrows the primary identity bytes.
    #[must_use]
    pub fn primary(&self) -> &[u8] {
        &self.primary
    }
}

impl PartialOrd for ProjectionKey {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for ProjectionKey {
    fn cmp(&self, other: &Self) -> Ordering {
        self.kind
            .cmp(&other.kind)
            .then_with(|| self.primary.cmp(&other.primary))
    }
}

impl ProjectionRecord {
    /// Returns the unique ordering key of this entry.
    #[must_use]
    pub fn key(&self) -> ProjectionKey {
        match self {
            Self::Session(record) => ProjectionKey::session(record.user_id),
            Self::ChannelDetail(record) => ProjectionKey::channel_detail(record.channel_id),
            Self::Membership(record) => {
                ProjectionKey::membership(record.channel_id, record.user_id)
            }
            Self::Invite(record) => ProjectionKey::invite(record.channel_id, record.invite_id),
            Self::Account(record) => ProjectionKey::account(record.account_id),
        }
    }
}

/// Who did something, or nobody if a server did it or the session is gone.
#[derive(Clone, Eq, PartialEq)]
pub struct ActorView(pub Option<SourceView>);

/// A session as one edge learns of its change.
#[derive(Clone, Eq, PartialEq)]
pub struct SessionEventView {
    /// The event-scoped identity.
    pub source: SourceView,
    /// The complete session projection on the home edge only.
    pub home_projection: Option<SessionRecord>,
    /// The session's channels with a member on that edge, in ascending order.
    pub channels: Vec<ChannelInstanceId>,
}

/// A membership plus the member's source view for rendering.
#[derive(Clone, Eq, PartialEq)]
pub struct MembershipView {
    /// The membership.
    pub membership: MembershipRecord,
    /// The member's identity at acceptance.
    pub source: SourceView,
}

/// One projected mode change with request-only secrets redacted.
#[derive(Clone, Eq, PartialEq)]
pub enum ProjectedModeChange {
    /// A mask was added to a list, or removed from it.
    List {
        /// The direction.
        direction: ModeDirection,
        /// The list.
        mode: ChannelMode,
        /// The canonical text of the mask.
        mask: String,
    },
    /// The join key changed; the key itself is never projected.
    Key {
        /// The direction.
        direction: ModeDirection,
        /// Whether a key is set afterwards.
        present: bool,
    },
    /// The member limit changed; zero means absent.
    Limit {
        /// The direction.
        direction: ModeDirection,
        /// The resulting limit.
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
        /// The resulting membership view.
        view: MembershipView,
    },
}

impl ProjectedModeChange {
    /// Returns the mode that changed.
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

    /// Returns the direction of this change.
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

/// The delivery target of one projected message.
#[derive(Clone, Eq, PartialEq)]
pub enum DeliveryTarget {
    /// A channel target.
    Channel(ChannelInstanceId),
    /// A direct user target with its nickname at acceptance: the sender's edge
    /// may not know the user, but its echo names it.
    User(UserId, NicknameValue),
}

/// One delivered message with the sender's exact source view.
#[derive(Clone, Eq, PartialEq)]
pub struct DeliveredMessageRecord {
    /// The immutable message identity.
    pub message_id: MessageId,
    /// PRIVMSG, NOTICE, or TAGMSG.
    pub kind: MessageKind,
    /// The target.
    pub target: DeliveryTarget,
    /// The sender at acceptance.
    pub sender: SourceView,
    /// The revision of the channel, or of the session that a direct message
    /// goes to.
    pub target_revision: Revision,
    /// The acceptance time in UTC milliseconds.
    pub received_unix_milliseconds: u64,
    /// Sorted validated client-only tags.
    pub tags: Vec<(String, String)>,
    /// The body; empty for TAGMSG.
    pub body: String,
}

/// One projected event addressed to one target edge.
#[derive(Clone, Eq, PartialEq)]
pub enum ProjectedEvent {
    /// A session became visible.
    SessionVisible(SessionEventView),
    /// A session disappeared.
    SessionHidden {
        /// The final accepted pseudonym.
        source: SourceView,
        /// The last session revision.
        last_revision: Revision,
        /// Why it disappeared.
        kind: SessionHideKind,
        /// Departed channels visible to this edge with their resulting revisions.
        channels: Vec<(ChannelInstanceId, Revision)>,
        /// The client reason or the registered generic reason.
        reason: String,
    },
    /// A nickname changed.
    NicknameChanged {
        /// The previous nickname.
        old_nickname: NicknameValue,
        /// The session after the change.
        view: SessionEventView,
    },
    /// A channel detail entered the edge's projection.
    ChannelVisible(ChannelDetailRecord),
    /// A channel detail left the edge's projection.
    ChannelHidden {
        /// The channel.
        channel_id: ChannelInstanceId,
        /// The last visible revision.
        last_revision: Revision,
    },
    /// A member joined.
    MemberJoined {
        /// The resulting membership.
        view: MembershipView,
        /// The resulting home-session revision on the home edge only.
        home_session_revision: Option<Revision>,
        /// The display name for `extended-join`.
        display_name: DisplayNameValue,
    },
    /// A member parted while the session stays live.
    MemberParted {
        /// The channel.
        channel_id: ChannelInstanceId,
        /// The departing member.
        source: SourceView,
        /// The resulting channel revision.
        resulting_revision: Revision,
        /// The resulting home-session revision on the home edge only.
        home_session_revision: Option<Revision>,
        /// The reason, if the member gave one.
        reason: Option<String>,
    },
    /// Channel modes changed.
    ChannelModesChanged {
        /// The channel.
        channel_id: ChannelInstanceId,
        /// The resulting channel revision.
        resulting_revision: Revision,
        /// The actor.
        actor: ActorView,
        /// The projected changes in client order.
        changes: Vec<ProjectedModeChange>,
    },
    /// The topic changed.
    TopicChanged {
        /// The channel.
        channel_id: ChannelInstanceId,
        /// The resulting channel revision.
        resulting_revision: Revision,
        /// The actor, always present.
        actor: SourceView,
        /// The new topic text, set time, and message identity, or cleared.
        topic: Option<(String, UtcSecond, MessageId)>,
    },
    /// An invite was created or reprojected.
    Invited {
        /// The channel.
        channel_id: ChannelInstanceId,
        /// The invite.
        invite_id: InviteId,
        /// The resulting channel revision.
        resulting_revision: Revision,
        /// The standing copy on a target-hosting edge only.
        local_projection: Option<InviteRecord>,
        /// The inviter, absent if the session that invited has ended.
        inviter: ActorView,
        /// The named target.
        named_target: SourceView,
    },
    /// An invite copy was removed.
    InviteRemoved {
        /// The channel.
        channel_id: ChannelInstanceId,
        /// The invite.
        invite_id: InviteId,
        /// The resulting channel revision.
        resulting_revision: Revision,
        /// The removal kind.
        kind: InviteRemovalKind,
    },
    /// A member was kicked.
    Kicked {
        /// The channel.
        channel_id: ChannelInstanceId,
        /// The actor, absent only for a server enforcement path.
        actor: ActorView,
        /// The removed member.
        target: SourceView,
        /// The resulting channel revision.
        resulting_revision: Revision,
        /// The target's resulting home-session revision on its home edge only.
        target_home_session_revision: Option<Revision>,
        /// The reason, if the actor gave one.
        reason: Option<String>,
    },
    /// Away state changed.
    AwayChanged {
        /// The session after the change.
        view: SessionEventView,
        /// The away text, or not away.
        away: Option<String>,
    },
    /// The display name changed.
    DisplayNameChanged {
        /// The session after the change.
        view: SessionEventView,
        /// The new display name.
        display_name: DisplayNameValue,
    },
    /// A message was delivered.
    MessageDelivered(DeliveredMessageRecord),
    /// A channel was destroyed.
    ChannelDestroyed {
        /// The channel.
        channel_id: ChannelInstanceId,
        /// The final revision.
        final_revision: Revision,
    },
    /// The account label changed.
    AccountLabelChanged(SessionEventView),
    /// Channel policy changed.
    ChannelPolicyChanged(ChannelDetailRecord),
    /// The account projection was replaced.
    AccountStateChanged(AccountRecord),
    /// Sessions of this edge learn who came online or went offline.
    PresenceChanged(PresenceChange),
}

/// The semantic phase of one event copy.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum EventPhase {
    /// Prerequisite `session_visible` or `channel_visible`.
    Prerequisite = 1,
    /// The named mutation event.
    Named = 2,
    /// Dependent removals and `session_hidden`.
    Dependent = 3,
    /// `channel_hidden`.
    Hidden = 4,
}

impl ProjectedEvent {
    /// Returns the registered event kind.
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

    /// Returns the semantic phase used for intra-mutation ordering.
    #[must_use]
    pub const fn phase(&self) -> EventPhase {
        match self {
            Self::SessionVisible(_) | Self::ChannelVisible(_) => EventPhase::Prerequisite,
            Self::InviteRemoved {
                kind: InviteRemovalKind::Expired,
                ..
            } => EventPhase::Named,
            Self::SessionHidden { .. } | Self::InviteRemoved { .. } => EventPhase::Dependent,
            Self::ChannelHidden { .. } | Self::ChannelDestroyed { .. } => EventPhase::Hidden,
            _ => EventPhase::Named,
        }
    }

    /// Returns the subject key used for deterministic ordering.
    #[must_use]
    pub fn subject_key(&self) -> Vec<u8> {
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
    use super::*;

    #[test]
    fn projection_keys_order_by_kind_then_primary_bytes() {
        let channel = ChannelInstanceId::from_bytes([2; 16]);
        let user = UserId::from_bytes([1; 16]);
        let invite = InviteId::from_bytes([3; 16]);
        let session = ProjectionKey::session(user);
        let detail = ProjectionKey::channel_detail(channel);
        let membership = ProjectionKey::membership(channel, user);
        let invite_key = ProjectionKey::invite(channel, invite);
        let account = ProjectionKey::account(AccountId::from_random(
            agenc_relay_types::AccountRandomId::from_bytes([4; 16]),
        ));
        assert!(session < detail);
        assert!(detail < membership);
        assert!(membership < invite_key);
        assert!(invite_key < account);
        assert_eq!(membership.kind(), ProjectionKey::MEMBERSHIP);
        assert_eq!(membership.primary().len(), 32);
        assert_eq!(session.partial_cmp(&detail), Some(Ordering::Less));
        let later_user = ProjectionKey::session(UserId::from_bytes([9; 16]));
        assert!(session < later_user);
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
