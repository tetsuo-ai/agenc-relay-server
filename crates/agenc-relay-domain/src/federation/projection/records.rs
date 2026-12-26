//! The records that an edge gets of a session, a channel, a member and an invitation.

use agenc_relay_types::{AccountLabel, ChannelInstanceId};

use crate::federation::record::{
    ChannelDetailRecord, InviteRecord, MembershipRecord, SessionRecord,
};
use crate::{DurableChannel, DurableInvite, DurableMembership, DurableSession, Visibility};

/// Simple-mode bit for `i`.
pub(in crate::federation) const MODE_BIT_INVITE_ONLY: u16 = 1;

/// Simple-mode bit for `m`.
pub(in crate::federation) const MODE_BIT_MODERATED: u16 = 1 << 1;

/// Simple-mode bit for `n`; always set.
const MODE_BIT_NO_EXTERNAL: u16 = 1 << 2;

/// Simple-mode bit for `p`.
pub(in crate::federation) const MODE_BIT_PRIVATE: u16 = 1 << 3;

/// Simple-mode bit for `s`.
pub(in crate::federation) const MODE_BIT_SECRET: u16 = 1 << 4;

/// Simple-mode bit for `t`.
pub(in crate::federation) const MODE_BIT_TOPIC_PROTECTED: u16 = 1 << 5;

/// Computes the simple-mode bits of one channel.
#[must_use]
pub fn simple_mode_bits(modes: crate::ChannelModes, visibility: Visibility) -> u16 {
    let mut bits = MODE_BIT_NO_EXTERNAL;
    if modes.invite_only {
        bits |= MODE_BIT_INVITE_ONLY;
    }
    if modes.moderated {
        bits |= MODE_BIT_MODERATED;
    }
    if modes.topic_protected {
        bits |= MODE_BIT_TOPIC_PROTECTED;
    }
    match visibility {
        Visibility::Listed => {}
        Visibility::Unlisted => bits |= MODE_BIT_PRIVATE,
        Visibility::Secret => bits |= MODE_BIT_SECRET,
    }
    bits
}

/// The record that an edge gets of a session.
#[must_use]
pub fn session_record_from(
    session: &DurableSession,
    account_label: Option<AccountLabel>,
) -> SessionRecord {
    SessionRecord {
        session_id: session.session_id,
        user_id: session.user_id,
        home_server_id: session.home_server_id,
        session_revision: session.revision,
        account: session
            .account_id
            .map(|account| (account, session.account_session_generation)),
        nickname: session.nickname.clone(),
        display_name: session.display_name.clone(),
        public_cloak: session.public_cloak,
        account_label,
        away: session.away.clone(),
    }
}

/// The record that an edge gets of a channel.
#[must_use]
pub fn channel_detail_from(channel: &DurableChannel) -> ChannelDetailRecord {
    ChannelDetailRecord {
        channel_id: channel.channel_id,
        name: channel.name.clone(),
        channel_revision: channel.revision,
        visibility: channel.visibility,
        persistence: channel.persistence,
        simple_mode_bits: simple_mode_bits(channel.modes, channel.visibility),
        history: channel.history,
    }
}

pub(super) fn membership_record(
    channel_id: ChannelInstanceId,
    membership: &DurableMembership,
) -> MembershipRecord {
    MembershipRecord {
        channel_id,
        user_id: membership.user_id,
        role: membership.effective_role,
        membership_revision: membership.membership_revision,
        joined_at: membership.joined_at,
    }
}

pub(super) fn invite_record(channel_id: ChannelInstanceId, invite: &DurableInvite) -> InviteRecord {
    InviteRecord {
        channel_id,
        invite_id: invite.invite_id,
        target: invite.target,
        inviter_user_id: invite.inviter,
        creation_revision: invite.creation_revision,
        expires_at: invite.expires_at_utc,
    }
}
