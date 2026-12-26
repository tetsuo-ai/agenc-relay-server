//! What an edge hears of channels: their members, topics and modes.

use std::borrow::Cow;

use agenc_relay_types::{ChannelInstanceId, InviteId, ServerId, UserId};

use super::records::membership_record;
use super::{Derivation, principal_of};
use crate::federation::record::{InviteRemovalKind, MembershipView, ProjectedEvent};

/// The most changes one `channel_modes_changed` event carries.
const MAX_MODE_CHANGES_PER_EVENT: usize = 6;

impl Derivation<'_> {
    fn membership_view(
        &self,
        channel_id: ChannelInstanceId,
        user_id: UserId,
    ) -> Option<MembershipView> {
        let channel = self.view.post_channel(channel_id)?;
        let membership = channel
            .memberships
            .iter()
            .find(|membership| membership.user_id == user_id)?;
        let source = self.source_view(user_id)?;
        Some(MembershipView {
            membership: membership_record(channel_id, membership),
            source,
        })
    }

    pub(super) fn project_joined(
        &mut self,
        index: u16,
        channel_id: ChannelInstanceId,
        user_id: UserId,
    ) {
        self.touched_users.insert(user_id);
        self.touch_channel(channel_id);
        let Some(view) = self.membership_view(channel_id, user_id) else {
            return;
        };
        let Some(session) = self.view.post_session(user_id).map(Cow::into_owned) else {
            return;
        };
        let home = session.home_server_id;
        let principal = principal_of(&session);
        let mut edges = self.member_edges(channel_id);
        edges.insert(home);
        for edge in edges {
            self.emit(
                index,
                edge,
                ProjectedEvent::MemberJoined {
                    view: view.clone(),
                    home_session_revision: (edge == home).then_some(session.revision),
                    display_name: session.display_name.clone(),
                },
            );
        }
        let consumed: Vec<InviteId> = self
            .view
            .pre_channel(channel_id)
            .map(|pre| {
                pre.invites
                    .iter()
                    .filter(|invite| {
                        invite.target == principal
                            && !self.view.post_channel(channel_id).is_some_and(|post| {
                                post.invites
                                    .iter()
                                    .any(|current| current.invite_id == invite.invite_id)
                            })
                    })
                    .map(|invite| invite.invite_id)
                    .collect()
            })
            .unwrap_or_default();
        for invite_id in consumed {
            self.project_invite_removed(index, channel_id, invite_id, InviteRemovalKind::Consumed);
        }
    }

    pub(super) fn project_parted(
        &mut self,
        index: u16,
        channel_id: ChannelInstanceId,
        user_id: UserId,
    ) {
        self.touched_users.insert(user_id);
        self.touch_channel(channel_id);
        if self.view.pre_channel(channel_id).is_none() {
            return;
        }
        let Some(source) = self.source_view(user_id) else {
            return;
        };
        let Some(home) = self.home_of(user_id) else {
            return;
        };
        let home_revision = self
            .view
            .post_session(user_id)
            .map(|session| session.revision);
        let resulting = self.resulting_revision();
        let mut edges = self.member_edges(channel_id);
        edges.extend(self.pre_member_edges(channel_id));
        edges.insert(home);
        for edge in edges {
            let home_session_revision = (edge == home).then_some(home_revision).flatten();
            let event = if self.context.kicked {
                ProjectedEvent::Kicked {
                    channel_id,
                    actor: self.actor_view(),
                    target: source.clone(),
                    resulting_revision: resulting,
                    target_home_session_revision: home_session_revision,
                    reason: self.context.reason.clone(),
                }
            } else {
                ProjectedEvent::MemberParted {
                    channel_id,
                    source: source.clone(),
                    resulting_revision: resulting,
                    home_session_revision,
                    reason: self.context.reason.clone(),
                }
            };
            self.emit(index, edge, event);
        }
    }

    pub(super) fn project_channel_destroyed(&mut self, index: u16, channel_id: ChannelInstanceId) {
        self.touch_channel(channel_id);
        let holders: Vec<ServerId> = self
            .index
            .edges
            .iter()
            .filter(|(_, standing)| standing.holds_channel(channel_id))
            .map(|(edge, _)| *edge)
            .collect();
        let final_revision = self.resulting_revision();
        for edge in holders {
            self.emit(
                index,
                edge,
                ProjectedEvent::ChannelDestroyed {
                    channel_id,
                    final_revision,
                },
            );
        }
    }

    pub(super) fn project_topic_changed(&mut self, index: u16, channel_id: ChannelInstanceId) {
        self.touch_channel(channel_id);
        let Some(channel) = self.view.post_channel(channel_id).map(Cow::into_owned) else {
            return;
        };
        let topic = channel
            .topic
            .as_ref()
            .map(|topic| (topic.text.clone(), topic.set_at, topic.message_id));
        let Some(actor) = self
            .context
            .actor
            .or_else(|| channel.topic.as_ref().map(|topic| topic.setter))
            .and_then(|actor| self.source_view(actor))
        else {
            return;
        };
        for edge in self.member_edges(channel_id) {
            self.emit(
                index,
                edge,
                ProjectedEvent::TopicChanged {
                    channel_id,
                    // To clear a topic that is not set does not change the channel.
                    resulting_revision: channel.revision,
                    actor: actor.clone(),
                    topic: topic.clone(),
                },
            );
        }
    }

    pub(super) fn project_modes_changed(&mut self, index: u16, channel_id: ChannelInstanceId) {
        self.touch_channel(channel_id);
        let resulting = self.resulting_revision();
        let actor = self.actor_view();
        for edge in self.member_edges(channel_id) {
            for changes in self.plan.mode_changes().chunks(MAX_MODE_CHANGES_PER_EVENT) {
                self.emit(
                    index,
                    edge,
                    ProjectedEvent::ChannelModesChanged {
                        channel_id,
                        resulting_revision: resulting,
                        actor: actor.clone(),
                        changes: changes.to_vec(),
                    },
                );
            }
        }
    }

    pub(super) fn project_policy_changed(&mut self, index: u16, channel_id: ChannelInstanceId) {
        self.touch_channel(channel_id);
        // A repeated policy is not persisted, and every holder already has it.
        if !self.view.channels.contains_key(&channel_id) {
            return;
        }
        let Some(detail) = self.detail(channel_id) else {
            return;
        };
        let holders: Vec<ServerId> = self
            .index
            .edges
            .iter()
            .filter(|(_, standing)| standing.holds_channel(channel_id))
            .map(|(edge, _)| *edge)
            .collect();
        for edge in holders {
            self.emit(
                index,
                edge,
                ProjectedEvent::ChannelPolicyChanged(detail.clone()),
            );
        }
    }
}
