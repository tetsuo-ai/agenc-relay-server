//! Which edges learn of a channel, which forget it, and which only need its new revision.

use std::collections::BTreeSet;

use agenc_relay_types::{ChannelInstanceId, ServerId};

use super::Derivation;
use crate::federation::record::{InviteRemovalKind, ProjectedEvent};
use crate::{DomainEvent, Principal};

/// The channels whose new revision an edge learns from the event. An invitation that only this
/// edge forgets comes with the old revision. A channel that comes or goes is not among them: the
/// edge has it only after or only before the change.
fn advanced_channels(event: &ProjectedEvent) -> Vec<ChannelInstanceId> {
    match event {
        ProjectedEvent::MemberJoined { view, .. } => vec![view.membership.channel_id],
        ProjectedEvent::SessionHidden { channels, .. } => {
            channels.iter().map(|(channel_id, _)| *channel_id).collect()
        }
        ProjectedEvent::InviteRemoved {
            channel_id, kind, ..
        } if *kind != InviteRemovalKind::ProjectionHidden => vec![*channel_id],
        ProjectedEvent::ChannelPolicyChanged(detail) => vec![detail.channel_id],
        ProjectedEvent::MemberParted { channel_id, .. }
        | ProjectedEvent::Kicked { channel_id, .. }
        | ProjectedEvent::ChannelModesChanged { channel_id, .. }
        | ProjectedEvent::TopicChanged { channel_id, .. }
        | ProjectedEvent::Invited { channel_id, .. } => vec![*channel_id],
        _ => Vec::new(),
    }
}

impl Derivation<'_> {
    /// Sends a changed channel to every edge that keeps it and learns the new revision from no
    /// event: one that has only an invitation, or one with members when an invitation is removed.
    /// A message names the revision of its channel, so the edge would refuse the next one.
    pub(super) fn project_revision_carriers(&mut self) {
        let advanced: Vec<ChannelInstanceId> = self
            .view
            .channels
            .iter()
            .filter(|(channel_id, post)| {
                let pre = self.view.pre_channel(**channel_id);
                pre.zip(post.as_ref())
                    .is_some_and(|(pre, post)| pre.revision != post.revision)
            })
            .map(|(channel_id, _)| *channel_id)
            .collect();
        let carried: BTreeSet<(ServerId, ChannelInstanceId)> = self
            .emissions
            .iter()
            .flat_map(|emission| {
                let channels = advanced_channels(&emission.event).into_iter();
                channels.map(|channel_id| (emission.edge, channel_id))
            })
            .collect();
        let edges: Vec<ServerId> = self.index.edges.keys().copied().collect();
        for channel_id in advanced {
            for edge in &edges {
                let is_carried = carried.contains(&(*edge, channel_id));
                self.project_revision_carrier(*edge, channel_id, is_carried);
            }
        }
    }

    fn project_revision_carrier(
        &mut self,
        edge: ServerId,
        channel_id: ChannelInstanceId,
        is_carried: bool,
    ) {
        if !self.entitled_before(edge, channel_id) {
            return;
        }
        self.touch_channel(channel_id);
        if is_carried || !self.entitled_after(edge, channel_id) {
            return;
        }
        if let Some(detail) = self.detail(channel_id) {
            let index = self.last_index_for(channel_id);
            self.emit(index, edge, ProjectedEvent::ChannelPolicyChanged(detail));
        }
    }

    /// Every edge whose standing may change: homes of touched users before or
    /// after, holders of touched channels and accounts.
    pub(super) fn touched_edges(&self) -> BTreeSet<ServerId> {
        let mut edges = BTreeSet::new();
        for user in &self.touched_users {
            edges.extend(self.home_of(*user));
            edges.extend(
                self.view
                    .pre_session(*user)
                    .map(|session| session.home_server_id),
            );
        }
        for (edge, standing) in &self.index.edges {
            if self
                .touched_channels
                .iter()
                .any(|channel| standing.holds_channel(*channel))
                || self
                    .touched_accounts
                    .iter()
                    .any(|account| standing.holds_account(*account))
            {
                edges.insert(*edge);
            }
        }
        for channel_id in &self.touched_channels {
            edges.extend(self.member_edges(*channel_id));
            if let Some(channel) = self.view.post_channel(*channel_id) {
                for invite in &channel.invites {
                    edges.extend(self.hosting_edges(invite.target));
                }
            }
        }
        for account in &self.touched_accounts {
            edges.extend(self.hosting_edges(Principal::Account(*account)));
        }
        edges
    }

    pub(super) fn project_entitlement_transitions(&mut self) {
        let channels: Vec<ChannelInstanceId> = self.touched_channels.iter().copied().collect();
        let mut edges: BTreeSet<ServerId> = self.index.edges.keys().copied().collect();
        edges.extend(self.touched_edges());
        let announced: BTreeSet<ChannelInstanceId> = self
            .plan
            .events()
            .iter()
            .filter_map(|event| match event {
                DomainEvent::ChannelDestroyed(channel) => Some(*channel),
                _ => None,
            })
            .collect();
        for channel_id in channels {
            let destroyed = self.view.pre_channel(channel_id).is_some()
                && self.view.post_channel(channel_id).is_none();
            if destroyed && !announced.contains(&channel_id) {
                let index = self.last_index_for(channel_id);
                self.project_channel_destroyed(index, channel_id);
                continue;
            }
            for edge in &edges {
                self.project_entitlement_transition(
                    *edge,
                    channel_id,
                    announced.contains(&channel_id),
                );
            }
        }
    }

    fn project_entitlement_transition(
        &mut self,
        edge: ServerId,
        channel_id: ChannelInstanceId,
        announced_destroyed: bool,
    ) {
        let before = self.entitled_before(edge, channel_id);
        let after = self.entitled_after(edge, channel_id);
        if !before && after {
            if let Some(detail) = self.detail(channel_id) {
                let index = self.first_index_for(channel_id);
                self.emit(index, edge, ProjectedEvent::ChannelVisible(detail));
            }
        } else if before && !after && !announced_destroyed {
            let index = self.last_index_for(channel_id);
            let last_revision = self.resulting_revision();
            self.emit(
                index,
                edge,
                ProjectedEvent::ChannelHidden {
                    channel_id,
                    last_revision,
                },
            );
        }
    }
}
