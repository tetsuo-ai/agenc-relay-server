//! What an edge hears of accounts and of the invitations of their owners.

use std::collections::{BTreeMap, BTreeSet};

use agenc_relay_types::{AccountId, ChannelInstanceId, InviteId, ServerId, UserId};

use super::Derivation;
use super::records::invite_record;
use crate::Principal;
use crate::federation::record::{
    AccountRecord, ActorView, InviteRecord, InviteRemovalKind, ProjectedEvent,
};

impl Derivation<'_> {
    /// Tells the edge about the invitations of the account that it does not have yet. Nobody can
    /// have invited a guest that has just come.
    pub(super) fn reproject_account_invites(
        &mut self,
        index: u16,
        user_id: UserId,
        home: ServerId,
    ) {
        let session = self.view.post_session(user_id);
        let Some(account_id) = session.and_then(|session| session.account_id) else {
            return;
        };
        for (channel_id, invite_id) in self.view.invites_of(account_id) {
            let held = self
                .index
                .edges
                .get(&home)
                .is_some_and(|standing| standing.holds_invite(channel_id, invite_id));
            if held {
                continue;
            }
            self.touch_channel(channel_id);
            if let Some(event) = self.invited_event(channel_id, invite_id, true) {
                self.emit(index, home, event);
            }
        }
    }

    /// Lets the edge forget the invitations of somebody who has no session there any more.
    pub(super) fn project_principal_invites_hidden(
        &mut self,
        index: u16,
        principal: Principal,
        home: ServerId,
    ) {
        if self.hosting_edges(principal).contains(&home)
            || !self.hidden_principals.insert((home, principal))
        {
            return;
        }
        let Some(standing) = self.index.edges.get(&home) else {
            return;
        };
        let copies: Vec<(ChannelInstanceId, InviteId)> = standing
            .invites
            .iter()
            .filter(|(channel_id, invite_id)| {
                self.invite_targets(*channel_id, *invite_id, principal)
            })
            .copied()
            .collect();
        let resulting = self.resulting_revision();
        for (channel_id, invite_id) in copies {
            self.touch_channel(channel_id);
            self.emit(
                index,
                home,
                ProjectedEvent::InviteRemoved {
                    channel_id,
                    invite_id,
                    resulting_revision: resulting,
                    kind: InviteRemovalKind::ProjectionHidden,
                },
            );
        }
    }

    /// Whether an invitation is or was for this principal.
    fn invite_targets(
        &self,
        channel_id: ChannelInstanceId,
        invite_id: InviteId,
        principal: Principal,
    ) -> bool {
        let post = self.view.post_channel(channel_id).is_some_and(|channel| {
            channel
                .invites
                .iter()
                .any(|invite| invite.invite_id == invite_id && invite.target == principal)
        });
        post || self.view.pre_channel(channel_id).is_some_and(|channel| {
            channel
                .invites
                .iter()
                .any(|invite| invite.invite_id == invite_id && invite.target == principal)
        })
    }

    fn invited_event(
        &self,
        channel_id: ChannelInstanceId,
        invite_id: InviteId,
        with_projection: bool,
    ) -> Option<ProjectedEvent> {
        let channel = self.view.post_channel(channel_id)?;
        let invite = channel
            .invites
            .iter()
            .find(|invite| invite.invite_id == invite_id)?;
        let inviter = ActorView(self.source_view(invite.inviter));
        let named_target_user = match invite.target {
            Principal::Guest(user_id) => Some(user_id),
            Principal::Account(account_id) => self
                .context
                .named_target
                .or_else(|| self.view.sessions_of(account_id).into_keys().next()),
        }?;
        let named_target = self.source_view(named_target_user)?;
        let local_projection = with_projection.then_some(InviteRecord {
            channel_id,
            invite_id,
            target: invite.target,
            inviter_user_id: invite.inviter,
            creation_revision: invite.creation_revision,
            expires_at: invite.expires_at_utc,
        });
        Some(ProjectedEvent::Invited {
            channel_id,
            invite_id,
            resulting_revision: channel.revision,
            local_projection,
            inviter,
            named_target,
        })
    }

    pub(super) fn project_invite_created(
        &mut self,
        index: u16,
        channel_id: ChannelInstanceId,
        invite_id: InviteId,
    ) {
        self.touch_channel(channel_id);
        let Some(target) = self.view.post_channel(channel_id).and_then(|channel| {
            channel
                .invites
                .iter()
                .find(|invite| invite.invite_id == invite_id)
                .map(|invite| invite.target)
        }) else {
            return;
        };
        let target_edges = self.hosting_edges(target);
        for edge in &target_edges {
            if let Some(event) = self.invited_event(channel_id, invite_id, true) {
                self.emit(index, *edge, event);
            }
        }
        for edge in self.member_edges(channel_id) {
            if target_edges.contains(&edge) {
                continue;
            }
            if let Some(event) = self.invited_event(channel_id, invite_id, false) {
                self.emit(index, edge, event);
            }
        }
    }

    pub(super) fn project_invite_removed(
        &mut self,
        index: u16,
        channel_id: ChannelInstanceId,
        invite_id: InviteId,
        kind: InviteRemovalKind,
    ) {
        let holders: Vec<ServerId> = self
            .index
            .edges
            .iter()
            .filter(|(_, standing)| standing.holds_invite(channel_id, invite_id))
            .map(|(edge, _)| *edge)
            .collect();
        let resulting = self.resulting_revision();
        for edge in holders {
            self.emit(
                index,
                edge,
                ProjectedEvent::InviteRemoved {
                    channel_id,
                    invite_id,
                    resulting_revision: resulting,
                    kind,
                },
            );
        }
    }

    /// The invitations to a channel whose guests have a session on the edge after the plan.
    pub(super) fn hosted_invites(
        &self,
        edge: ServerId,
        channel_id: ChannelInstanceId,
    ) -> BTreeMap<InviteId, InviteRecord> {
        let Some(channel) = self.view.post_channel(channel_id) else {
            return BTreeMap::new();
        };
        channel
            .invites
            .iter()
            .filter(|invite| self.hosting_edges(invite.target).contains(&edge))
            .map(|invite| (invite.invite_id, invite_record(channel_id, invite)))
            .collect()
    }

    pub(super) fn account_record(&self, account_id: AccountId) -> Option<AccountRecord> {
        let account = self.view.post_account(account_id)?;
        Some(AccountRecord {
            account_id,
            account_session_generation: account.session_generation,
            account_revision: account.revision,
        })
    }

    pub(super) fn project_account_updated(&mut self, index: u16, account_id: AccountId) {
        self.touched_accounts.insert(account_id);
        let Some(record) = self.account_record(account_id) else {
            return;
        };
        let sessions = self.view.sessions_of(account_id);
        let hosting: BTreeSet<ServerId> = sessions.values().copied().collect();
        for edge in &hosting {
            self.emit(index, *edge, ProjectedEvent::AccountStateChanged(record));
        }
        let label_changed = self
            .view
            .pre_account(account_id)
            .map(|account| account.label)
            != self
                .view
                .post_account(account_id)
                .map(|account| account.label.clone());
        if !label_changed {
            return;
        }
        for user_id in sessions.into_keys() {
            self.emit_session_change(index, user_id, ProjectedEvent::AccountLabelChanged);
        }
    }
}
