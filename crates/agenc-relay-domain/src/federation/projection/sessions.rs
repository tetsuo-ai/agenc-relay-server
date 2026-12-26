//! What an edge hears of people: who comes, who goes, and what they change about themselves.

use std::collections::BTreeMap;

use agenc_relay_types::{ChannelInstanceId, Revision, ServerId, UserId};

use super::Derivation;
use super::records::session_record_from;
use super::standing::EdgeDelta;
use crate::federation::record::{ProjectedEvent, SessionEventView, SessionRecord};
use crate::{PresenceChange, Principal};

/// The most watchers one `presence_changed` copy names.
pub(super) const MAX_EVENT_WATCHERS: usize = 1_024;

/// The copies that tell some watchers of a change.
pub(super) fn presence_events(
    change: &PresenceChange,
    watchers: &[UserId],
) -> impl Iterator<Item = ProjectedEvent> {
    watchers.chunks(MAX_EVENT_WATCHERS).map(|watchers| {
        ProjectedEvent::PresenceChanged(PresenceChange {
            watchers: watchers.to_vec(),
            offline: change.offline.clone(),
            online: change.online.clone(),
        })
    })
}

impl Derivation<'_> {
    fn session_record(&self, user_id: UserId) -> Option<SessionRecord> {
        let session = self.view.post_session(user_id)?;
        let label = self.label_of(session.account_id);
        Some(session_record_from(&session, label))
    }

    /// The session as its home edge and every edge with a member in one of
    /// its channels learn of its change.
    fn event_views(&self, user_id: UserId) -> Vec<(ServerId, SessionEventView)> {
        let (Some(source), Some(session)) =
            (self.source_view(user_id), self.view.post_session(user_id))
        else {
            return Vec::new();
        };
        let home = session.home_server_id;
        let mut channels = BTreeMap::from([(home, Vec::new())]);
        for channel_id in &session.joined_channels {
            for edge in self.member_edges(*channel_id) {
                channels.entry(edge).or_default().push(*channel_id);
            }
        }
        let view = |(edge, channels)| {
            let home_projection = (edge == home).then(|| self.session_record(user_id));
            let view = SessionEventView {
                source: source.clone(),
                home_projection: home_projection.flatten(),
                channels,
            };
            (edge, view)
        };
        channels.into_iter().map(view).collect()
    }

    /// Tells every edge that the session's change concerns.
    pub(super) fn emit_session_change(
        &mut self,
        index: u16,
        user_id: UserId,
        event: impl Fn(SessionEventView) -> ProjectedEvent,
    ) {
        self.touched_users.insert(user_id);
        for (edge, view) in self.event_views(user_id) {
            self.emit(index, edge, event(view));
        }
    }

    /// Gives the home edge the session's state.
    fn emit_session_visible(&mut self, index: u16, user_id: UserId) {
        for (edge, view) in self.event_views(user_id) {
            if view.home_projection.is_some() {
                self.emit(index, edge, ProjectedEvent::SessionVisible(view));
            }
        }
    }

    pub(super) fn project_session_opened(&mut self, index: u16, user_id: UserId) {
        self.touched_users.insert(user_id);
        let Some(home) = self.home_of(user_id) else {
            return;
        };
        self.emit_session_visible(index, user_id);
        self.project_account_hosting(index, user_id, home);
        self.reproject_account_invites(index, user_id, home);
    }

    /// Gives the home edge the account when it is new there. It also is if the session replaces the
    /// only one of the account on that edge, because the edge forgets an account with its last
    /// session.
    fn project_account_hosting(&mut self, index: u16, user_id: UserId, home: ServerId) {
        let Some(account_id) = self
            .view
            .post_session(user_id)
            .and_then(|session| session.account_id)
        else {
            return;
        };
        self.touched_accounts.insert(account_id);
        let mut sessions = self.view.sessions_of(account_id).into_iter();
        let another_session = sessions.any(|(other, at)| other != user_id && at == home);
        let held = self
            .index
            .edges
            .get(&home)
            .is_some_and(|standing| standing.holds_account(account_id));
        if held && another_session {
            return;
        }
        if let Some(record) = self.account_record(account_id) {
            self.emit(index, home, ProjectedEvent::AccountStateChanged(record));
        }
    }

    pub(super) fn project_session_hidden(&mut self, index: u16, user_id: UserId) {
        let (kind, reason) = self.context.end_of(user_id, self.plan.events());
        self.touched_users.insert(user_id);
        let Some(pre) = self.view.pre_session(user_id) else {
            return;
        };
        let home = pre.home_server_id;
        let Some(source) = self.source_view(user_id) else {
            return;
        };
        if let Some(account_id) = pre.account_id {
            self.touched_accounts.insert(account_id);
        }
        let resulting = self.resulting_revision();
        let departed: Vec<(ChannelInstanceId, Revision)> = pre
            .joined_channels
            .iter()
            .map(|channel_id| (*channel_id, resulting))
            .collect();
        for (channel_id, _) in &departed {
            self.touch_channel(*channel_id);
        }
        let mut recipients: BTreeMap<ServerId, Vec<(ChannelInstanceId, Revision)>> =
            BTreeMap::new();
        recipients.insert(home, departed.clone());
        for (channel_id, revision) in &departed {
            for edge in self.pre_member_edges(*channel_id) {
                if edge == home {
                    continue;
                }
                recipients
                    .entry(edge)
                    .or_default()
                    .push((*channel_id, *revision));
            }
        }
        for (edge, mut channels) in recipients {
            channels.sort_unstable();
            channels.dedup();
            self.emit(
                index,
                edge,
                ProjectedEvent::SessionHidden {
                    source: source.clone(),
                    last_revision: pre.revision,
                    kind,
                    channels,
                    reason: reason.to_owned(),
                },
            );
        }
        let principal = pre
            .account_id
            .map_or(Principal::Guest(user_id), Principal::Account);
        self.project_principal_invites_hidden(index, principal, home);
    }

    pub(super) fn project_nickname_changed(&mut self, index: u16, user_id: UserId) {
        let previous = self.view.pre_session(user_id);
        if let Some(old_nickname) = previous.map(|session| session.nickname) {
            self.emit_session_change(index, user_id, |view| ProjectedEvent::NicknameChanged {
                old_nickname: old_nickname.clone(),
                view,
            });
        }
    }

    pub(super) fn project_away_changed(&mut self, index: u16, user_id: UserId) {
        let session = self.view.post_session(user_id);
        let away = session.and_then(|session| session.away.clone());
        self.emit_session_change(index, user_id, |view| ProjectedEvent::AwayChanged {
            view,
            away: away.clone(),
        });
    }

    pub(super) fn project_display_name_changed(&mut self, index: u16, user_id: UserId) {
        let session = self.view.post_session(user_id);
        if let Some(display_name) = session.map(|session| session.display_name.clone()) {
            self.emit_session_change(index, user_id, |view| ProjectedEvent::DisplayNameChanged {
                view,
                display_name: display_name.clone(),
            });
        }
    }

    /// Tells each edge what its own sessions learn about the nicknames they
    /// monitor, after everything else the plan changes there.
    pub(super) fn append_presence_changes(&self, deltas: &mut BTreeMap<ServerId, EdgeDelta>) {
        for change in self.plan.presence_changes() {
            for (edge, watchers) in self.watchers_by_edge(change) {
                deltas
                    .entry(edge)
                    .or_insert_with(|| EdgeDelta::empty(edge))
                    .events
                    .extend(presence_events(change, &watchers));
            }
        }
    }

    fn watchers_by_edge(&self, change: &PresenceChange) -> BTreeMap<ServerId, Vec<UserId>> {
        let mut edges = BTreeMap::<ServerId, Vec<UserId>>::new();
        for watcher in &change.watchers {
            let Some(session) = self.view.base.sessions.get(watcher) else {
                continue;
            };
            if session.home_server_id != self.index.local_server_id {
                edges
                    .entry(session.home_server_id)
                    .or_default()
                    .push(*watcher);
            }
        }
        edges
    }
}
