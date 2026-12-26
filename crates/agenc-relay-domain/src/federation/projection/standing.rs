//! What an edge has at the moment, and how a plan changes that.

use std::collections::{BTreeMap, BTreeSet};

use agenc_relay_types::{AccountId, ChannelInstanceId, InviteId, ServerId, UserId};

use super::records::{membership_record, session_record_from};
use super::{Derivation, MAX_EDGE_ENTRIES};
use crate::federation::record::{ProjectedEvent, ProjectionKey, ProjectionRecord};
use crate::{DurableMembership, Principal};

/// What one edge currently holds, by key.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct EdgeStanding {
    channels: BTreeSet<ChannelInstanceId>,
    pub(super) invites: BTreeSet<(ChannelInstanceId, InviteId)>,
    accounts: BTreeSet<AccountId>,
    sessions: BTreeSet<UserId>,
    memberships: BTreeSet<(ChannelInstanceId, UserId)>,
}

impl EdgeStanding {
    /// Returns the number of entries.
    #[must_use]
    pub fn entry_count(&self) -> usize {
        self.channels
            .len()
            .saturating_add(self.invites.len())
            .saturating_add(self.accounts.len())
            .saturating_add(self.sessions.len())
            .saturating_add(self.memberships.len())
    }

    /// Reports whether the edge holds a detail for the channel.
    #[must_use]
    pub fn holds_channel(&self, channel_id: ChannelInstanceId) -> bool {
        self.channels.contains(&channel_id)
    }

    /// Reports whether the edge holds a copy of the invite.
    #[must_use]
    pub fn holds_invite(&self, channel_id: ChannelInstanceId, invite_id: InviteId) -> bool {
        self.invites.contains(&(channel_id, invite_id))
    }

    /// Reports whether the edge holds the account.
    #[must_use]
    pub fn holds_account(&self, account_id: AccountId) -> bool {
        self.accounts.contains(&account_id)
    }

    /// Reports whether the edge holds the session.
    #[must_use]
    pub fn holds_session(&self, user_id: UserId) -> bool {
        self.sessions.contains(&user_id)
    }

    /// Reports whether the edge holds an entry with the key of the record.
    #[must_use]
    pub fn holds(&self, record: &ProjectionRecord) -> bool {
        match record {
            ProjectionRecord::Session(record) => self.holds_session(record.user_id),
            ProjectionRecord::ChannelDetail(record) => self.holds_channel(record.channel_id),
            ProjectionRecord::Membership(record) => self
                .memberships
                .contains(&(record.channel_id, record.user_id)),
            ProjectionRecord::Invite(record) => {
                self.holds_invite(record.channel_id, record.invite_id)
            }
            ProjectionRecord::Account(record) => self.holds_account(record.account_id),
        }
    }

    /// The invitations to a channel that the edge holds.
    fn invites_to(&self, channel_id: ChannelInstanceId) -> impl Iterator<Item = InviteId> {
        let [first, last] = [[0; 16], [u8::MAX; 16]].map(InviteId::from_bytes);
        self.invites
            .range((channel_id, first)..=(channel_id, last))
            .map(|(_, invite_id)| *invite_id)
    }

    /// Reports whether the edge can take what a change adds. What the same change removes counts
    /// as well, because the edge may store that later.
    #[must_use]
    pub fn has_room_for(&self, delta: &EdgeDelta) -> bool {
        let is_new = |record: &&ProjectionRecord| !self.holds(record);
        let added = delta.upserts.iter().filter(is_new).count();
        self.entry_count().saturating_add(added) <= MAX_EDGE_ENTRIES
    }

    /// The keys of all entries, in the order of a snapshot.
    pub fn keys(&self) -> impl Iterator<Item = ProjectionKey> + '_ {
        let sessions = self
            .sessions
            .iter()
            .map(|user| ProjectionKey::session(*user));
        let channels = self
            .channels
            .iter()
            .map(|channel| ProjectionKey::channel_detail(*channel));
        let memberships = self
            .memberships
            .iter()
            .map(|(channel, user)| ProjectionKey::membership(*channel, *user));
        let invites = self
            .invites
            .iter()
            .map(|(channel, invite)| ProjectionKey::invite(*channel, *invite));
        let accounts = self
            .accounts
            .iter()
            .map(|account| ProjectionKey::account(*account));
        sessions
            .chain(channels)
            .chain(memberships)
            .chain(invites)
            .chain(accounts)
    }

    pub(super) fn insert(&mut self, record: &ProjectionRecord) {
        match record {
            ProjectionRecord::Session(record) => {
                self.sessions.insert(record.user_id);
            }
            ProjectionRecord::ChannelDetail(record) => {
                self.channels.insert(record.channel_id);
            }
            ProjectionRecord::Membership(record) => {
                self.memberships.insert((record.channel_id, record.user_id));
            }
            ProjectionRecord::Invite(record) => {
                self.invites.insert((record.channel_id, record.invite_id));
            }
            ProjectionRecord::Account(record) => {
                self.accounts.insert(record.account_id);
            }
        }
    }

    pub(super) fn remove(&mut self, key: &ProjectionKey) -> bool {
        let Some(leading) = key.primary().get(..16) else {
            return match key.kind() {
                ProjectionKey::ACCOUNT => self.remove_account(key.primary()),
                _ => false,
            };
        };
        let Ok(leading) = <[u8; 16]>::try_from(leading) else {
            return false;
        };
        match key.kind() {
            ProjectionKey::SESSION => self.sessions.remove(&UserId::from_bytes(leading)),
            ProjectionKey::CHANNEL_DETAIL => self
                .channels
                .remove(&ChannelInstanceId::from_bytes(leading)),
            ProjectionKey::MEMBERSHIP => {
                let Some(user) = trailing_id(key.primary()) else {
                    return false;
                };
                self.memberships.remove(&(
                    ChannelInstanceId::from_bytes(leading),
                    UserId::from_bytes(user),
                ))
            }
            ProjectionKey::INVITE => {
                let Some(invite) = trailing_id(key.primary()) else {
                    return false;
                };
                self.invites.remove(&(
                    ChannelInstanceId::from_bytes(leading),
                    InviteId::from_bytes(invite),
                ))
            }
            ProjectionKey::ACCOUNT => self.remove_account(key.primary()),
            _ => false,
        }
    }

    fn remove_account(&mut self, primary: &[u8]) -> bool {
        AccountId::parse_wire_bytes(primary)
            .ok()
            .is_some_and(|account| self.accounts.remove(&account))
    }
}

fn trailing_id(primary: &[u8]) -> Option<[u8; 16]> {
    primary.get(16..32)?.try_into().ok()
}

/// What a change means for one edge: its events, and how its entries change.
#[derive(Clone, Eq, PartialEq)]
pub struct EdgeDelta {
    /// The edge.
    pub target: ServerId,
    /// The events in the order in which the edge gets them.
    pub events: Vec<ProjectedEvent>,
    /// The entries that are new or different.
    pub upserts: Vec<ProjectionRecord>,
    /// The entries that go.
    pub removals: Vec<ProjectionKey>,
}

impl EdgeDelta {
    pub(super) fn empty(target: ServerId) -> Self {
        Self {
            target,
            events: Vec::new(),
            upserts: Vec::new(),
            removals: Vec::new(),
        }
    }
}

#[derive(Default)]
struct StandingDelta {
    upserts: Vec<ProjectionRecord>,
    removals: Vec<ProjectionKey>,
}

/// The memberships that are new or different, and the users that are members no more. Both lists
/// are in the order of the users.
fn changed_memberships<'a>(
    before: &[DurableMembership],
    after: &'a [DurableMembership],
) -> (Vec<&'a DurableMembership>, Vec<UserId>) {
    let mut before = before.iter().peekable();
    let (mut changed, mut gone) = (Vec::new(), Vec::new());
    for membership in after {
        while let Some(old) = before.next_if(|old| old.user_id < membership.user_id) {
            gone.push(old.user_id);
        }
        if before.next_if(|old| old.user_id == membership.user_id) != Some(membership) {
            changed.push(membership);
        }
    }
    gone.extend(before.map(|old| old.user_id));
    (changed, gone)
}

impl Derivation<'_> {
    /// Works out how the entries of an edge change. It only looks at what the plan has touched.
    pub(super) fn standing_delta(
        &self,
        edge: ServerId,
    ) -> (Vec<ProjectionRecord>, Vec<ProjectionKey>) {
        let mut delta = StandingDelta::default();
        self.session_standing(edge, &mut delta);
        for channel_id in &self.touched_channels {
            let entitled = self.entitled_after(edge, *channel_id);
            self.detail_standing(edge, *channel_id, entitled, &mut delta);
            self.membership_standing(edge, *channel_id, &mut delta);
            self.invite_standing(edge, *channel_id, entitled, &mut delta);
        }
        self.account_standing(edge, &mut delta);
        (delta.upserts, delta.removals)
    }

    fn session_standing(&self, edge: ServerId, delta: &mut StandingDelta) {
        let standing = self.index.edges.get(&edge);
        for user_id in &self.touched_users {
            let was_home = standing.is_some_and(|standing| standing.holds_session(*user_id));
            match self.view.post_session(*user_id) {
                Some(session) if session.home_server_id == edge => {
                    let label = self.label_of(session.account_id);
                    delta
                        .upserts
                        .push(ProjectionRecord::Session(session_record_from(
                            &session, label,
                        )));
                }
                _ if was_home => delta.removals.push(ProjectionKey::session(*user_id)),
                _ => {}
            }
        }
    }

    fn detail_standing(
        &self,
        edge: ServerId,
        channel_id: ChannelInstanceId,
        entitled: bool,
        delta: &mut StandingDelta,
    ) {
        match self.detail(channel_id) {
            Some(detail) if entitled => delta.upserts.push(ProjectionRecord::ChannelDetail(detail)),
            _ if self.entitled_before(edge, channel_id) => {
                delta
                    .removals
                    .push(ProjectionKey::channel_detail(channel_id));
            }
            _ => {}
        }
    }

    /// Only what the plan changes. A channel can have very many members.
    fn membership_standing(
        &self,
        edge: ServerId,
        channel_id: ChannelInstanceId,
        delta: &mut StandingDelta,
    ) {
        let before = self.view.pre_channel(channel_id);
        let before = before.map_or_else(Vec::new, |channel| channel.memberships);
        let after = self.view.post_channel(channel_id);
        let after = after
            .as_deref()
            .map_or(&[][..], |channel| &channel.memberships);
        let (changed, gone) = changed_memberships(&before, after);
        for membership in changed {
            if self.home_of(membership.user_id) == Some(edge) {
                let record = membership_record(channel_id, membership);
                delta.upserts.push(ProjectionRecord::Membership(record));
            }
        }
        let standing = self.index.edges.get(&edge);
        for user_id in gone {
            let key = (channel_id, user_id);
            if standing.is_some_and(|standing| standing.memberships.contains(&key)) {
                let key = ProjectionKey::membership(channel_id, user_id);
                delta.removals.push(key);
            }
        }
    }

    fn invite_standing(
        &self,
        edge: ServerId,
        channel_id: ChannelInstanceId,
        entitled: bool,
        delta: &mut StandingDelta,
    ) {
        let post_invites = if entitled {
            self.hosted_invites(edge, channel_id)
        } else {
            BTreeMap::new()
        };
        let standing = self.index.edges.get(&edge);
        for (invite_id, record) in &post_invites {
            // An invitation never changes.
            if !standing.is_some_and(|standing| standing.holds_invite(channel_id, *invite_id)) {
                delta.upserts.push(ProjectionRecord::Invite(*record));
            }
        }
        if let Some(standing) = standing {
            for invite_id in standing.invites_to(channel_id) {
                if !post_invites.contains_key(&invite_id) {
                    delta
                        .removals
                        .push(ProjectionKey::invite(channel_id, invite_id));
                }
            }
        }
    }

    fn account_standing(&self, edge: ServerId, delta: &mut StandingDelta) {
        let standing = self.index.edges.get(&edge);
        for account_id in &self.touched_accounts {
            let hosting = self
                .hosting_edges(Principal::Account(*account_id))
                .contains(&edge);
            let held = standing.is_some_and(|standing| standing.holds_account(*account_id));
            match self.account_record(*account_id) {
                Some(record) if hosting => delta.upserts.push(ProjectionRecord::Account(record)),
                _ if held => delta.removals.push(ProjectionKey::account(*account_id)),
                _ => {}
            }
        }
    }
}
