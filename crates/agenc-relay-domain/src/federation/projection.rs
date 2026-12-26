//! What each edge learns of a change: the events that it gets, and what its copy holds after them.
//!
//! An edge learns only what its own people may see. The coordinator works this out before it stores
//! the change, because the events for the edges are stored together with it. Nothing here looks at
//! a state that already has the change: `overlay` lays what the plan writes over the state before
//! it.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};

use agenc_relay_types::{
    AccountId, ChannelInstanceId, Revision, SNAPSHOT_ENTRIES, ServerId, UserId,
};

use crate::federation::record::{
    ActorView, ChannelDetailRecord, InviteRemovalKind, ProjectedEvent, ProjectionRecord,
    SessionHideKind, SourceView, generic_reason, session_hide_kind,
};
use crate::{
    CanonicalCommand, CanonicalCommandView, DomainError, DomainEvent, DomainState, DurableSession,
    MutationPlan, Principal,
};

mod accounts;
mod channels;
mod cut;
mod messages;
mod overlay;
mod reach;
mod records;
mod sessions;
mod standing;

use cut::CutView;
use overlay::Overlay;
pub(super) use records::{
    MODE_BIT_INVITE_ONLY, MODE_BIT_MODERATED, MODE_BIT_PRIVATE, MODE_BIT_SECRET,
    MODE_BIT_TOPIC_PROTECTED,
};
pub use records::{channel_detail_from, session_record_from, simple_mode_bits};
pub use standing::{EdgeDelta, EdgeStanding};

/// The most entries that one edge can have.
pub const MAX_EDGE_ENTRIES: usize = SNAPSHOT_ENTRIES as usize;

/// What a plan alone cannot express: who makes the change, and why.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct MutationContext {
    /// The acting user for topic, mode, kick and invite events.
    pub actor: Option<UserId>,
    /// The client-supplied reason for a part or a kick.
    pub reason: Option<String>,
    /// Whether `Parted` events represent kicks by `actor`.
    pub kicked: bool,
    /// Why sessions end that no change of their account and no newer session
    /// of their device closes. Without a value their connections were lost.
    pub hide_kind: Option<SessionHideKind>,
    /// What each client that quits has said, or why its connection has ended.
    pub last_words: BTreeMap<UserId, String>,
    /// The resolved User ID of an invite's named nickname target.
    pub named_target: Option<UserId>,
    /// Validated client-only tags of an accepted message, sorted by key.
    pub client_tags: Vec<(String, String)>,
}

impl MutationContext {
    /// Describes `command` of `actor`, except for the tags of a message.
    #[must_use]
    pub fn of_command(state: &DomainState, actor: UserId, command: &CanonicalCommand) -> Self {
        let mut context = Self {
            actor: Some(actor),
            ..Self::default()
        };
        let reason = match command.view() {
            CanonicalCommandView::Part(_, reason) => reason,
            CanonicalCommandView::Kick(_, _, reason) => {
                context.kicked = true;
                reason
            }
            CanonicalCommandView::Invite(target, _) => {
                context.named_target = state.resolve_nickname(target);
                None
            }
            _ => None,
        };
        context.reason = reason.map(|reason| reason.as_str().to_owned());
        context
    }

    /// Describes the end of sessions.
    #[must_use]
    pub fn of_ends(kind: SessionHideKind) -> Self {
        Self {
            hide_kind: Some(kind),
            ..Self::default()
        }
    }

    /// Why the session of `user` ends with a plan that has these events, and what others read about
    /// it. The plan itself shows the reason, except for a session that ends by itself.
    #[must_use]
    pub fn end_of(&self, user: UserId, events: &[DomainEvent]) -> (SessionHideKind, &str) {
        let kind = session_hide_kind(events)
            .or(self.hide_kind)
            .unwrap_or(SessionHideKind::TransportLost);
        let reason = match kind {
            SessionHideKind::ClientQuit => self.last_words.get(&user).map_or("", String::as_str),
            kind => generic_reason(kind),
        };
        (kind, reason)
    }
}

/// What one change means for the edges, in the order of their Server IDs.
#[derive(Clone, Default, Eq, PartialEq)]
pub struct MutationProjection {
    /// The edges that the change concerns.
    pub edges: Vec<EdgeDelta>,
}

/// An event for one edge, with the number of the event of the plan that it comes from.
struct Emission {
    target_index: u16,
    edge: ServerId,
    event: ProjectedEvent,
}

/// What every edge has of the state.
pub struct CoordinatorProjection {
    local_server_id: ServerId,
    edges: BTreeMap<ServerId, EdgeStanding>,
}

impl CoordinatorProjection {
    /// Creates the index of the coordinator with this ID.
    #[must_use]
    pub fn new(local_server_id: ServerId) -> Self {
        Self {
            local_server_id,
            edges: BTreeMap::new(),
        }
    }

    /// Returns what an edge has.
    #[must_use]
    pub fn edge(&self, edge: ServerId) -> Option<&EdgeStanding> {
        self.edges.get(&edge)
    }

    /// Takes over a stored entry of an edge.
    pub fn restore_key(&mut self, edge: ServerId, record: &ProjectionRecord) {
        self.edges.entry(edge).or_default().insert(record);
    }

    /// Takes over what a change means for the edges, once it is stored.
    pub fn apply(&mut self, projection: &MutationProjection) {
        for delta in &projection.edges {
            let standing = self.edges.entry(delta.target).or_default();
            for key in &delta.removals {
                standing.remove(*key);
            }
            for record in &delta.upserts {
                standing.insert(record);
            }
        }
    }

    /// All that an edge may know of a state, in the order of kind and key. An edge that has had
    /// every change up to this state has the same.
    #[must_use]
    pub fn standing_of(domain: &DomainState, edge: ServerId) -> Vec<ProjectionRecord> {
        let view = CutView::new(domain, edge);
        let mut records = Vec::new();
        view.sessions(&mut records);
        view.channels(&mut records);
        view.memberships(&mut records);
        view.invites(&mut records);
        view.accounts(&mut records);
        records.sort_unstable_by_key(ProjectionRecord::key);
        records
    }

    /// Replaces what an edge has by a new copy.
    pub fn install_edge(&mut self, edge: ServerId, records: &[ProjectionRecord]) {
        let mut standing = EdgeStanding::default();
        for record in records {
            standing.insert(record);
        }
        self.edges.insert(edge, standing);
    }

    /// Works out what a plan means for the edges. It has been made for the state `base` and is not
    /// applied yet.
    pub fn derive(
        &self,
        base: &DomainState,
        plan: &MutationPlan,
        context: &MutationContext,
    ) -> Result<MutationProjection, DomainError> {
        if plan.expected_revision() != base.revision() {
            return Err(DomainError::StaleRevision);
        }
        let view = Overlay::new(base, plan);
        let mut derivation = Derivation {
            index: self,
            view,
            plan,
            context,
            emissions: Vec::new(),
            touched_channels: BTreeSet::new(),
            touched_users: BTreeSet::new(),
            touched_accounts: BTreeSet::new(),
            hidden_principals: BTreeSet::new(),
        };
        for (position, event) in plan.events().iter().enumerate() {
            let target_index = u16::try_from(position).map_err(|_| DomainError::LimitExceeded)?;
            derivation.project_event(target_index, event);
        }
        Ok(derivation.finish())
    }
}

/// The work on one plan: the events so far, and everything that it touched.
struct Derivation<'a> {
    index: &'a CoordinatorProjection,
    view: Overlay<'a>,
    plan: &'a MutationPlan,
    context: &'a MutationContext,
    emissions: Vec<Emission>,
    touched_channels: BTreeSet<ChannelInstanceId>,
    touched_users: BTreeSet<UserId>,
    touched_accounts: BTreeSet<AccountId>,
    /// Edges that were already told to forget their invitations of a principal.
    hidden_principals: BTreeSet<(ServerId, Principal)>,
}

impl Derivation<'_> {
    fn resulting_revision(&self) -> Revision {
        self.plan.resulting_revision()
    }

    fn emit(&mut self, target_index: u16, edge: ServerId, event: ProjectedEvent) {
        if edge == self.index.local_server_id {
            return;
        }
        self.emissions.push(Emission {
            target_index,
            edge,
            event,
        });
    }

    fn home_of(&self, user_id: UserId) -> Option<ServerId> {
        self.view.home_of(user_id)
    }

    fn label_of(&self, account_id: Option<AccountId>) -> Option<crate::AccountLabelValue> {
        account_id.and_then(|account| {
            self.view
                .post_account(account)
                .and_then(|account| account.label.clone())
        })
    }

    /// The label after the change, or before it for an account it deletes.
    fn last_label(&self, account_id: AccountId) -> Option<crate::AccountLabelValue> {
        match self.view.post_account(account_id) {
            Some(account) => account.label.clone(),
            None => self.view.pre_account(account_id)?.label,
        }
    }

    fn source_view(&self, user_id: UserId) -> Option<SourceView> {
        let session = self
            .view
            .post_session(user_id)
            .map(Cow::into_owned)
            .or_else(|| self.view.pre_session(user_id))?;
        let account_label = session
            .account_id
            .and_then(|account| self.last_label(account));
        Some(SourceView {
            user_id,
            nickname: session.nickname,
            public_cloak: session.public_cloak,
            account_label,
        })
    }

    /// Edges with a local member in the channel after apply.
    fn member_edges(&self, channel_id: ChannelInstanceId) -> BTreeSet<ServerId> {
        self.view.reach(channel_id).after.clone()
    }

    /// Edges with a local member in the channel before apply.
    fn pre_member_edges(&self, channel_id: ChannelInstanceId) -> BTreeSet<ServerId> {
        self.view.reach(channel_id).before.clone()
    }

    /// Edges hosting the principal after apply.
    fn hosting_edges(&self, principal: Principal) -> BTreeSet<ServerId> {
        match principal {
            Principal::Guest(user_id) => self
                .view
                .post_session(user_id)
                .map(|session| session.home_server_id)
                .into_iter()
                .collect(),
            Principal::Account(account_id) => {
                self.view.sessions_of(account_id).into_values().collect()
            }
        }
    }

    fn entitled_after(&self, edge: ServerId, channel_id: ChannelInstanceId) -> bool {
        let Some(channel) = self.view.post_channel(channel_id) else {
            return false;
        };
        self.view.reach(channel_id).after.contains(&edge)
            || channel
                .invites
                .iter()
                .any(|invite| self.hosting_edges(invite.target).contains(&edge))
    }

    fn entitled_before(&self, edge: ServerId, channel_id: ChannelInstanceId) -> bool {
        self.index
            .edges
            .get(&edge)
            .is_some_and(|standing| standing.holds_channel(channel_id))
    }

    fn detail(&self, channel_id: ChannelInstanceId) -> Option<ChannelDetailRecord> {
        self.view
            .post_channel(channel_id)
            .map(|channel| channel_detail_from(&channel))
    }

    fn actor_view(&self) -> ActorView {
        ActorView(self.context.actor.and_then(|actor| self.source_view(actor)))
    }

    fn touch_channel(&mut self, channel_id: ChannelInstanceId) {
        self.touched_channels.insert(channel_id);
    }

    fn project_event(&mut self, index: u16, event: &DomainEvent) {
        match event {
            DomainEvent::SessionOpened(user) => self.project_session_opened(index, *user),
            DomainEvent::SessionHidden(user) => self.project_session_hidden(index, *user),
            DomainEvent::NicknameChanged(user) => self.project_nickname_changed(index, *user),
            DomainEvent::AwayChanged(user) => self.project_away_changed(index, *user),
            DomainEvent::DisplayNameChanged(user) => {
                self.project_display_name_changed(index, *user)
            }
            DomainEvent::Joined(channel, user) => self.project_joined(index, *channel, *user),
            DomainEvent::Parted(channel, user) => self.project_parted(index, *channel, *user),
            DomainEvent::ChannelCreated(channel) => self.touch_channel(*channel),
            DomainEvent::ChannelDestroyed(channel) => {
                self.project_channel_destroyed(index, *channel)
            }
            DomainEvent::TopicChanged(channel, _) => self.project_topic_changed(index, *channel),
            DomainEvent::ChannelModesChanged(channel) => {
                self.project_modes_changed(index, *channel)
            }
            DomainEvent::MessageAccepted(message_id, sender) => {
                self.project_message(index, *message_id, *sender)
            }
            DomainEvent::InviteCreated(channel, invite) => {
                self.project_invite_created(index, *channel, *invite)
            }
            DomainEvent::InviteExpired(channel, invite) => {
                self.project_invite_removed(index, *channel, *invite, InviteRemovalKind::Expired);
                self.touch_channel(*channel);
            }
            DomainEvent::AccountUpdated(account) => self.project_account_updated(index, *account),
            DomainEvent::ChannelPolicyChanged(channel) => {
                self.project_policy_changed(index, *channel)
            }
            // An edge knows an account only through its sessions, and each
            // session that these changes close has its own event.
            DomainEvent::AccountCreated(_)
            | DomainEvent::AccountDeleted(_)
            | DomainEvent::AccountCredentialReplaced(_)
            | DomainEvent::AccountRootReplaced(_)
            | DomainEvent::DeviceDropped(_, _) => {}
        }
    }

    /// Adds the channels that come and go for whole edges, puts the events into order, and works
    /// out how the entries of each edge change.
    fn finish(mut self) -> MutationProjection {
        self.project_revision_carriers();
        self.project_entitlement_transitions();
        let emissions = std::mem::take(&mut self.emissions);
        let mut deltas = group_emissions(emissions);
        self.append_presence_changes(&mut deltas);
        let touched_edges: BTreeSet<ServerId> = deltas
            .keys()
            .copied()
            .chain(self.touched_edges())
            .filter(|edge| *edge != self.index.local_server_id)
            .collect();
        for edge in touched_edges {
            let (upserts, removals) = self.standing_delta(edge);
            if upserts.is_empty() && removals.is_empty() && !deltas.contains_key(&edge) {
                continue;
            }
            let delta = deltas.entry(edge).or_insert_with(|| EdgeDelta::empty(edge));
            delta.upserts = upserts;
            delta.removals = removals;
        }
        MutationProjection {
            edges: deltas.into_values().collect(),
        }
    }

    /// The positions of all events about a channel, including the ends of
    /// sessions that were in it.
    fn indices_for(&self, channel_id: ChannelInstanceId) -> impl Iterator<Item = u16> + '_ {
        self.emissions
            .iter()
            .filter(move |emission| match &emission.event {
                ProjectedEvent::SessionHidden { channels, .. } => {
                    channels.iter().any(|(left, _)| *left == channel_id)
                }
                event => event.subject_key().starts_with(channel_id.as_bytes()),
            })
            .map(|emission| emission.target_index)
    }

    fn first_index_for(&self, channel_id: ChannelInstanceId) -> u16 {
        self.indices_for(channel_id).min().unwrap_or(0)
    }

    fn last_index_for(&self, channel_id: ChannelInstanceId) -> u16 {
        self.indices_for(channel_id).max().unwrap_or(u16::MAX)
    }
}

/// Puts the events into the order in which an edge gets them, and gives each edge its own.
fn group_emissions(mut emissions: Vec<Emission>) -> BTreeMap<ServerId, EdgeDelta> {
    emissions.sort_by(|left, right| {
        left.target_index
            .cmp(&right.target_index)
            .then_with(|| left.event.phase().cmp(&right.event.phase()))
            .then_with(|| left.edge.as_bytes().cmp(right.edge.as_bytes()))
            .then_with(|| left.event.subject_key().cmp(&right.event.subject_key()))
    });
    let mut deltas: BTreeMap<ServerId, EdgeDelta> = BTreeMap::new();
    for emission in emissions {
        let delta = deltas
            .entry(emission.edge)
            .or_insert_with(|| EdgeDelta::empty(emission.edge));
        delta.events.push(emission.event);
    }
    deltas
}

fn principal_of(session: &DurableSession) -> Principal {
    session
        .account_id
        .map_or(Principal::Guest(session.user_id), Principal::Account)
}

#[cfg(test)]
#[path = "tests/projection.rs"]
mod tests;
