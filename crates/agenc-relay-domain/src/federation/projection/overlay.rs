//! The state before a plan and after it, without applying it.

use std::borrow::Cow;
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;

use agenc_relay_types::{AccountId, ChannelInstanceId, InviteId, ServerId, UserId};

use crate::{
    DomainState, DurableAccount, DurableChannel, DurableSession, DurableWrite, MutationPlan,
    Principal,
};

/// The state before a plan with what the plan writes laid over it.
pub(super) struct Overlay<'a> {
    pub(super) base: &'a DomainState,
    sessions: BTreeMap<UserId, Option<DurableSession>>,
    pub(super) channels: BTreeMap<ChannelInstanceId, Option<DurableChannel>>,
    accounts: BTreeMap<AccountId, Option<DurableAccount>>,
    /// The edges with members in the channels that were asked about.
    reaches: RefCell<BTreeMap<ChannelInstanceId, Rc<Reach>>>,
}

impl<'a> Overlay<'a> {
    pub(super) fn new(base: &'a DomainState, plan: &MutationPlan) -> Self {
        let mut overlay = Self {
            base,
            sessions: BTreeMap::new(),
            channels: BTreeMap::new(),
            accounts: BTreeMap::new(),
            reaches: RefCell::default(),
        };
        for write in plan.durable_writes() {
            overlay.lay(write);
        }
        overlay
    }

    fn lay(&mut self, write: &DurableWrite) {
        match write {
            DurableWrite::PutSession(session) => {
                self.sessions.insert(session.user_id, Some(session.clone()));
            }
            DurableWrite::DeleteSession(session_id) => {
                if let Some(user_id) = self.base.session_ids.get(session_id) {
                    self.sessions.insert(*user_id, None);
                }
            }
            DurableWrite::PutChannel(channel) => {
                self.channels
                    .insert(channel.channel_id, Some(channel.clone()));
            }
            DurableWrite::DeleteChannel { channel_id, .. } => {
                self.channels.insert(*channel_id, None);
            }
            DurableWrite::PutAccount(account) => {
                self.accounts
                    .insert(account.account_id, Some(account.clone()));
            }
            DurableWrite::DeleteAccount(account_id) => {
                self.accounts.insert(*account_id, None);
            }
        }
    }

    pub(super) fn pre_session(&self, user_id: UserId) -> Option<DurableSession> {
        self.base.durable_session(user_id)
    }

    pub(super) fn post_session(&self, user_id: UserId) -> Option<Cow<'_, DurableSession>> {
        match self.sessions.get(&user_id) {
            Some(Some(session)) => Some(Cow::Borrowed(session)),
            Some(None) => None,
            None => self.base.durable_session(user_id).map(Cow::Owned),
        }
    }

    /// The home of a session, also of one that the plan ends.
    pub(super) fn home_of(&self, user_id: UserId) -> Option<ServerId> {
        let opened = self.sessions.get(&user_id).and_then(Option::as_ref);
        opened
            .map(|session| session.home_server_id)
            .or_else(|| self.base.home_of(user_id))
    }

    /// The sessions of an account after the plan, each with its home.
    pub(super) fn sessions_of(&self, account_id: AccountId) -> BTreeMap<UserId, ServerId> {
        let mut sessions = BTreeMap::new();
        for user_id in self.base.users_for_account(account_id) {
            if !self.sessions.contains_key(&user_id) {
                sessions.extend(self.base.home_of(user_id).map(|home| (user_id, home)));
            }
        }
        for session in self.sessions.values().flatten() {
            if session.account_id == Some(account_id) {
                sessions.insert(session.user_id, session.home_server_id);
            }
        }
        sessions
    }

    /// The edges with a member in a channel. A plan asks for the same channel again and again.
    pub(super) fn reach(&self, channel_id: ChannelInstanceId) -> Rc<Reach> {
        if let Some(reach) = self.reaches.borrow().get(&channel_id) {
            return Rc::clone(reach);
        }
        let before: BTreeSet<ServerId> = self
            .base
            .channel(channel_id)
            .into_iter()
            .flat_map(|channel| channel.members())
            .filter_map(|user_id| self.home_of(user_id))
            .collect();
        let after = match self.channels.get(&channel_id) {
            Some(channel) => channel
                .iter()
                .flat_map(|channel| &channel.memberships)
                .filter_map(|membership| self.home_of(membership.user_id))
                .collect(),
            None => before.clone(),
        };
        let reach = Rc::new(Reach { before, after });
        let mut reaches = self.reaches.borrow_mut();
        reaches.insert(channel_id, Rc::clone(&reach));
        reach
    }

    pub(super) fn pre_channel(&self, channel_id: ChannelInstanceId) -> Option<DurableChannel> {
        self.base.durable_channel(channel_id)
    }

    pub(super) fn post_channel(
        &self,
        channel_id: ChannelInstanceId,
    ) -> Option<Cow<'_, DurableChannel>> {
        match self.channels.get(&channel_id) {
            Some(Some(channel)) => Some(Cow::Borrowed(channel)),
            Some(None) => None,
            None => self.pre_channel(channel_id).map(Cow::Owned),
        }
    }

    /// The invitations of an account after the plan, by channel.
    pub(super) fn invites_of(
        &self,
        account_id: AccountId,
    ) -> BTreeSet<(ChannelInstanceId, InviteId)> {
        let target = Principal::Account(account_id);
        let mut invites = BTreeSet::new();
        for (channel_id, channel) in &self.base.channels {
            if !self.channels.contains_key(channel_id) {
                let found = channel.invites.values();
                let found = found.filter(|invite| invite.target == target);
                invites.extend(found.map(|invite| (*channel_id, invite.invite_id)));
            }
        }
        for channel in self.channels.values().flatten() {
            let found = channel.invites.iter();
            let found = found.filter(|invite| invite.target == target);
            invites.extend(found.map(|invite| (channel.channel_id, invite.invite_id)));
        }
        invites
    }

    pub(super) fn pre_account(&self, account_id: AccountId) -> Option<DurableAccount> {
        self.base.durable_account(account_id)
    }

    pub(super) fn post_account(&self, account_id: AccountId) -> Option<Cow<'_, DurableAccount>> {
        match self.accounts.get(&account_id) {
            Some(Some(account)) => Some(Cow::Borrowed(account)),
            Some(None) => None,
            None => self.base.durable_account(account_id).map(Cow::Owned),
        }
    }
}

/// The edges with a member in a channel.
#[derive(Default)]
pub(super) struct Reach {
    pub(super) before: BTreeSet<ServerId>,
    pub(super) after: BTreeSet<ServerId>,
}
