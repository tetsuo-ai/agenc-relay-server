//! Everything that an edge may know, read from the live state for a new copy.

use std::collections::BTreeSet;

use agenc_relay_types::{AccountId, ServerId, UserId};

use super::records::{channel_detail_from, invite_record, membership_record, session_record_from};
use crate::federation::record::{AccountRecord, ProjectionRecord};
use crate::{DomainState, DurableChannel, DurableSession, Principal};

/// What the copy of an edge is read from: the sessions of the edge, sorted by their users, and all
/// channels.
pub(super) struct CutView<'a> {
    domain: &'a DomainState,
    sessions: Vec<DurableSession>,
    channels: Vec<DurableChannel>,
}

impl<'a> CutView<'a> {
    pub(super) fn new(domain: &'a DomainState, edge: ServerId) -> Self {
        let sessions = domain
            .session_user_ids()
            .filter(|user| domain.home_of(*user) == Some(edge))
            .filter_map(|user| domain.durable_session(user))
            .collect();
        Self {
            domain,
            sessions,
            channels: domain.durable_channels().collect(),
        }
    }

    fn is_home_of(&self, user: UserId) -> bool {
        self.sessions
            .binary_search_by_key(&user, |session| session.user_id)
            .is_ok()
    }

    fn hosts(&self, principal: Principal) -> bool {
        match principal {
            Principal::Guest(user) => self.is_home_of(user),
            Principal::Account(account) => self
                .domain
                .sessions_of(account)
                .any(|session| self.is_home_of(session.user_id)),
        }
    }

    fn entitled(&self, channel: &DurableChannel) -> bool {
        channel
            .memberships
            .iter()
            .any(|membership| self.is_home_of(membership.user_id))
            || channel
                .invites
                .iter()
                .any(|invite| self.hosts(invite.target))
    }

    pub(super) fn sessions(&self, records: &mut Vec<ProjectionRecord>) {
        for session in &self.sessions {
            let label = session
                .account_id
                .and_then(|account| self.domain.durable_account(account))
                .and_then(|account| account.label);
            records.push(ProjectionRecord::Session(session_record_from(
                session, label,
            )));
        }
    }

    pub(super) fn channels(&self, records: &mut Vec<ProjectionRecord>) {
        for channel in self
            .channels
            .iter()
            .filter(|channel| self.entitled(channel))
        {
            records.push(ProjectionRecord::ChannelDetail(channel_detail_from(
                channel,
            )));
        }
    }

    pub(super) fn memberships(&self, records: &mut Vec<ProjectionRecord>) {
        for channel in self
            .channels
            .iter()
            .filter(|channel| self.entitled(channel))
        {
            let memberships = channel.memberships.iter();
            for membership in memberships.filter(|member| self.is_home_of(member.user_id)) {
                let record = membership_record(channel.channel_id, membership);
                records.push(ProjectionRecord::Membership(record));
            }
        }
    }

    pub(super) fn invites(&self, records: &mut Vec<ProjectionRecord>) {
        for channel in &self.channels {
            let invites = channel.invites.iter();
            for invite in invites.filter(|invite| self.hosts(invite.target)) {
                let record = invite_record(channel.channel_id, invite);
                records.push(ProjectionRecord::Invite(record));
            }
        }
    }

    pub(super) fn accounts(&self, records: &mut Vec<ProjectionRecord>) {
        let sessions = self.sessions.iter();
        let hosted: BTreeSet<AccountId> =
            sessions.filter_map(|session| session.account_id).collect();
        for account_id in hosted {
            if let Some(account) = self.domain.durable_account(account_id) {
                records.push(ProjectionRecord::Account(AccountRecord {
                    account_id,
                    account_session_generation: account.session_generation,
                    account_revision: account.revision,
                }));
            }
        }
    }
}
