//! Devices that wait to be accepted into an account (section 5). Nothing of it is stored.

use std::collections::BTreeMap;

use agenc_relay_conversations::identity::Roster;
use agenc_relay_conversations::limits::{LINK_SECONDS, MAX_OPEN_LINKS};
use agenc_relay_conversations::link::{ApprovedLink, LinkApproved, LinkId};
use agenc_relay_conversations::service::{Answer, Failure, Link, LinkOpen};
use agenc_relay_types::{MonotonicTick, UserId};

/// The open links.
#[derive(Default)]
pub(super) struct Links {
    all: BTreeMap<LinkId, Entry>,
    /// The link that a session has opened.
    of_session: BTreeMap<UserId, LinkId>,
}

struct Entry {
    open: LinkOpen,
    /// The session of the new device.
    user: UserId,
    until: MonotonicTick,
    approved: Option<Box<ApprovedLink>>,
}

impl Links {
    /// Opens a link for a new device. The device may ask again from another session, for example
    /// after it lost its connection.
    pub(super) fn open(
        &mut self,
        user: UserId,
        request: &LinkOpen,
        now: MonotonicTick,
    ) -> Answer<()> {
        self.forget_old(now);
        let approved = match self.all.get(&request.link) {
            Some(known) if known.open != *request => return Err(Failure::Conflict),
            Some(known) => known.approved.clone(),
            None => None,
        };
        let until = now
            .checked_add(LINK_SECONDS * 1_000)
            .map_err(|_| Failure::Unavailable)?;
        if let Some(earlier) = self.of_session.remove(&user) {
            self.all.remove(&earlier);
        }
        if let Some(known) = self.all.remove(&request.link) {
            self.of_session.remove(&known.user);
        }
        if self.all.len() >= MAX_OPEN_LINKS {
            return Err(Failure::Limit);
        }
        self.of_session.insert(user, request.link);
        self.all.insert(
            request.link,
            Entry {
                open: request.clone(),
                user,
                until,
                approved,
            },
        );
        Ok(())
    }

    pub(super) fn get(&mut self, link: LinkId, now: MonotonicTick) -> Answer<Link> {
        self.forget_old(now);
        let known = self.all.get(&link).ok_or(Failure::NotFound)?;
        Ok(Link {
            request: known.open.request.clone(),
            request_mac: known.open.request_mac,
            approved: known.approved.as_deref().cloned(),
        })
    }

    pub(super) fn has(&mut self, link: LinkId, now: MonotonicTick) -> bool {
        self.forget_old(now);
        self.all.contains_key(&link)
    }

    /// An old device has added the new one to the roster. Returns the session that waits for that.
    pub(super) fn approve(&mut self, roster: &Roster, approved: LinkApproved) -> Option<UserId> {
        let known = self.all.get_mut(&approved.link)?;
        known.approved = Some(Box::new(ApprovedLink::new(roster, approved)));
        Some(known.user)
    }

    /// How many devices wait to be accepted.
    pub(super) fn waiting(&self, now: MonotonicTick) -> usize {
        let is_waiting = |link: &&Entry| link.approved.is_none() && link.until > now;
        self.all.values().filter(is_waiting).count()
    }

    fn forget_old(&mut self, now: MonotonicTick) {
        self.all.retain(|_, link| link.until > now);
        let all = &self.all;
        self.of_session.retain(|_, link| all.contains_key(link));
    }
}
