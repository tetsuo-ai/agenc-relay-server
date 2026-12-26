//! Rosters, and the links with which new devices get into them.

use std::collections::BTreeMap;

use agenc_relay_conversations::Encoded as _;
use agenc_relay_conversations::identity::{Delivery, KnownRoster, Principal, Roster, roster_hash};
use agenc_relay_conversations::limits::MAX_ROSTER_BYTES;
use agenc_relay_conversations::link::LinkApproved;
use agenc_relay_conversations::service::{
    Failure, GetRosters, Notice, Operation as _, PutRoster, RosterEntries, RosterEntry, fit,
};
use agenc_relay_storage::{ReadPlan, TableId};

use super::{Change, Next, Reading, Rows, Step, done, read};
use crate::conversations::ConversationService;
use crate::conversations::update::Audience;
use crate::conversations::view::View;
use crate::state_core::StateCoreContext;
use crate::state_core::durable::KeyDeriver;
use crate::{RuntimeError, rosters};

impl ConversationService {
    /// Installs a roster if it is newer than the one that the relay has. For that it needs the
    /// other one, which it had at the number in `installed`. If the roster comes with the approval
    /// of a link, the link has to be there.
    pub(super) fn compare_roster(
        &mut self,
        context: &StateCoreContext,
        request: &PutRoster,
        roster: Box<Roster>,
        installed: Option<(u64, Rows)>,
    ) -> Next {
        if let Some(approved) = &request.approved
            && !self.links.has(approved.link, context.now())
        {
            return Err(Failure::NotFound.into());
        }
        let view = View::of(context);
        let id = roster.principal().account;
        let account = view.domain.account(id).ok_or(Failure::NotFound)?;
        let key = KeyDeriver::account_key(id)?;
        let number = account.roster_number();
        let hash = match installed {
            Some((read, mut rows)) if read == number => {
                rows.take(&key).map(|encoded| roster_hash(&encoded))
            }
            _ if context.index().holds(TableId::Roster, &key) => {
                let plan = ReadPlan::exact(TableId::Roster, key);
                return read(plan, MAX_ROSTER_BYTES, Reading::Installed(roster, number));
            }
            _ => None,
        };
        let known = KnownRoster {
            root: *account.root(),
            number,
            hash,
        };
        let delivery = roster.compare_at_relay(&known, request.replaces, view.now.get());
        let delivery = delivery.map_err(Failure::from)?;
        let mut change = Change::default();
        let approved = request.approved.clone();
        change.then.approved = approved.map(|approved| (roster.clone(), approved));
        if delivery == Delivery::Newer {
            let (plan, row) = rosters::install(view.domain, &roster)?;
            change.plan = Some(plan);
            change.update.put_record(row);
        }
        let answer = PutRoster::encode_answer(&Ok(()))?;
        Ok(Step::Change(Box::new(change), answer))
    }

    /// The link of a new device is approved: the device hears of it.
    pub(in crate::conversations) fn approve(
        &mut self,
        context: &mut StateCoreContext,
        roster: &Roster,
        approved: LinkApproved,
    ) {
        if let Some(user) = self.links.approve(roster, approved)
            && let Ok(notice) = Notice::Changed.encode()
        {
            context
                .conversations_mut()
                .tell(Audience::session(user), notice.into());
        }
    }
}

/// Looks up which rosters the client gets. An entry is missing until storage has read its roster.
pub(super) fn begin_rosters(
    context: &StateCoreContext,
    caller: &Principal,
    request: &GetRosters,
) -> Next {
    let view = View::of(context);
    let accounts = request.accounts.iter().map(|known| known.account);
    let visible = view.visible(accounts, caller);
    let mut entries = Vec::with_capacity(request.accounts.len());
    let mut keys = Vec::new();
    for known in &request.accounts {
        let key = KeyDeriver::account_key(known.account)?;
        let account = view.domain.account(known.account);
        let account = account.filter(|_| visible.contains(&known.account));
        let number = account.map_or(0, |account| account.roster_number());
        // An account with a new root key still has the number, but no roster.
        entries.push(
            if number == 0 || !context.index().holds(TableId::Roster, &key) {
                Some(RosterEntry::None)
            } else if number == known.known {
                Some(RosterEntry::Unchanged)
            } else {
                keys.push(key);
                None
            },
        );
    }
    if keys.is_empty() {
        return finish_rosters(request, entries, Rows(BTreeMap::new()));
    }
    keys.sort_unstable();
    keys.dedup();
    let bytes = keys.len() * MAX_ROSTER_BYTES;
    let plan = ReadPlan::exact_keys(TableId::Roster, keys).map_err(RuntimeError::from)?;
    read(plan, bytes, Reading::Rosters(entries))
}

pub(super) fn finish_rosters(
    request: &GetRosters,
    entries: Vec<Option<RosterEntry>>,
    rows: Rows,
) -> Next {
    let mut list = Vec::with_capacity(entries.len());
    for (known, entry) in request.accounts.iter().zip(entries) {
        let row = rows.0.get(&KeyDeriver::account_key(known.account)?);
        let read = || row.map_or(RosterEntry::None, |row| RosterEntry::Roster(row.clone()));
        list.push(entry.unwrap_or_else(read));
    }
    done::<GetRosters>(Ok(RosterEntries { entries: fit(list) }))
}
