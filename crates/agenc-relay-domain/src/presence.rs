//! Which watchers learn that somebody came online or went offline.
//!
//! A `MONITOR` list names nicknames. A plan can change who holds a nickname
//! and what one session may see of another. Every watcher whose view of a
//! nickname differs before and after the plan is told, under the same rule
//! that answers `MONITOR S`, so a report never says more than that answer.

use std::collections::{BTreeMap, BTreeSet};

use agenc_relay_types::{AccountId, UserId};

use crate::model::{AccountState, DomainState, NicknameValue, SessionState};
use crate::projection::may_see;

/// The most different reports one plan gives.
///
/// Only a change of a whole account can exceed it: watchers of its sessions'
/// nicknames can hold any subset of them.
const MAX_REPORTS: usize = 64;

/// For each monitored nickname, the users whose `MONITOR` list holds it.
#[derive(Default)]
pub(crate) struct NicknameWatchers(BTreeMap<NicknameValue, BTreeSet<UserId>>);

impl NicknameWatchers {
    pub(crate) fn insert(&mut self, nickname: &NicknameValue, watcher: UserId) {
        if let Some(watchers) = self.0.get_mut(nickname) {
            watchers.insert(watcher);
        } else {
            self.0.insert(nickname.clone(), BTreeSet::from([watcher]));
        }
    }

    pub(crate) fn remove(&mut self, nickname: &NicknameValue, watcher: UserId) {
        let Some(watchers) = self.0.get_mut(nickname) else {
            return;
        };
        watchers.remove(&watcher);
        if watchers.is_empty() {
            self.0.remove(nickname);
        }
    }

    pub(crate) fn contains(&self, nickname: &NicknameValue, watcher: UserId) -> bool {
        self.0
            .get(nickname)
            .is_some_and(|watchers| watchers.contains(&watcher))
    }

    /// The number of list entries behind the index.
    pub(crate) fn len(&self) -> usize {
        self.0.values().map(BTreeSet::len).sum()
    }

    fn of(&self, nickname: &NicknameValue) -> impl Iterator<Item = UserId> + '_ {
        self.0.get(nickname).into_iter().flatten().copied()
    }
}

/// Watchers who learn that the same people went offline or came online.
#[derive(Clone, Eq, PartialEq)]
pub struct PresenceChange {
    /// The watchers in User-ID order.
    pub watchers: Vec<UserId>,
    /// The nicknames nobody the watchers may see holds any longer.
    pub offline: Vec<NicknameValue>,
    /// The nicknames somebody the watchers may see holds now.
    pub online: Vec<NicknameValue>,
}

/// The sessions and accounts a plan leaves behind: its own copies of what it
/// touches and the current ones of everything else.
pub(crate) struct PlannedState<'a> {
    pub(crate) current: &'a DomainState,
    pub(crate) copies: &'a DomainState,
    pub(crate) sessions: &'a BTreeSet<UserId>,
    pub(crate) accounts: &'a BTreeSet<AccountId>,
}

impl<'a> PlannedState<'a> {
    fn session(&self, user: UserId) -> Option<&'a SessionState> {
        let state = if self.sessions.contains(&user) {
            self.copies
        } else {
            self.current
        };
        let fenced = &self.current.fenced_federation_peers;
        state
            .sessions
            .get(&user)
            .filter(|session| !fenced.contains(&session.home_server_id))
    }

    fn account(&self, account: AccountId) -> Option<&'a AccountState> {
        let state = if self.accounts.contains(&account) {
            self.copies
        } else {
            self.current
        };
        state.accounts.get(&account)
    }

    fn holder(&self, nickname: &NicknameValue) -> Option<&'a SessionState> {
        let user = self
            .copies
            .nicknames
            .get(nickname)
            .or_else(|| self.current.nicknames.get(nickname))?;
        self.session(*user)
            .filter(|session| &session.nickname == nickname)
    }
}

/// Decides who learns what from one plan.
///
/// `subjects` are the sessions whose view of others, or others' view of them,
/// the plan can change.
pub(crate) fn presence_changes(
    planned: &PlannedState<'_>,
    subjects: &BTreeSet<UserId>,
) -> Vec<PresenceChange> {
    let mut reports = Reports {
        planned,
        by_watcher: BTreeMap::new(),
    };
    let current = planned.current;
    for user in subjects {
        let before = current.sessions.get(user);
        let after = planned.session(*user);
        let nicknames: BTreeSet<_> = before
            .into_iter()
            .chain(after)
            .map(SessionState::nickname)
            .collect();
        for nickname in nicknames {
            reports.compare(nickname, current.watchers.of(nickname));
        }
        for nickname in before
            .into_iter()
            .flat_map(SessionState::monitored_nicknames)
        {
            reports.compare(nickname, std::iter::once(*user));
        }
    }
    reports.into_changes()
}

/// What one watcher learns. Ordered, so that equal reports are found together.
#[derive(Default, Eq, Ord, PartialEq, PartialOrd)]
struct Report<'a> {
    offline: BTreeSet<&'a NicknameValue>,
    online: BTreeSet<&'a NicknameValue>,
}

struct Reports<'a> {
    planned: &'a PlannedState<'a>,
    by_watcher: BTreeMap<UserId, Report<'a>>,
}

impl<'a> Reports<'a> {
    /// Compares what each watcher sees under a nickname before and after the
    /// plan. Before it, sessions behind a fence still count: the plan that
    /// removes such a session is the one that reports it.
    fn compare(&mut self, nickname: &NicknameValue, watchers: impl Iterator<Item = UserId>) {
        let current = self.planned.current;
        let before = current
            .nicknames
            .get(nickname)
            .and_then(|user| current.sessions.get(user));
        let after = self.planned.holder(nickname);
        if before.is_none() && after.is_none() {
            return;
        }
        for user in watchers {
            let Some(watcher) = self.planned.session(user) else {
                continue;
            };
            let seen = before.filter(|person| {
                may_see(current.sessions.get(&user), person, |account| {
                    current.accounts.get(&account)
                })
            });
            let visible = after.filter(|person| {
                may_see(Some(watcher), person, |account| {
                    self.planned.account(account)
                })
            });
            match (seen, visible) {
                (Some(person), None) => {
                    let report = self.by_watcher.entry(user).or_default();
                    report.offline.insert(&person.nickname);
                }
                (None, Some(person)) => {
                    let report = self.by_watcher.entry(user).or_default();
                    report.online.insert(&person.nickname);
                }
                _ => {}
            }
        }
    }

    fn into_changes(self) -> Vec<PresenceChange> {
        let mut groups = BTreeMap::<Report<'a>, Vec<UserId>>::new();
        for (watcher, report) in self.by_watcher {
            groups.entry(report).or_default().push(watcher);
        }
        if groups.len() > MAX_REPORTS {
            groups = per_nickname(groups);
        }
        groups
            .into_iter()
            .map(|(report, watchers)| PresenceChange {
                watchers,
                offline: report.offline.into_iter().cloned().collect(),
                online: report.online.into_iter().cloned().collect(),
            })
            .collect()
    }
}

/// Splits reports so that their number depends on the nicknames alone.
fn per_nickname<'a>(
    groups: BTreeMap<Report<'a>, Vec<UserId>>,
) -> BTreeMap<Report<'a>, Vec<UserId>> {
    let mut split = BTreeMap::<Report<'a>, Vec<UserId>>::new();
    for (report, watchers) in groups {
        let offline = report.offline.into_iter().map(|nickname| Report {
            offline: BTreeSet::from([nickname]),
            online: BTreeSet::new(),
        });
        let online = report.online.into_iter().map(|nickname| Report {
            offline: BTreeSet::new(),
            online: BTreeSet::from([nickname]),
        });
        for single in offline.chain(online) {
            split.entry(single).or_default().extend(&watchers);
        }
    }
    for watchers in split.values_mut() {
        watchers.sort_unstable();
    }
    split
}
