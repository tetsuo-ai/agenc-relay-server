//! The end of sessions. Each one is stored, and many with each batch if there are many: when a lot
//! of connections break at the same time, and when the relay starts again after a crash.

use std::collections::{BTreeSet, VecDeque};

use agenc_relay_domain::federation::{MutationContext, SessionHideKind};
use agenc_relay_domain::{DepartureReason, DomainState, SessionState};
use agenc_relay_types::{ControlPolicy, UserId};

use super::RegistrationRouter;
use crate::mutation_render::render_ended_sessions;
use crate::state_core::StateCoreContext;
use crate::state_core::session::MAX_ENDED;

/// A session that is over and still has to be deleted.
struct EndedSession {
    user: UserId,
    kind: SessionHideKind,
    /// What its client has said, or why its connection has ended.
    last_words: Option<String>,
}

/// The sessions that still have to be deleted, in the order in which they have ended.
pub(super) struct EndedSessions {
    waiting: VecDeque<EndedSession>,
    /// How many of them the next batch may have.
    at_once: usize,
    /// How many the batch has that is staged or with storage.
    staged: usize,
}

impl EndedSessions {
    pub(super) const fn new() -> Self {
        Self {
            waiting: VecDeque::new(),
            at_once: MAX_ENDED,
            staged: 0,
        }
    }

    /// What the next batch ends: the first sessions that have ended for the same kind of reason.
    fn next(&mut self, domain: &DomainState) -> Option<(BTreeSet<UserId>, MutationContext)> {
        let is_open = |ended: &EndedSession| domain.session(ended.user).is_some();
        while self.waiting.front().is_some_and(|ended| !is_open(ended)) {
            self.waiting.pop_front();
        }
        let kind = self.waiting.front()?.kind;
        let next = self
            .waiting
            .iter()
            .take_while(|ended| ended.kind == kind)
            .filter(|ended| is_open(ended))
            .take(self.at_once);
        let mut users = BTreeSet::new();
        let mut mutation = MutationContext::of_ends(kind);
        for EndedSession {
            user, last_words, ..
        } in next
        {
            users.insert(*user);
            let last_words = last_words.clone().map(|words| (*user, words));
            mutation.last_words.extend(last_words);
        }
        Some((users, mutation))
    }

    /// Storage has taken a batch. The next one may be larger.
    pub(super) fn batch_applied(&mut self) {
        if std::mem::take(&mut self.staged) > 0 {
            self.at_once = self.at_once.saturating_mul(2).min(MAX_ENDED);
        }
    }

    pub(super) fn batch_rejected(&mut self) {
        let size = std::mem::take(&mut self.staged);
        if size > 0 {
            self.refused(size);
        }
    }

    /// The next batch is smaller, in case this one was too large. A session that was refused although
    /// it was alone waits behind the others.
    fn refused(&mut self, size: usize) {
        self.at_once = (size / 2).max(1);
        if size == 1 {
            let refused = self.waiting.pop_front();
            self.waiting.extend(refused);
        }
    }

    #[cfg(test)]
    pub(super) fn is_empty(&self) -> bool {
        self.waiting.is_empty()
    }
}

impl RegistrationRouter {
    /// Ends the session of a client that has left with these words, or whose connection has ended
    /// for this reason.
    pub(super) fn client_left(
        &mut self,
        context: &mut StateCoreContext,
        user: UserId,
        words: &str,
    ) {
        self.ended.waiting.push_back(EndedSession {
            user,
            kind: SessionHideKind::ClientQuit,
            last_words: Some(last_words(words)),
        });
        self.end_sessions(context);
    }

    /// Ends the session of a user of an edge for an operator. `false` if there is none.
    pub(super) fn remove_user_of_edge(
        &mut self,
        context: &mut StateCoreContext,
        user: UserId,
    ) -> bool {
        let session = context.domain().session(user);
        let home = session.map(SessionState::home_server_id);
        if home.is_none_or(|home| home == self.config.server_id) {
            return false;
        }
        self.ended.waiting.push_back(EndedSession {
            user,
            kind: SessionHideKind::OperatorRemoved,
            last_words: None,
        });
        self.end_sessions(context);
        true
    }

    /// Ends the sessions that suspended accounts have on edges. The last run may have stored a
    /// suspension and not come to them.
    pub(super) fn remove_suspended(&mut self, context: &mut StateCoreContext) {
        let Ok(now) = context.utc_now() else {
            return;
        };
        let domain = context.domain();
        let is_suspended = |user: &UserId| {
            let account = domain.session(*user).and_then(SessionState::account_id);
            account.is_some_and(|account| domain.account_is_suspended(account, now))
        };
        let users: Vec<UserId> = domain.session_user_ids().filter(is_suspended).collect();
        for user in users {
            self.remove_user_of_edge(context, user);
        }
    }

    /// Finds out who was connected when the last run stopped. The clients of edges may still be.
    pub(super) fn find_lost_sessions(&mut self, context: &StateCoreContext) {
        let domain = context.domain();
        let is_lost = |user: &UserId| {
            let home = domain.session(*user).map(SessionState::home_server_id);
            self.federation.is_none() || home == Some(self.config.server_id)
        };
        let lost = domain.session_user_ids().filter(is_lost);
        self.ended.waiting.extend(lost.map(|user| EndedSession {
            user,
            kind: SessionHideKind::TransportLost,
            last_words: None,
        }));
    }

    /// Deletes the sessions that are over, as soon as storage is free. Each batch leads to the next
    /// one, and the lines of clients wait meanwhile, so everybody can come back under the same
    /// nickname.
    pub(super) fn end_sessions(&mut self, context: &mut StateCoreContext) {
        while !context.is_storing()
            && let Some((users, mutation)) = self.ended.next(context.domain())
        {
            let size = users.len();
            // If storage refuses several, fewer come next. When it refuses one, there is a pause.
            let is_staged = if size > 1 {
                stage(context, users, mutation)
            } else if let Some(is_staged) =
                context.tidy_up(|context| stage(context, users, mutation))
            {
                is_staged
            } else {
                return;
            };
            if is_staged {
                self.ended.staged = size;
                return;
            }
            self.ended.refused(size);
            if size == 1 {
                return;
            }
        }
    }
}

/// Hands the end of these sessions to storage, if there is room for what everybody hears of it. If
/// the client of one is still connected to an edge, the edge tells it why and closes the connection.
fn stage(
    context: &mut StateCoreContext,
    users: BTreeSet<UserId>,
    mutation: MutationContext,
) -> bool {
    let Ok(plan) = context.domain().plan_sessions_disconnected(users) else {
        return false;
    };
    let Ok(fanout) = render_ended_sessions(context, &plan, &mutation) else {
        return false;
    };
    context.set_mutation_context(mutation);
    context.stage_session_ends(plan, fanout).is_ok()
}

/// What others read when a client has left with these words. They are held back if they could not
/// be the reason of a `PART`.
pub(crate) fn last_words(words: &str) -> String {
    let reason = DepartureReason::try_from_str(words, ControlPolicy::PermitHorizontalTab);
    let words = if reason.is_ok() {
        words
    } else {
        "connection closed"
    };
    words.to_owned()
}
