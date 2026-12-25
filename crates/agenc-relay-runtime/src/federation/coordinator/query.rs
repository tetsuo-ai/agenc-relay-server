//! Pages of long answers and the one-use cursors that lead from one to the next.
//!
//! The answer to a query is rendered as for a client of the coordinator. One that fits a result is
//! sent whole. A longer one is cut into `reply_page` results; the lines that are still to come stay
//! in memory for the lifetime of the cursor that the last page has named.

use std::collections::BTreeMap;

use agenc_relay_client_wire::WireMessage;
use agenc_relay_crypto::{QueryCursorKey, authenticate_query_cursor};
use agenc_relay_domain::federation::{
    ContinuationRequest, CursorCounter, QueryCursorBinding, QueryCursorTable,
};
use agenc_relay_domain::{DomainError, QueryPlan};
use agenc_relay_federation_wire::SchemaObject;
use agenc_relay_types::{
    AccountId, Generation, MonotonicTick, NetworkId, PublicErrorCode, ServerId, SessionId, UserId,
};

use crate::RuntimeError;
use crate::client_render::Asker;
use crate::federation::codec::results::{ResultArm, reply_object};
use crate::query_pages::{ReplySize, page_count, people_named};
use crate::state_core::StateCoreContext;
use crate::sync::Arc;

mod backing;
mod expiry;
use backing::DirectoryQueryReservation;
pub(super) use backing::QueryReceipt;

/// Live cursors held at once across every edge.
const MAX_LIVE_CURSORS: usize = 4_096;

#[cfg(test)]
#[path = "tests/query_admission.rs"]
mod admission;
#[cfg(test)]
pub(super) use admission::names_query_fixture;
#[cfg(test)]
#[path = "tests/account_settings.rs"]
mod account_settings;

/// The process-local query cursor state.
pub(super) struct Queries {
    scope: CursorScope,
    key: QueryCursorKey,
    process_nonce: [u8; 16],
    counter: CursorCounter,
    cursors: QueryCursorTable,
    retained: BTreeMap<[u8; 32], Retained>,
    expiry_armed: Option<(MonotonicTick, crate::state_core::timers::TimerGeneration)>,
    // Empty BTree roots survive removal; both tables must drop before this owner.
    root_backing: Option<backing::CursorRootReservation>,
}

/// The lines of an answer that no page has had yet.
struct Retained {
    lines: Vec<WireMessage>,
    sizes: Vec<ReplySize>,
    snapshot_token: [u8; 32],
    created_at: MonotonicTick,
    expires_at: MonotonicTick,
    // Both page and retained allocations are destroyed before this owner.
    reservation: Arc<DirectoryQueryReservation>,
}

/// Who asked what. Only the same command of the same session gets the next page.
pub(super) struct QueryIdentity {
    pub(super) session_id: SessionId,
    pub(super) user_id: UserId,
    pub(super) account: Option<(AccountId, Generation)>,
    /// The line of the command.
    pub(super) command: Vec<u8>,
}

/// One answered page.
pub(super) struct Page {
    pub(super) arm: ResultArm,
    pub(super) replies: Vec<SchemaObject>,
    pub(super) receipt: Option<QueryReceipt>,
}

/// The fixed origin of every cursor this process computes.
pub(super) struct CursorScope {
    pub(super) coordinator: ServerId,
    pub(super) network_id: NetworkId,
}

impl Queries {
    pub(super) fn new(scope: CursorScope, key: [u8; 32], process_nonce: [u8; 16]) -> Self {
        Self {
            scope,
            key: QueryCursorKey::from_bytes(key),
            process_nonce,
            counter: CursorCounter::default(),
            cursors: QueryCursorTable::new(),
            retained: BTreeMap::new(),
            expiry_armed: None,
            root_backing: None,
        }
    }

    /// Drops every expired cursor and its retained lines.
    pub(super) fn expire(&mut self, now: MonotonicTick) {
        let _dropped = self.cursors.expire(now);
        self.retained
            .retain(|cursor, _| self.cursors.contains(cursor));
    }

    /// Drops what is left of the answers to a session.
    pub(super) fn forget(&mut self, session: SessionId) {
        let _dropped = self.cursors.release_session(session);
        self.retained
            .retain(|cursor, _| self.cursors.contains(cursor));
    }

    /// Returns the number of live cursors.
    #[must_use]
    pub(super) fn live_cursors(&self) -> usize {
        self.cursors.len()
    }

    /// Answers a fresh query, or gives the first page of a longer answer.
    pub(super) fn first_page(
        &mut self,
        context: &mut StateCoreContext,
        identity: &QueryIdentity,
        asker: Asker<'_>,
        plan: &QueryPlan,
    ) -> Result<Page, DomainError> {
        let lines = crate::query_render::query_frames(context, asker, plan).map_err(refusal)?;
        let sizes = measure(&lines, asker.relay)?;
        if page_count(&sizes) == Ok(lines.len()) {
            return Ok(Page {
                arm: ResultArm::Answered,
                replies: replies(&lines, asker.relay)?,
                receipt: None,
            });
        }
        if self.retained.len() >= MAX_LIVE_CURSORS {
            return Err(DomainError::ServerBusy);
        }
        let reservation = DirectoryQueryReservation::prepare(context, identity.user_id, &lines)?;
        let retained = Retained {
            lines,
            sizes,
            snapshot_token: context.random().map_err(refusal)?,
            created_at: context.now(),
            expires_at: expiry::deadline(context.now(), context.now())?,
            reservation,
        };
        self.open(context, identity, asker.relay, retained)
    }

    fn open(
        &mut self,
        context: &mut StateCoreContext,
        identity: &QueryIdentity,
        relay: &str,
        mut retained: Retained,
    ) -> Result<Page, DomainError> {
        let token = retained.snapshot_token;
        let owner = Arc::clone(&retained.reservation);
        let page = take_page(&mut retained)?;
        let replies = replies(&page, relay)?;
        self.reserve_roots(context)?;
        let binding = self.binding(identity, context.domain().revision().get(), token, 1)?;
        let cursor = self.cursor_of(&binding)?;
        self.reserve_expiry(context, retained.expires_at)?;
        self.cursors
            .install_new(cursor, binding, context.now())
            .map_err(|_| DomainError::InvariantViolation)?;
        self.retained.insert(cursor, retained);
        Ok(Page {
            arm: ResultArm::ReplyPage {
                snapshot_token: token,
                page_sequence: 0,
                next_cursor: Some(cursor),
            },
            replies,
            receipt: Some(QueryReceipt {
                successor: Some(cursor),
                owner,
            }),
        })
    }

    /// Gives the next page and uses up the cursor. For the client, any problem with the cursor
    /// means that its query has expired.
    pub(super) fn next_page(
        &mut self,
        context: &mut StateCoreContext,
        identity: &QueryIdentity,
        relay: &str,
        cursor: [u8; 32],
    ) -> Result<Page, DomainError> {
        let request = ContinuationRequest {
            session_id: identity.session_id,
            user_id: identity.user_id,
            account: identity.account,
            command: identity.command.as_slice(),
        };
        let now = context.now();
        let Ok(live) = self.cursors.check(&cursor, &request, now) else {
            return Ok(expired_page());
        };
        let sequence = live.binding.next_page_sequence;
        let state_generation = live.binding.state_generation;
        let Some(retained) = self.retained.remove(&cursor) else {
            let _released = self.cursors.replace(&cursor, None, now);
            return Ok(expired_page());
        };
        let owner = Arc::clone(&retained.reservation);
        let progress = (sequence, state_generation);
        let result = self.go_on(context, identity, relay, cursor, progress, retained);
        if result.is_err() {
            let _released = self.cursors.replace(&cursor, None, now);
        }
        drop(owner);
        result
    }

    fn go_on(
        &mut self,
        context: &mut StateCoreContext,
        identity: &QueryIdentity,
        relay: &str,
        cursor: [u8; 32],
        progress: (u32, u64),
        mut retained: Retained,
    ) -> Result<Page, DomainError> {
        let (sequence, state_generation) = progress;
        let now = context.now();
        retained.expires_at = expiry::deadline(retained.created_at, now)?;
        let token = retained.snapshot_token;
        let owner = Arc::clone(&retained.reservation);
        let page = take_page(&mut retained)?;
        let replies = replies(&page, relay)?;
        let successor = if retained.lines.is_empty() {
            None
        } else {
            let next_sequence = sequence.checked_add(1).ok_or(DomainError::Overflow)?;
            let binding = self.binding(identity, state_generation, token, next_sequence)?;
            let next = self.cursor_of(&binding)?;
            self.reserve_expiry(context, retained.expires_at)?;
            Some((next, binding))
        };
        let next_cursor = successor.as_ref().map(|(next, _)| *next);
        self.cursors
            .replace(&cursor, successor, now)
            .map_err(|_| DomainError::InvariantViolation)?;
        if let Some(next) = next_cursor {
            self.retained.insert(next, retained);
        }
        Ok(Page {
            arm: ResultArm::ReplyPage {
                snapshot_token: token,
                page_sequence: sequence,
                next_cursor,
            },
            replies,
            receipt: Some(QueryReceipt {
                successor: next_cursor,
                owner,
            }),
        })
    }

    fn binding(
        &mut self,
        identity: &QueryIdentity,
        state_generation: u64,
        snapshot_token: [u8; 32],
        next_page_sequence: u32,
    ) -> Result<QueryCursorBinding, DomainError> {
        let cursor_counter = self.counter.draw().ok_or(DomainError::ServerBusy)?;
        Ok(QueryCursorBinding {
            network_id: self.scope.network_id,
            coordinator_server_id: self.scope.coordinator,
            process_nonce: self.process_nonce,
            session_id: identity.session_id,
            user_id: identity.user_id,
            account: identity.account,
            command: identity.command.clone(),
            state_generation,
            snapshot_token,
            next_page_sequence,
            cursor_counter,
        })
    }

    /// Computes the cursor as the keyed authenticator of the binding TBS.
    fn cursor_of(&self, binding: &QueryCursorBinding) -> Result<[u8; 32], DomainError> {
        let tbs = encode_binding(binding)?;
        authenticate_query_cursor(&self.key, &tbs)
            .map(|authenticator| *authenticator.expose_for_storage())
            .map_err(|_| DomainError::InvariantViolation)
    }
}

/// The exact `QueryCursorBindingTBS` TLS encoding.
fn encode_binding(binding: &QueryCursorBinding) -> Result<Vec<u8>, DomainError> {
    let account_text = binding.account.map(|(account, _)| account.to_text());
    let account_bytes = account_text.as_deref().map_or(&[][..], str::as_bytes);
    let command_bytes =
        u16::try_from(binding.command.len()).map_err(|_| DomainError::LimitExceeded)?;
    let mut tbs = Vec::new();
    tbs.try_reserve_exact(binding.command.len().saturating_add(224))
        .map_err(|_| DomainError::AllocationFailed)?;
    tbs.extend_from_slice(&1_u16.to_be_bytes());
    tbs.extend_from_slice(binding.network_id.as_bytes());
    tbs.extend_from_slice(binding.coordinator_server_id.as_bytes());
    tbs.extend_from_slice(&binding.process_nonce);
    tbs.extend_from_slice(binding.session_id.as_bytes());
    tbs.extend_from_slice(binding.user_id.as_bytes());
    tbs.push(u8::try_from(account_bytes.len()).map_err(|_| DomainError::LimitExceeded)?);
    tbs.extend_from_slice(account_bytes);
    tbs.extend_from_slice(
        &binding
            .account
            .map_or(0, |(_, generation)| generation.get())
            .to_be_bytes(),
    );
    tbs.extend_from_slice(&command_bytes.to_be_bytes());
    tbs.extend_from_slice(&binding.command);
    tbs.extend_from_slice(&binding.state_generation.to_be_bytes());
    tbs.extend_from_slice(&binding.snapshot_token);
    tbs.extend_from_slice(&binding.next_page_sequence.to_be_bytes());
    tbs.extend_from_slice(&binding.cursor_counter.to_be_bytes());
    Ok(tbs)
}

/// Why a query has no answer: there is no room for it, or the relay has failed at it. A client of
/// the coordinator itself is told the same.
const fn refusal(error: RuntimeError) -> DomainError {
    match error {
        RuntimeError::LimitExceeded | RuntimeError::MemoryExhausted => DomainError::ServerBusy,
        _ => DomainError::InvariantViolation,
    }
}

/// What each line takes from the limits on a page.
fn measure(lines: &[WireMessage], relay: &str) -> Result<Vec<ReplySize>, DomainError> {
    let failed = |_| DomainError::InvariantViolation;
    let mut sizes = Vec::new();
    sizes
        .try_reserve_exact(lines.len())
        .map_err(|_| DomainError::AllocationFailed)?;
    for line in lines {
        let reply = reply_object(line, relay).map_err(failed)?;
        let measured = line
            .measure()
            .map_err(|_| DomainError::InvariantViolation)?;
        sizes.push(ReplySize {
            encoded: reply.encoded_len().map_err(failed)?,
            rendered: measured.bytes(),
            names_users: people_named(line),
        });
    }
    Ok(sizes)
}

fn replies(lines: &[WireMessage], relay: &str) -> Result<Vec<SchemaObject>, DomainError> {
    let mut replies = Vec::new();
    replies
        .try_reserve_exact(lines.len())
        .map_err(|_| DomainError::AllocationFailed)?;
    for line in lines {
        replies.push(reply_object(line, relay).map_err(|_| DomainError::InvariantViolation)?);
    }
    Ok(replies)
}

/// Takes as many lines as fit under the reply count, encoded result, and rendered line ceilings.
fn take_page(retained: &mut Retained) -> Result<Vec<WireMessage>, DomainError> {
    let count = page_count(&retained.sizes).map_err(refusal)?;
    retained.sizes.drain(..count);
    Ok(retained.lines.drain(..count).collect())
}

fn expired_page() -> Page {
    Page {
        arm: ResultArm::Failed(PublicErrorCode::QUERYEXPIRED),
        replies: Vec::new(),
        receipt: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::query_pages::MAX_PAGE_REPLIES;
    use crate::test_support::{StateCoreFixture, TestResult};

    /// What is left of an answer whose lines take `sizes` in a result and at the client.
    fn retained(sizes: &[(usize, usize)]) -> TestResult<Retained> {
        let mut fixture = StateCoreFixture::new(vec![1; 32])?;
        let context = fixture.context_mut()?;
        let lines = sizes
            .iter()
            .map(|_| WireMessage::new("server.example", "NOTICE", &["reader"], Some("a line")))
            .collect::<Result<Vec<_>, _>>()?;
        let user = UserId::from_bytes([4; 16]);
        Ok(Retained {
            reservation: DirectoryQueryReservation::prepare(context, user, &lines)?,
            lines,
            sizes: sizes
                .iter()
                .map(|(encoded, rendered)| ReplySize {
                    encoded: *encoded,
                    rendered: *rendered,
                    names_users: 0,
                })
                .collect(),
            snapshot_token: [1; 32],
            created_at: MonotonicTick::from_ticks(0),
            expires_at: MonotonicTick::from_ticks(60_000),
        })
    }

    fn next_count(retained: &mut Retained) -> TestResult<usize> {
        let page = take_page(retained).map_err(|error| format!("{error:?}"))?;
        assert_eq!(retained.lines.len(), retained.sizes.len());
        Ok(page.len())
    }

    #[test]
    fn a_page_ends_before_either_limit_on_its_bytes() -> TestResult {
        let mut big = retained(&[(60_000, 10), (10_000, 10), (10, 65_530), (10, 10)])?;
        assert_eq!(next_count(&mut big)?, 1, "the result would be too long");
        assert_eq!(next_count(&mut big)?, 1, "the lines would be too long");
        assert_eq!(next_count(&mut big)?, 1, "a long line has its own page");
        assert_eq!(next_count(&mut big)?, 1);
        assert_eq!(next_count(&mut big)?, 0);
        Ok(())
    }

    #[test]
    fn an_answer_of_many_short_lines_takes_full_pages_and_a_rest() -> TestResult {
        let mut many = retained(&vec![(1, 1); 600])?;
        assert_eq!(next_count(&mut many)?, MAX_PAGE_REPLIES);
        assert_eq!(next_count(&mut many)?, 88);
        Ok(())
    }

    #[test]
    fn two_cursors_for_the_same_page_differ() -> TestResult {
        let scope = CursorScope {
            coordinator: ServerId::from_bytes([1; 16]),
            network_id: NetworkId::from_bytes([2; 32]),
        };
        let identity = QueryIdentity {
            session_id: SessionId::from_bytes([3; 16]),
            user_id: UserId::from_bytes([4; 16]),
            account: None,
            command: b"LIST".to_vec(),
        };
        let mut queries = Queries::new(scope, [8; 32], [9; 16]);
        let first = queries.binding(&identity, 10, [11; 32], 1)?;
        let second = queries.binding(&identity, 10, [11; 32], 1)?;
        assert_eq!(first.cursor_counter + 1, second.cursor_counter);
        assert_eq!(
            encode_binding(&first)?.len(),
            2 + 32 + 16 + 16 + 16 + 16 + 1 + 8 + 2 + 4 + 8 + 32 + 4 + 8
        );
        assert_ne!(queries.cursor_of(&first)?, queries.cursor_of(&second)?);
        assert_eq!(queries.cursor_of(&first)?, queries.cursor_of(&first)?);
        Ok(())
    }
}
