//! The cursors of long answers: what each belongs to, and how long it can be used.
//!
//! The runtime makes the bytes of a cursor.

use std::error::Error;
use std::fmt;

use std::collections::BTreeMap;

use agenc_relay_types::{
    AccountId, Generation, MonotonicTick, NetworkId, QUERY_CURSOR_SECONDS,
    QUERY_SNAPSHOT_ABSOLUTE_SECONDS, ServerId, SessionId, UserId,
};

const MILLIS_PER_SECOND: u64 = 1_000;

/// All that a cursor belongs to. Its bytes are made from this.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct QueryCursorBinding {
    /// The network identity.
    pub network_id: NetworkId,
    /// The coordinator identity.
    pub coordinator_server_id: ServerId,
    /// The random number of this run of the coordinator.
    pub process_nonce: [u8; 16],
    /// The session that has asked.
    pub session_id: SessionId,
    /// Its user.
    pub user_id: UserId,
    /// Its account, with the generation, or none for a guest.
    pub account: Option<(AccountId, Generation)>,
    /// The line of the query as the client sent it.
    pub command: Vec<u8>,
    /// The revision of the state that the answer shows.
    pub state_generation: u64,
    /// The random number of the answer.
    pub snapshot_token: [u8; 32],
    /// The number of the page that the cursor leads to.
    pub next_page_sequence: u32,
    /// The number of the cursor. No other one of this run has it.
    pub cursor_counter: u64,
}

/// Who asks for a next page, and with which command. Both have to be the same as at first.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ContinuationRequest<Line = Vec<u8>> {
    /// The session that asks.
    pub session_id: SessionId,
    /// The user of the session.
    pub user_id: UserId,
    /// The account of the session, with its generation, or none for a guest.
    pub account: Option<(AccountId, Generation)>,
    /// The line of the query.
    pub command: Line,
}

/// Why a cursor is answered with `QUERY_EXPIRED`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CursorRejection {
    /// No live cursor has these bytes.
    Unknown,
    /// It has not been used for too long, or the answer is too old.
    Expired,
    /// The cursor is bound to another session, account, or query.
    WrongBinding,
}

impl fmt::Display for CursorRejection {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::Unknown => "query cursor is unknown",
            Self::Expired => "query cursor expired",
            Self::WrongBinding => "query cursor is bound to another query",
        };
        formatter.write_str(message)
    }
}

impl Error for CursorRejection {}

/// Numbers the cursors of a run.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct CursorCounter(u64);

impl CursorCounter {
    /// Gives the next number, or `None` if there is no other one.
    pub fn draw(&mut self) -> Option<u64> {
        let value = self.0;
        self.0 = self.0.checked_add(1)?;
        Some(value)
    }
}

/// A cursor that can still be used.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LiveCursor {
    /// What it belongs to.
    pub binding: QueryCursorBinding,
    /// When the answer was made.
    pub created_at: MonotonicTick,
    /// When the last page of it was given.
    pub last_used_at: MonotonicTick,
}

impl LiveCursor {
    /// Whether it has not been used for too long at `now`, or the answer is too old.
    #[must_use]
    pub fn expired(&self, now: MonotonicTick) -> bool {
        let idle = now.get().saturating_sub(self.last_used_at.get());
        let age = now.get().saturating_sub(self.created_at.get());
        idle >= QUERY_CURSOR_SECONDS.saturating_mul(MILLIS_PER_SECOND)
            || age >= QUERY_SNAPSHOT_ABSOLUTE_SECONDS.saturating_mul(MILLIS_PER_SECOND)
    }

    fn matches(&self, request: &ContinuationRequest<impl AsRef<[u8]>>) -> bool {
        self.binding.session_id == request.session_id
            && self.binding.user_id == request.user_id
            && self.binding.account == request.account
            && self.binding.command.as_slice() == request.command.as_ref()
    }
}

/// The cursors that can still be used, by their bytes.
#[derive(Default)]
pub struct QueryCursorTable {
    cursors: BTreeMap<[u8; 32], LiveCursor>,
}

impl QueryCursorTable {
    /// Creates an empty table.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The number of cursors.
    #[must_use]
    pub fn len(&self) -> usize {
        self.cursors.len()
    }

    /// Whether there is no cursor.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.cursors.is_empty()
    }

    /// Adds the first cursor of a new answer. Two cursors are never the same, unless something is
    /// badly wrong with their key.
    pub fn install_new(
        &mut self,
        cursor: [u8; 32],
        binding: QueryCursorBinding,
        now: MonotonicTick,
    ) -> Result<(), CursorCollision> {
        if self.cursors.contains_key(&cursor) {
            return Err(CursorCollision);
        }
        self.cursors.insert(
            cursor,
            LiveCursor {
                binding,
                created_at: now,
                last_used_at: now,
            },
        );
        Ok(())
    }

    /// Whether there is this cursor, even if its time is over.
    #[must_use]
    pub fn contains(&self, cursor: &[u8; 32]) -> bool {
        self.cursors.contains_key(cursor)
    }

    /// Finds the cursor that a request for a next page names, if it can be used for it.
    pub fn check(
        &self,
        cursor: &[u8; 32],
        request: &ContinuationRequest<impl AsRef<[u8]>>,
        now: MonotonicTick,
    ) -> Result<&LiveCursor, CursorRejection> {
        let live = self.cursors.get(cursor).ok_or(CursorRejection::Unknown)?;
        if live.expired(now) {
            return Err(CursorRejection::Expired);
        }
        if !live.matches(request) {
            return Err(CursorRejection::WrongBinding);
        }
        Ok(live)
    }

    /// Uses a cursor up. Its successor belongs to the same answer and is as old as that. After the
    /// last page there is none.
    pub fn replace(
        &mut self,
        cursor: &[u8; 32],
        successor: Option<([u8; 32], QueryCursorBinding)>,
        now: MonotonicTick,
    ) -> Result<(), CursorRejection> {
        let live = self
            .cursors
            .remove(cursor)
            .ok_or(CursorRejection::Unknown)?;
        if let Some((next, binding)) = successor {
            if self.cursors.contains_key(&next) {
                self.cursors.insert(*cursor, live);
                return Err(CursorRejection::WrongBinding);
            }
            self.cursors.insert(
                next,
                LiveCursor {
                    binding,
                    created_at: live.created_at,
                    last_used_at: now,
                },
            );
        }
        Ok(())
    }

    /// Removes the cursors of a session.
    pub fn release_session(&mut self, session_id: SessionId) {
        self.cursors
            .retain(|_, live| live.binding.session_id != session_id);
    }

    /// Removes the cursors whose time is over.
    pub fn expire(&mut self, now: MonotonicTick) {
        self.cursors.retain(|_, live| !live.expired(now));
    }
}

/// A new cursor is the same as one that can still be used.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CursorCollision;

#[cfg(test)]
#[path = "tests/query_cursor.rs"]
mod tests;
