//! The memory of an answer that is given page by page. It is reserved once and given back when the
//! last page and the rest of the answer are gone.

use super::*;
use crate::budget::{MemoryCharge, MemoryPermit};
use crate::query_pages::rows_of;
use crate::state_core::local_join::kept_bytes;
use crate::state_core::query_usage::QueryUsageLease;
use crate::sync::Arc;

/// The memory that an answer takes, and its share of what one user may have waiting.
pub(super) struct DirectoryQueryReservation {
    _backing: MemoryPermit,
    _usage: QueryUsageLease,
}

/// The memory of the two tables of [`Queries`]. A table keeps its first node when it is empty.
pub(super) struct CursorRootReservation {
    _retained: MemoryPermit,
    _cursors: MemoryPermit,
}

impl CursorRootReservation {
    fn prepare(context: &StateCoreContext) -> Result<Self, DomainError> {
        let port = context.backing_reservations();
        let retained = port
            .reserve(root_backing_bytes::<Retained>()?)
            .map_err(|_| DomainError::ServerBusy)?;
        let cursors = port
            .reserve(root_backing_bytes::<
                agenc_relay_domain::federation::LiveCursor,
            >()?)
            .map_err(|_| DomainError::ServerBusy)?;
        Ok(Self {
            _retained: retained,
            _cursors: cursors,
        })
    }
}

fn root_backing_bytes<Value>() -> Result<usize, DomainError> {
    // Pinned Rust 1.98 BTree leaf: 11 keys/values, a parent pointer, and two
    // u16 fields. Cover alignment between all five fields and the final tail.
    const ROOT_CAPACITY: usize = 11;
    let alignment = align_of::<Value>().max(align_of::<usize>());
    size_of::<Value>()
        .checked_add(size_of::<[u8; 32]>())
        .and_then(|n| n.checked_mul(ROOT_CAPACITY))
        .and_then(|n| n.checked_add(size_of::<usize>() + 2 * size_of::<u16>()))
        .and_then(|n| n.checked_add(alignment.checked_mul(6)?))
        .ok_or(DomainError::ServerBusy)
}

/// Belongs to a page whose result is not stored yet. If it never is, the rest of the answer is
/// dropped as well.
pub(in super::super) struct QueryReceipt {
    pub(super) successor: Option<[u8; 32]>,
    pub(super) owner: Arc<DirectoryQueryReservation>,
}

impl DirectoryQueryReservation {
    pub(super) fn prepare(
        context: &StateCoreContext,
        user: UserId,
        lines: &[WireMessage],
    ) -> Result<Arc<Self>, DomainError> {
        let bytes = kept_bytes(lines).map_err(|_| DomainError::ServerBusy)?;
        let charge =
            MemoryCharge::allocation(u64::try_from(bytes).map_err(|_| DomainError::ServerBusy)?)
                .map_err(|_| DomainError::ServerBusy)?;
        let usage = context
            .query_reservations(user)
            .reserve_snapshot(rows_of(lines), charge.bytes())
            .map_err(|_| DomainError::ServerBusy)?;
        let backing = context
            .backing_reservations()
            .reserve(bytes)
            .map_err(|_| DomainError::ServerBusy)?;
        Ok(Arc::new(Self {
            _backing: backing,
            _usage: usage,
        }))
    }
}

impl Queries {
    pub(super) fn reserve_roots(&mut self, context: &StateCoreContext) -> Result<(), DomainError> {
        if self.root_backing.is_none() {
            self.root_backing = Some(CursorRootReservation::prepare(context)?);
        }
        Ok(())
    }

    pub(in super::super) fn reject_page(&mut self, receipt: QueryReceipt, now: MonotonicTick) {
        let Some(cursor) = receipt.successor else {
            return;
        };
        let owned = self
            .retained
            .get(&cursor)
            .is_some_and(|retained| Arc::ptr_eq(&retained.reservation, &receipt.owner));
        if owned {
            self.retained.remove(&cursor);
            let _released = self.cursors.replace(&cursor, None, now);
        }
    }
}
