//! A snapshot begins a new projection generation for an edge, on both sides of the link. Nobody
//! reads the entries and events of an earlier generation again.

use agenc_relay_storage::TableId;
use agenc_relay_storage::federation_records::{outbox_key, projection_marker_key};
use agenc_relay_types::ServerId;

use crate::RuntimeError;
use crate::state_core::durable::{DurableIndex, RecordWrite};

/// The most rows that one batch deletes.
const MAX_DELETED: usize = 256;

/// The deletions of the next rows of an edge that are older than this generation.
pub(super) fn old_rows(
    index: &DurableIndex,
    edge: ServerId,
    generation: u64,
) -> Result<Vec<RecordWrite>, RuntimeError> {
    let entries = projection_marker_key(edge, 0)?..projection_marker_key(edge, generation)?;
    let events = outbox_key(edge, 0, 0)?..outbox_key(edge, generation, 0)?;
    let mut deletions = Vec::new();
    for (table, keys) in [
        (TableId::EdgeProjection, entries),
        (TableId::EdgeOutbox, events),
    ] {
        let room = MAX_DELETED.saturating_sub(deletions.len());
        for key in index.keys_in(table, keys).take(room) {
            deletions.push(RecordWrite::delete(table, key.clone())?);
        }
    }
    Ok(deletions)
}
