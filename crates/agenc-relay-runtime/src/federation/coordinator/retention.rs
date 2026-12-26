//! What goes of the rows of a connection, and when.
//!
//! The result of a request goes with the first later request that says that the edge has it. So
//! an open connection keeps little more than its last result.
//!
//! One day after a connection has ended, all its rows go: the results that are left, and then the
//! connection itself. An edge asks for none of them any more: a link that stays away for longer
//! than the grace interval has ended its connections. The row of the connection holds the second
//! at which this is due, so a restart changes nothing.

use std::collections::BTreeSet;

use agenc_relay_domain::federation::{OperationKey, OriginKey};
use agenc_relay_federation_wire::RequestHeader;
use agenc_relay_storage::TableId;
use agenc_relay_storage::federation_records::{origin_key, request_result_key};
use agenc_relay_types::UtcSecond;

use super::origin::OriginChange;
use super::{FederationCoordinator, PendingCommit, Violation, history, request};
use crate::state_core::StateCoreContext;
use crate::state_core::durable::RecordWrite;

/// How long the rows of an ended connection stay.
pub(super) const RETENTION_SECONDS: u64 = 86_400;
/// The most rows that one batch deletes or changes. So many of the largest results just fit into one.
const BATCH_ROWS: usize = 256;
/// The most results that go with one request. The others go with the next ones.
const RESULTS_PER_REQUEST: usize = 64;

/// The connections that have ended.
#[derive(Default)]
pub(super) struct Retention {
    /// In the order in which their rows go.
    due: BTreeSet<(u64, OriginKey)>,
    /// Those that ended while the clock could not be trusted. Their day has not begun yet.
    undated: BTreeSet<OriginKey>,
    is_sweeping: bool,
}

/// What one batch has deleted, and the connections whose day it has begun.
#[derive(Default)]
pub(super) struct Swept {
    results: Vec<OperationKey>,
    origins: Vec<(u64, OriginKey)>,
    dated: Vec<OriginChange>,
}

impl Retention {
    /// Takes note of a connection that has ended.
    pub(super) fn ended(&mut self, origin: OriginKey, expires_at: Option<u64>) {
        match expires_at {
            Some(second) => {
                self.undated.remove(&origin);
                self.due.insert((second, origin));
            }
            None => {
                self.undated.insert(origin);
            }
        }
    }

    /// The number of ended connections that still have rows.
    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
        self.due.len().saturating_add(self.undated.len())
    }
}

/// The time of day, unless the clock has jumped.
fn trusted_time(context: &StateCoreContext) -> Option<UtcSecond> {
    let wall = context.utc_now().ok()?;
    context
        .drift()
        .accepts_wall(context.now(), wall)
        .then_some(wall)
}

/// When the rows of a connection go that ends now.
pub(super) fn expiry(context: &StateCoreContext) -> Option<u64> {
    trusted_time(context)?.get().checked_add(RETENTION_SECONDS)
}

/// The results that the edge has, as it says with a request of the same connection. A connection
/// only comes to its second generation with the result that opened its session, so with that the
/// edge has all results of the first one.
pub(super) fn received(
    coordinator: &FederationCoordinator,
    request: &RequestHeader,
) -> Vec<OperationKey> {
    let end = OperationKey {
        sequence: request.first_unanswered,
        ..request::operation_key(&request.replay_key)
    };
    let start = OperationKey {
        generation: 0,
        sequence: 0,
        ..end
    };
    let results = coordinator.retained.range(start..end);
    results
        .take(RESULTS_PER_REQUEST)
        .map(|(key, _)| *key)
        .collect()
}

/// Deletes the row of a result.
pub(super) fn deletion(result: &OperationKey) -> Result<RecordWrite, Violation> {
    let key =
        request_result_key(request::replay_key(result).to_bytes()).map_err(|_| Violation::Codec)?;
    RecordWrite::delete(TableId::RequestResult, key).map_err(|_| Violation::Codec)
}

/// The rows of these results are gone. So is everything that memory holds about them.
pub(super) fn deleted(
    coordinator: &mut FederationCoordinator,
    context: &mut StateCoreContext,
    results: &[OperationKey],
) {
    for result in results {
        if let Some(retained) = coordinator.retained.remove(result) {
            let request_id = retained.request_id;
            coordinator.origins.retire_request_id(request_id, *result);
        }
        history::page_released(coordinator, context, result);
    }
}

impl FederationCoordinator {
    /// Deletes what is due, batch by batch.
    pub(crate) fn sweep(&mut self, context: &mut StateCoreContext) {
        self.history.expire(context.now().get());
        self.retention.is_sweeping = true;
        self.continue_work(context);
    }
}

/// Goes on with a sweep, once no batch is open.
pub(super) fn continue_sweep(
    coordinator: &mut FederationCoordinator,
    context: &mut StateCoreContext,
) {
    if !coordinator.retention.is_sweeping || coordinator.holds_traffic(context) {
        return;
    }
    let staged = trusted_time(context)
        .map(|now| next_batch(coordinator, context, now.get()))
        .and_then(|swept| stage(coordinator, context, swept));
    coordinator.retention.is_sweeping = staged.is_some();
}

/// Collects the rows of the next batch. A connection goes with its last result.
fn next_batch(coordinator: &FederationCoordinator, context: &StateCoreContext, now: u64) -> Swept {
    let mut swept = Swept::default();
    for origin in coordinator.retention.undated.iter().take(BATCH_ROWS) {
        if let Some(entry) = coordinator.origins.origin(origin) {
            let dated = OriginChange::ended(context, *origin, entry);
            swept.dated.push(dated);
        }
    }
    let mut room = BATCH_ROWS.saturating_sub(swept.dated.len());
    for due in &coordinator.retention.due {
        if due.0 > now || room == 0 {
            break;
        }
        let results = results_of(coordinator, due.1).take(room);
        let before = swept.results.len();
        swept.results.extend(results);
        room = room.saturating_sub(swept.results.len().saturating_sub(before));
        if room > 0 {
            swept.origins.push(*due);
            room = room.saturating_sub(1);
        }
    }
    swept
}

fn results_of(
    coordinator: &FederationCoordinator,
    origin: OriginKey,
) -> impl Iterator<Item = OperationKey> {
    let key = |number| OperationKey {
        origin,
        generation: number,
        sequence: number,
    };
    let results = coordinator.retained.range(key(0)..=key(u64::MAX));
    results.map(|(key, _)| *key)
}

fn stage(
    coordinator: &mut FederationCoordinator,
    context: &mut StateCoreContext,
    swept: Swept,
) -> Option<()> {
    let revision = context.domain().revision().get().checked_add(1)?;
    let writes = rows(coordinator, &swept, revision).ok()?;
    if writes.is_empty() {
        return None;
    }
    coordinator
        .stage_rows(context, writes, PendingCommit::Swept(swept), None)
        .ok()
}

fn rows(
    coordinator: &FederationCoordinator,
    swept: &Swept,
    revision: u64,
) -> Result<Vec<RecordWrite>, Violation> {
    let dated = swept.dated.iter();
    let mut writes = dated
        .map(|change| change.row(coordinator, revision))
        .collect::<Result<Vec<_>, _>>()?;
    for result in &swept.results {
        writes.push(deletion(result)?);
    }
    for (_, origin) in &swept.origins {
        let origin_id = *origin.origin_id.as_bytes();
        let key = origin_key(origin.home_server_id, origin.server_incarnation, origin_id)
            .map_err(|_| Violation::Codec)?;
        let table = TableId::FederationOrigin;
        writes.push(RecordWrite::delete(table, key).map_err(|_| Violation::Codec)?);
    }
    Ok(writes)
}

/// The batch is stored.
pub(super) fn committed(
    coordinator: &mut FederationCoordinator,
    context: &mut StateCoreContext,
    swept: Swept,
) {
    for change in swept.dated {
        change.commit(coordinator, context);
    }
    deleted(coordinator, context, &swept.results);
    for due in &swept.origins {
        coordinator.retention.due.remove(due);
        coordinator.origins.forget(&due.1);
        coordinator.held_origins.remove(&due.1);
    }
}
