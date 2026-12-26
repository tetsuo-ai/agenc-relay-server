//! Changes that have arrived together and only concern rows: declared and deleted connections,
//! and events that the edges have stored. One batch stores them all, and its receipt answers them.

use std::collections::{BTreeMap, BTreeSet};

use agenc_relay_domain::federation::OriginKey;
use agenc_relay_federation_wire::FederationFrame;
use agenc_relay_types::{EventId, ServerId};

use super::origin::OriginChange;
use super::{FederationCoordinator, OutboxState, PendingCommit, Violation, outbox};
use crate::federation::{IngressCharge, LinkEvent, LinkId, ObjectCarrier};
use crate::state_core::StateCoreContext;
use crate::state_core::fanout::FanoutRequest;

/// The most changes of one batch. The largest is a declaration, which has at most 4,096 bytes.
const MAX_CHANGES: usize = 256;

/// The changes since the last batch.
#[derive(Default)]
pub(super) struct Gathered {
    changes: Vec<Change>,
    origins: BTreeSet<OriginKey>,
}

/// The change of a connection, and the line that tells the edge.
struct Change {
    link: LinkId,
    change: OriginChange,
    answer: Option<FederationFrame>,
    _charge: Option<IngressCharge>,
}

/// What one batch stores.
pub(super) struct Batch {
    changes: Vec<Change>,
    /// The last event of each edge whose row goes. All before it go as well.
    delivered: BTreeMap<ServerId, (u64, EventId)>,
}

impl Batch {
    /// Whether nobody waits for it.
    pub(super) const fn is_unanswered(&self) -> bool {
        self.changes.is_empty()
    }
}

impl Gathered {
    pub(super) const fn is_empty(&self) -> bool {
        self.changes.is_empty()
    }

    /// Whether a message can join the changes that are gathered. A second one about the same
    /// connection has to see the first one stored.
    pub(super) fn takes(&self, peer: ServerId, event: &LinkEvent) -> bool {
        let origin = match event {
            LinkEvent::Frame(FederationFrame::Ack { .. }) => return true,
            LinkEvent::Frame(FederationFrame::OriginDel {
                server_incarnation,
                origin_id,
                ..
            }) => (*server_incarnation, *origin_id),
            LinkEvent::Object {
                carrier: ObjectCarrier::OriginAdd(origin) | ObjectCarrier::OriginUpdate(origin),
                ..
            } => (origin.server_incarnation, origin.origin_id),
            _ => return self.is_empty(),
        };
        let (server_incarnation, origin_id) = origin;
        self.changes.len() < MAX_CHANGES
            && !self.origins.contains(&OriginKey {
                home_server_id: peer,
                server_incarnation,
                origin_id,
            })
    }
}

/// Adds the checked change of a connection.
pub(super) fn add_origin(
    coordinator: &mut FederationCoordinator,
    link: LinkId,
    change: OriginChange,
    answer: Option<FederationFrame>,
    charge: Option<IngressCharge>,
) {
    let gathered = &mut coordinator.gathered;
    gathered.origins.insert(change.key);
    gathered.changes.push(Change {
        link,
        change,
        answer,
        _charge: charge,
    });
}

/// Hands what is gathered to the storage, and the deletions of stored events with it. These get a
/// batch of their own only when they are many.
pub(super) fn store(coordinator: &mut FederationCoordinator, context: &mut StateCoreContext) {
    let mut outboxes = coordinator.peers.values().map(|state| &state.outbox);
    if !coordinator.gathered.is_empty() || outboxes.any(OutboxState::has_many_deletable) {
        store_all(coordinator, context);
    }
}

/// Hands the storage what is gathered and the deletions of stored events. Those that are too many
/// for this batch go with the next one.
pub(super) fn store_all(coordinator: &mut FederationCoordinator, context: &mut StateCoreContext) {
    if coordinator.holds_traffic(context) {
        return;
    }
    let delivered = coordinator
        .peers
        .iter()
        .filter_map(|(peer, state)| Some((*peer, state.outbox.deletable()?)))
        .collect();
    let batch = Batch {
        changes: std::mem::take(&mut coordinator.gathered).changes,
        delivered,
    };
    if batch.changes.is_empty() && batch.delivered.is_empty() {
        return;
    }
    if stage(coordinator, context, &batch).is_ok() {
        coordinator.pending = Some(PendingCommit::Gathered(batch));
    } else {
        rejected(coordinator, context, &batch);
    }
}

fn stage(
    coordinator: &FederationCoordinator,
    context: &mut StateCoreContext,
    batch: &Batch,
) -> Result<(), Violation> {
    let plan = context
        .domain()
        .plan_account_service_checkpoint()
        .map_err(|_| Violation::Ceiling)?;
    let revision = plan.resulting_revision().get();
    let mut writes = Vec::new();
    let mut peers: BTreeSet<ServerId> = batch.delivered.keys().copied().collect();
    for Change { change, .. } in &batch.changes {
        writes.push(change.row(coordinator, revision)?);
        peers.insert(change.key.home_server_id);
    }
    for peer in peers {
        let state = coordinator.peers.get(&peer);
        let outbox = &state.ok_or(Violation::Misaddressed)?.outbox;
        let delivered = batch.delivered.get(&peer).copied();
        let cursor = delivered.or(outbox.cursor);
        let rows = outbox::deletions(coordinator, peer, delivered).and_then(|deletions| {
            writes.extend(deletions);
            coordinator.peer_row_at(peer, revision, cursor)
        });
        writes.push(rows.map_err(|_| Violation::Codec)?);
    }
    let fanout = FanoutRequest::empty();
    context
        .stage_durable_with_records(plan, fanout, None, writes)
        .map_err(|_| Violation::Ceiling)?;
    Ok(())
}

/// Puts the stored changes in place and tells the edges.
pub(super) fn committed(
    coordinator: &mut FederationCoordinator,
    context: &mut StateCoreContext,
    batch: Batch,
) {
    for (peer, last) in batch.delivered {
        if let Some(state) = coordinator.peers.get_mut(&peer) {
            state.outbox.deleted(last);
        }
    }
    for Change {
        link,
        change,
        answer,
        ..
    } in batch.changes
    {
        let peer = change.key.home_server_id;
        change.commit(coordinator, context);
        if let Some(answer) = answer {
            let _sent = coordinator.send_frame(context, link, peer, &answer);
        }
    }
}

/// Nothing is stored. The links of the changes end, and the edges send them again. The next
/// acknowledgement of an edge covers the events as well.
pub(super) fn rejected(
    coordinator: &mut FederationCoordinator,
    context: &mut StateCoreContext,
    batch: &Batch,
) {
    let links: BTreeSet<_> = batch
        .changes
        .iter()
        .map(|gathered| (gathered.link, gathered.change.key.home_server_id))
        .collect();
    for peer in batch.delivered.keys() {
        if let Some(state) = coordinator.peers.get_mut(peer) {
            state.outbox.stored = None;
        }
    }
    for (link, peer) in links {
        coordinator.retire_link(context, link, peer);
    }
}
