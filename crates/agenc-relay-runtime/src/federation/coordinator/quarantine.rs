//! Locks an edge out, and lets it in again. Nothing changes before it is stored.

use agenc_relay_storage::federation_records::FederationPeerRecord;
use agenc_relay_types::ServerId;
use tokio::sync::oneshot;

use super::{FederationCoordinator, LinkCloseReason, PendingCommit, ending, grace};
use crate::state_core::{AdminCoreFailure, AdminCoreResult, StateCoreContext};

/// What a batch changes for an operator, who gets the answer when it is stored.
pub(super) struct Quarantine {
    peer: ServerId,
    is_locked_out: bool,
    reply: oneshot::Sender<AdminCoreResult>,
}

impl FederationCoordinator {
    /// `PEER QUARANTINE` and `PEER RESTORE`.
    pub(crate) fn set_quarantine(
        &mut self,
        context: &mut StateCoreContext,
        peer: ServerId,
        is_locked_out: bool,
        reply: oneshot::Sender<AdminCoreResult>,
    ) {
        let record = match changed_record(self, context, peer, is_locked_out) {
            Ok(record) => record,
            Err(failure) => {
                let _sent = reply.send(Err(failure));
                return;
            }
        };
        let change = PendingCommit::Quarantine(Quarantine {
            peer,
            is_locked_out,
            reply,
        });
        // If the storage does not take it, the reply goes with it, and that is an answer as well.
        let _staged = ending::stage_record(self, context, peer, &record, change);
    }
}

/// The row of the peer as the command wants it.
fn changed_record(
    coordinator: &FederationCoordinator,
    context: &StateCoreContext,
    peer: ServerId,
    is_locked_out: bool,
) -> AdminCoreResult<FederationPeerRecord> {
    let state = coordinator.peers.get(&peer);
    let state = state.filter(|state| state.is_configured());
    let state = state.ok_or(AdminCoreFailure::InvalidTarget)?;
    if state.quarantined == is_locked_out {
        return Err(AdminCoreFailure::NothingToDo);
    }
    if coordinator.holds_traffic(context) {
        return Err(AdminCoreFailure::Busy);
    }
    let record = coordinator.peer_record_at(peer, state.outbox.cursor);
    let mut record = record.map_err(|_| AdminCoreFailure::StorageUnavailable)?;
    record.quarantined = is_locked_out;
    Ok(record)
}

/// The change is stored. An edge that is locked out loses its link and everything that the
/// coordinator has of it, like one that was away for too long.
pub(super) fn committed(
    coordinator: &mut FederationCoordinator,
    context: &mut StateCoreContext,
    change: Quarantine,
) {
    let Quarantine {
        peer,
        is_locked_out,
        reply,
    } = change;
    if let Some(state) = coordinator.peers.get_mut(&peer) {
        state.quarantined = is_locked_out;
    }
    if is_locked_out {
        let live = coordinator.peers.get(&peer);
        let live = live.and_then(|state| state.live.as_ref());
        if let Some(link) = live.map(|live| live.link) {
            coordinator.end_link(context, link, peer, LinkCloseReason::Refused);
        }
        grace::end(coordinator, context, peer);
    }
    let _sent = reply.send(Ok(()));
}

/// The storage has refused the change, so there is none.
pub(super) fn rejected(change: Quarantine) {
    let failure = AdminCoreFailure::StorageUnavailable;
    let _sent = change.reply.send(Err(failure));
}
