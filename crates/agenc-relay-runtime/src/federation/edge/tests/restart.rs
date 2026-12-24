#![forbid(unsafe_code)]

//! Edges rebuilt from committed rows continue their requests, results and events.

use super::*;

mod completion;
mod revisions;

/// An edge that completed a snapshot from the scripted coordinator.
fn installed_edge() -> EdgeFederation {
    let mut edge = resync_edge();
    edge.installed_epoch = Some(COORDINATOR_EPOCH);
    edge.installed_incarnation = Some(HUB_INCARNATION);
    edge
}
