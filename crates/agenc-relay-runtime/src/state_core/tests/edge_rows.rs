//! What an edge may know, before the rows for it are written.
#![forbid(unsafe_code)]

use agenc_relay_domain::federation::CoordinatorProjection;
use agenc_relay_types::ServerId;

use super::*;
use crate::state_core::fanout::FanoutRequest;
use crate::state_core::projector::EdgeDelivery;
use crate::test_support::{remote_session_seed, varied_entropy};

/// A new snapshot for the edge begins a generation at once, and its rows are written later.
#[tokio::test]
async fn a_row_of_an_edge_that_was_never_written_needs_no_deletion() -> TestResult {
    let mut fixture = StateCoreFixture::with_federation_coordinator(varied_entropy(), Vec::new())?;
    let context = fixture.context_mut()?;
    let edge = ServerId::from_bytes(agenc_relay_testkit::bytes(240));
    let seed = remote_session_seed(context, edge, "quill")?;
    let user = seed.user_id;
    let opened = context.domain().plan_session_opened(seed)?;
    fixture.store_plan(opened).await?;

    let core = fixture.state_mut()?;
    let records = CoordinatorProjection::standing_of(core.context.domain(), edge);
    assert!(!records.is_empty(), "the edge knows its own session");
    let projector = core.context.federation_mut().ok_or("no projector")?;
    let delivery = EdgeDelivery {
        projection_generation: 2,
        next_delivery_sequence: 0,
    };
    projector.set_edge(edge, delivery);
    projector.install_edge(edge, &records);
    let ended = core.context.domain().plan_session_disconnected(user)?;
    core.context
        .stage_durable(ended, FanoutRequest::empty(), None)
        .map_err(|refused| format!("{refused:?}"))?;
    assert!(core.step_batch().is_none(), "the relay goes on");
    assert!(core.context.is_storing(), "the batch is with storage");
    Ok(())
}
