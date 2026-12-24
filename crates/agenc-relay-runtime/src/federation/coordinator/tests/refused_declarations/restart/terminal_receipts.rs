//! A projected origin closure is published only for its own durable completion.
#![forbid(unsafe_code)]

use super::*;
use crate::federation::coordinator::origin::{TerminalOrigin, TerminalReceipt};
use crate::state_core::fanout::FanoutRequest;

async fn declared() -> TestResult<(Box<Restartable>, OriginKey)> {
    let mut relay = Box::new(Restartable::new()?);
    let origin = Origin::new(94);
    relay.link(1)?;
    relay.settle().await?;
    relay.declare(&origin, false, None)?;
    relay.settle().await?;
    assert!(acknowledges(
        &relay.frames().await?,
        &origin,
        origin.generation
    ));
    let key = relay.key(&origin);
    Ok((relay, key))
}

fn stage_terminal(
    relay: &mut Restartable,
    proposed: TerminalOrigin,
    revision_offset: u64,
) -> TestResult<TerminalReceipt> {
    let context = relay.core.context_mut()?;
    let plan = context.domain().plan_account_service_checkpoint()?;
    let revision = plan.resulting_revision().get();
    let write = proposed
        .row(&relay.coordinator, revision)
        .map_err(|_| "encode terminal origin")?;
    let receipt = proposed.receipt(context, revision + revision_offset);
    context
        .stage_durable_with_account_service(
            plan,
            FanoutRequest::new(Vec::new(), Vec::new())?,
            None,
            0,
            vec![write],
        )
        .map_err(|_| "stage exact terminal origin")?;
    Ok(receipt)
}

#[derive(Clone, Copy)]
enum ReceiptFault {
    Early,
    OtherStorageHead,
    OtherRevision,
    ChangedDeclaration,
    AlreadyFenced,
}

async fn verify_receipt(fault: ReceiptFault) -> TestResult {
    let (mut relay, key) = declared().await?;
    let original = relay
        .coordinator
        .origins
        .origin(&key)
        .ok_or("declared origin")?;
    let terminal = TerminalOrigin::deletion(
        &relay.coordinator,
        key,
        original.generation,
        original.next_sequence,
        Some(original.generation),
    )
    .map_err(|_| "expected valid deletion projection")?;
    let revision_offset = u64::from(matches!(fault, ReceiptFault::OtherRevision));
    let mut receipt = stage_terminal(&mut relay, terminal, revision_offset)?;
    if !matches!(fault, ReceiptFault::Early) {
        relay.core.commit_staged_batch().await?;
    }
    match fault {
        ReceiptFault::OtherStorageHead => {
            receipt.staged_after = relay.core.context_mut()?.head().storage_commit_sequence;
        }
        ReceiptFault::ChangedDeclaration => relay.coordinator.origins.restore_origin(
            key,
            agenc_relay_domain::federation::OriginEntry {
                generation: original.generation + 1,
                ..original
            },
        ),
        ReceiptFault::AlreadyFenced => relay.coordinator.origins.fence(&key)?,
        ReceiptFault::Early | ReceiptFault::OtherRevision => {}
    }
    let violations = relay.coordinator.counters().violations;
    let accepted = receipt.published(&mut relay.coordinator, relay.core.context_mut()?);
    let current = relay
        .coordinator
        .origins
        .origin(&key)
        .ok_or("missing origin")?;
    if matches!(fault, ReceiptFault::AlreadyFenced) {
        assert!(accepted);
        assert_eq!(current.status, OriginStatus::Fenced);
    } else {
        assert!(!accepted);
        assert_eq!(relay.coordinator.counters().violations, violations + 1);
        assert!(
            !relay
                .coordinator
                .link_is_live(relay.edge.link, relay.edge.server_id)
        );
        assert!(!relay.coordinator.refused_declarations.contains_key(&key));
        assert_eq!(current.status, OriginStatus::Live);
    }
    Ok(())
}

#[tokio::test]
async fn terminal_publication_checks_the_exact_storage_head_and_origin_and_preserves_a_permanent_fence()
-> TestResult {
    for fault in [
        ReceiptFault::Early,
        ReceiptFault::OtherStorageHead,
        ReceiptFault::OtherRevision,
        ReceiptFault::ChangedDeclaration,
        ReceiptFault::AlreadyFenced,
    ] {
        verify_receipt(fault).await?;
    }
    Ok(())
}
