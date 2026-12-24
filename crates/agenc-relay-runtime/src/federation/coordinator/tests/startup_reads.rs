//! Startup table reads keep their exact owners across failure and shutdown.
#![forbid(unsafe_code)]

use super::*;
use crate::bridge::{StorageReadCompletionMessage, StorageReadId};

const PEER: ServerId = ServerId::from_bytes([50; 16]);
const INCARNATION: ServerIncarnation = ServerIncarnation::from_bytes([51; 16]);

async fn next(core: &mut StateCoreFixture) -> TestResult<StorageReadCompletionMessage> {
    tokio::time::timeout(std::time::Duration::from_secs(5), core.next_storage_read()).await?
}

async fn drive(coordinator: &mut FederationCoordinator, core: &mut StateCoreFixture) -> TestResult {
    for _ in 0..64 {
        if coordinator.loaded() || coordinator.counters().violations != 0 {
            return Ok(());
        }
        let message = next(core).await?;
        assert!(coordinator.owns_storage_read(message.read_id));
        coordinator.storage_read_completed(core.context_mut()?, message);
    }
    Err("startup read bound".into())
}

/// Drives startup until the page that holds the peer row completes.
async fn peer_page(
    coordinator: &mut FederationCoordinator,
    core: &mut StateCoreFixture,
) -> TestResult<StorageReadCompletionMessage> {
    for _ in 0..16 {
        let message = next(core).await?;
        if message.result.as_ref().is_ok_and(|result| {
            result
                .records
                .iter()
                .any(|row| row.table == TableId::FederationPeer)
        }) {
            return Ok(message);
        }
        coordinator.storage_read_completed(core.context_mut()?, message);
    }
    Err("no peer page".into())
}

type Fault = fn(&mut agenc_relay_storage::ReadResult) -> TestResult;

fn first(
    result: &mut agenc_relay_storage::ReadResult,
) -> TestResult<&mut agenc_relay_storage::ReadRecord> {
    Ok(result.records.first_mut().ok_or("row")?)
}

fn faults() -> [(&'static str, Fault); 6] {
    [
        ("another table", |result| {
            first(result)?.table = TableId::EdgeOutbox;
            Ok(())
        }),
        ("another key", |result| {
            first(result)?.key = peer_key(ServerId::from_bytes([52; 16]))?;
            Ok(())
        }),
        ("a changed sealed byte", |result| {
            *first(result)?.sealed_record.last_mut().ok_or("bytes")? ^= 1;
            Ok(())
        }),
        ("another commit", |result| {
            result.storage_commit_sequence += 1;
            Ok(())
        }),
        ("an empty truncated page", |result| {
            result.records.clear();
            result.truncated = true;
            Ok(())
        }),
        ("a repeated row", |result| {
            let row = first(result)?;
            let duplicate = agenc_relay_storage::ReadRecord {
                table: row.table,
                key: row.key.clone(),
                sealed_record: row.sealed_record.clone(),
            };
            result.records.push(duplicate);
            Ok(())
        }),
    ]
}

#[tokio::test]
async fn repeated_startup_keeps_the_first_table_read_owner_until_completion() -> TestResult {
    let mut core = StateCoreFixture::with_registration_router(entropy_script())?;
    let budget = core.context_mut()?.backing_budget_for_test();
    let baseline = budget.charged();
    let mut coordinator = standalone_coordinator(PEER);
    coordinator.startup(core.context_mut()?);
    let message = next(&mut core).await?;
    let charged = budget.charged();
    assert!(charged > baseline);
    coordinator.startup(core.context_mut()?);
    assert!(coordinator.owns_storage_read(message.read_id));
    assert_eq!(budget.charged(), charged);
    coordinator.storage_read_completed(core.context_mut()?, message);
    assert_eq!(budget.charged(), baseline);
    assert_eq!(coordinator.counters().violations, 1);
    assert!(!coordinator.loaded());
    Ok(())
}

#[tokio::test]
async fn wrong_read_id_and_quiescing_do_not_transfer_ownership_or_start_more_reads() -> TestResult {
    let mut core = StateCoreFixture::with_registration_router(entropy_script())?;
    let budget = core.context_mut()?.backing_budget_for_test();
    let baseline = budget.charged();
    let mut coordinator = standalone_coordinator(PEER);
    coordinator.startup(core.context_mut()?);
    let message = next(&mut core).await?;
    let id = message.read_id;
    let charged = budget.charged();
    coordinator.storage_read_completed(
        core.context_mut()?,
        StorageReadCompletionMessage {
            read_id: StorageReadId::new(id.get() + 1),
            result: Err(agenc_relay_storage::StorageError::Unavailable),
        },
    );
    assert!(coordinator.owns_storage_read(id));
    assert_eq!(budget.charged(), charged);
    core.context_mut()?.quiesce_for_test();
    coordinator.storage_read_completed(core.context_mut()?, message);
    assert_eq!(budget.charged(), baseline);
    assert_eq!(coordinator.counters().violations, 0);
    assert!(!coordinator.loaded());
    assert!(
        tokio::time::timeout(
            std::time::Duration::from_millis(20),
            core.next_storage_read()
        )
        .await
        .is_err()
    );
    Ok(())
}

#[tokio::test]
async fn storage_retry_releases_the_old_owner_before_reserving_its_replacement() -> TestResult {
    let mut core = StateCoreFixture::with_registration_router(entropy_script())?;
    let budget = core.context_mut()?.backing_budget_for_test();
    let mut coordinator = standalone_coordinator(PEER);
    coordinator.startup(core.context_mut()?);
    let mut message = next(&mut core).await?;
    let old = message.read_id;
    let held = core.context_mut()?.reserve_output_backing(usize::try_from(
        budget.available().checked_sub(8192).ok_or("headroom")?,
    )?)?;
    let charged = budget.charged();
    message.result = Err(agenc_relay_storage::StorageError::Unavailable);
    coordinator.storage_read_completed(core.context_mut()?, message);
    assert_eq!(budget.charged(), charged);
    let replacement = next(&mut core).await?;
    assert_ne!(replacement.read_id, old);
    assert!(coordinator.owns_storage_read(replacement.read_id));
    drop(held);
    coordinator.storage_read_completed(core.context_mut()?, replacement);
    drive(&mut coordinator, &mut core).await?;
    assert!(coordinator.loaded());
    Ok(())
}

#[tokio::test]
async fn memory_refusal_before_the_first_read_can_retry_after_capacity_returns() -> TestResult {
    let mut core = StateCoreFixture::with_registration_router(entropy_script())?;
    let budget = core.context_mut()?.backing_budget_for_test();
    let held = core.context_mut()?.reserve_output_backing(usize::try_from(
        budget.available().checked_sub(8192).ok_or("headroom")?,
    )?)?;
    let charged = budget.charged();
    let mut coordinator = standalone_coordinator(PEER);
    coordinator.startup(core.context_mut()?);
    assert_eq!(budget.charged(), charged);
    assert!(
        tokio::time::timeout(
            std::time::Duration::from_millis(20),
            core.next_storage_read()
        )
        .await
        .is_err()
    );
    drop(held);
    coordinator.continue_restore(core.context_mut()?);
    drive(&mut coordinator, &mut core).await?;
    assert!(coordinator.loaded());
    Ok(())
}

#[tokio::test]
async fn a_page_that_is_not_the_requested_rows_refuses_startup() -> TestResult {
    for (name, fault) in faults() {
        let mut core = StateCoreFixture::with_registration_router_and_records(
            entropy_script(),
            vec![restored_peer_record(PEER, INCARNATION, PeerPhase::Ready)?],
        )?;
        let mut coordinator = standalone_coordinator(PEER);
        coordinator.startup(core.context_mut()?);
        let mut message = peer_page(&mut coordinator, &mut core).await?;
        let result = message
            .result
            .as_mut()
            .map_err(|error| format!("read: {error:?}"))?;
        fault(result)?;
        coordinator.storage_read_completed(core.context_mut()?, message);
        assert!(!coordinator.loaded(), "{name}");
        assert_eq!(coordinator.counters().violations, 1, "{name}");
    }
    Ok(())
}
