//! The construction executor against a recording target: receipts, limits, preflight.

use std::error::Error;

use agenc_relay_crypto::StorageDigest;
use agenc_relay_storage::{
    ConstructionCommitReceipt, ConstructionExecutor, ConstructionFinalizationCounters,
    ConstructionLimits, ConstructionTarget, ConstructionTargetBatch, ConstructionTargetWriter,
    ExactCopyTransformer, PersistentRecordValue, StorageConstruction, StorageError,
    StorageFaultInjector, StorageOperationCompletion, TableId,
};

use crate::support::{RekeyConstructionFixture, construction_limits};

#[derive(Default)]
struct RecordingConstructionTarget {
    commit_error: Option<StorageError>,
    stale_receipt: bool,
    finalization_error: Option<StorageError>,
    finalize_error: Option<StorageError>,
    committed_batches: Vec<usize>,
    finalized_operation: Option<StorageDigest>,
}

impl ConstructionTargetWriter for RecordingConstructionTarget {
    fn commit_batch(
        &mut self,
        batch: ConstructionTargetBatch<'_>,
    ) -> Result<ConstructionCommitReceipt, StorageError> {
        if let Some(error) = self.commit_error {
            return Err(error);
        }
        self.committed_batches.push(batch.records.len());
        let committed = if self.stale_receipt {
            batch.successor.target_records_committed.saturating_sub(1)
        } else {
            batch.successor.target_records_committed
        };
        Ok(ConstructionCommitReceipt {
            target_records_committed: committed,
            storage_commit_sequence: 1,
            manifest_sequence: 1,
            state_generation: 1,
            account_service_response_count: 0,
            nonce_draw_high_water: 1,
        })
    }

    fn finalization_counters(
        &mut self,
        _marker: &StorageConstruction,
    ) -> Result<ConstructionFinalizationCounters, StorageError> {
        if let Some(error) = self.finalization_error {
            return Err(error);
        }
        Ok(ConstructionFinalizationCounters {
            storage_commit_sequence: 2,
            manifest_sequence: 2,
            state_generation: 1,
            account_service_response_count: 0,
            nonce_draw_high_water: 2,
        })
    }

    fn finalize(
        &mut self,
        _marker: &StorageConstruction,
        completion: &StorageOperationCompletion,
    ) -> Result<(), StorageError> {
        if let Some(error) = self.finalize_error {
            return Err(error);
        }
        self.finalized_operation = Some(completion.storage_operation_id);
        Ok(())
    }
}

#[test]
fn construction_executor_rejects_source_receipt_and_finalization_failures()
-> Result<(), Box<dyn Error>> {
    let fixture = RekeyConstructionFixture::create()?;

    let (real_target, mut missing_source_executor, mut missing_source) =
        fixture.execution(StorageFaultInjector::disabled())?;
    drop(real_target);
    missing_source.records.clear();
    assert_eq!(
        missing_source_executor.service_batch(
            &mut missing_source,
            &mut ExactCopyTransformer,
            &mut RecordingConstructionTarget::default(),
        ),
        Err(StorageError::StaleState)
    );

    let (real_target, mut failed_commit_executor, mut failed_commit_source) =
        fixture.execution(StorageFaultInjector::disabled())?;
    drop(real_target);
    let mut failed_commit_target = RecordingConstructionTarget {
        commit_error: Some(StorageError::DatabaseRejected),
        ..RecordingConstructionTarget::default()
    };
    assert_eq!(
        failed_commit_executor.service_batch(
            &mut failed_commit_source,
            &mut ExactCopyTransformer,
            &mut failed_commit_target,
        ),
        Err(StorageError::DatabaseRejected)
    );

    let (real_target, mut stale_executor, mut stale_source) =
        fixture.execution(StorageFaultInjector::disabled())?;
    drop(real_target);
    let mut stale_target = RecordingConstructionTarget {
        stale_receipt: true,
        ..RecordingConstructionTarget::default()
    };
    assert_eq!(
        stale_executor.service_batch(
            &mut stale_source,
            &mut ExactCopyTransformer,
            &mut stale_target,
        ),
        Err(StorageError::StaleState)
    );
    assert_eq!(stale_executor.last_receipt(), None);

    let (real_target, mut incomplete_executor, _incomplete_source) =
        fixture.execution(StorageFaultInjector::disabled())?;
    drop(real_target);
    assert_eq!(
        incomplete_executor.finalize(&mut RecordingConstructionTarget::default()),
        Err(StorageError::StaleState)
    );

    for (finalization_error, finalize_error, expected) in [
        (
            Some(StorageError::DatabaseRejected),
            None,
            StorageError::DatabaseRejected,
        ),
        (
            None,
            Some(StorageError::AuthenticationFailed),
            StorageError::AuthenticationFailed,
        ),
    ] {
        let (real_target, mut executor, mut source) =
            fixture.execution(StorageFaultInjector::disabled())?;
        drop(real_target);
        let mut target = RecordingConstructionTarget {
            finalization_error,
            finalize_error,
            ..RecordingConstructionTarget::default()
        };
        assert_eq!(
            executor.service_batch(&mut source, &mut ExactCopyTransformer, &mut target)?,
            2
        );
        assert_eq!(executor.finalize(&mut target), Err(expected));
    }

    let (real_target, mut executor, mut source) =
        fixture.execution(StorageFaultInjector::disabled())?;
    drop(real_target);
    let mut target = RecordingConstructionTarget::default();
    assert_eq!(
        executor.service_batch(&mut source, &mut ExactCopyTransformer, &mut target)?,
        2
    );
    assert_eq!(
        executor.service_batch(&mut source, &mut ExactCopyTransformer, &mut target)?,
        0
    );
    let operation_id = executor.finalize(&mut target)?;
    assert_eq!(target.committed_batches, [2]);
    assert_eq!(target.finalized_operation, Some(operation_id));
    Ok(())
}

#[test]
fn construction_executor_enforces_first_and_accumulated_plaintext_limits()
-> Result<(), Box<dyn Error>> {
    let fixture = RekeyConstructionFixture::create()?;
    let account_bytes = PersistentRecordValue::new(
        TableId::Account,
        1,
        7,
        9,
        None,
        Vec::new(),
        crate::domain_records::live_body(TableId::Account, 132)?,
    )?
    .encode()?
    .len();

    for (batch_bytes, expected) in [
        (account_bytes - 1, Err(StorageError::LimitExceeded)),
        (account_bytes, Ok(1)),
    ] {
        let target = ConstructionTarget::open(
            fixture.open_config_at(&fixture.staging, StorageFaultInjector::disabled())?,
            fixture.target_admission()?,
        )?;
        let marker = target.marker()?;
        let plan = fixture.plan(&marker.identity)?;
        drop(target);
        let limits = ConstructionLimits {
            batch_bytes,
            ..construction_limits()
        };
        let mut executor = ConstructionExecutor::resume(marker, plan, limits)?;
        let mut source = fixture.source()?;
        let mut recording_target = RecordingConstructionTarget::default();
        assert_eq!(
            executor.service_batch(
                &mut source,
                &mut ExactCopyTransformer,
                &mut recording_target,
            ),
            expected
        );
    }
    Ok(())
}

#[test]
fn construction_preflight_rejects_an_oversized_first_record() -> Result<(), Box<dyn Error>> {
    let fixture = RekeyConstructionFixture::create()?;
    let target = ConstructionTarget::open(
        fixture.open_config_at(&fixture.staging, StorageFaultInjector::disabled())?,
        fixture.target_admission()?,
    )?;
    let marker = target.marker()?;
    let plan = fixture.plan(&marker.identity)?;
    let mut source = fixture.source()?;
    let account_bytes = PersistentRecordValue::new(
        TableId::Account,
        1,
        7,
        9,
        None,
        Vec::new(),
        crate::domain_records::live_body(TableId::Account, 132)?,
    )?
    .encode()?
    .len();
    let limits = ConstructionLimits {
        batch_bytes: account_bytes - 1,
        ..construction_limits()
    };
    assert_eq!(
        plan.preflight(
            &marker,
            7,
            0,
            &mut source,
            &mut ExactCopyTransformer,
            limits,
        )
        .map(|_| ()),
        Err(StorageError::LimitExceeded)
    );
    Ok(())
}
