//! Reload admission distinguishes unsent requests from lost acknowledgements.
#![forbid(unsafe_code)]

use super::*;
use crate::test_support::TestResult;
use crate::test_support::audit::rehash_outcomes;

fn activation() -> ReloadActivation {
    ReloadActivation {
        revision: ConfigRevision::INITIAL,
        transaction_id: TransactionId::from_bytes([25; 16]),
        changes_live_state: false,
    }
}

async fn activate(port: &ReloadPort) -> TestResult<AuditedReloadStart> {
    let prepared = PreparedReload::new(&snapshot()?, config()?, parts()?)?;
    let (success, failure) = rehash_outcomes()?;
    Ok(port.activate_audited(prepared, success, failure).await)
}

#[tokio::test]
async fn full_reload_queue_rejects_before_submission_and_allows_retry() -> TestResult {
    let (sender, mut inbox) = mpsc::channel(1);
    let port = ReloadPort { sender };
    let (reply, _response) = oneshot::channel();
    port.sender
        .try_send(ReloadCoreRequest::CommitOutcome {
            activation: activation(),
            reply,
        })
        .map_err(|_| "fill queue")?;
    assert_eq!(
        activate(&port).await?,
        AuditedReloadStart::Refused(ReloadRejection::Busy)
    );
    assert_eq!(
        port.commit_outcome(activation()).await,
        ReloadAuditCommitOutcome::NotCommitted(ReloadRejection::Busy)
    );
    assert!(matches!(
        inbox.try_recv()?,
        ReloadCoreRequest::CommitOutcome { .. }
    ));
    assert!(inbox.try_recv().is_err());
    let (outcome, handled) = tokio::join!(port.commit_outcome(activation()), async {
        let Some(ReloadCoreRequest::CommitOutcome { reply, .. }) = inbox.recv().await else {
            return Err("retry was not delivered");
        };
        reply
            .send(Ok(AuditedReloadResult::Success))
            .map_err(|_| "reply")
    });
    handled?;
    assert_eq!(
        outcome,
        ReloadAuditCommitOutcome::Committed(AuditedReloadResult::Success)
    );
    Ok(())
}

#[tokio::test]
async fn closed_reload_queue_rejects_before_submission() -> TestResult {
    let (sender, inbox) = mpsc::channel(1);
    let port = ReloadPort { sender };
    drop(inbox);
    assert_eq!(
        activate(&port).await?,
        AuditedReloadStart::Refused(ReloadRejection::StorageUnavailable)
    );
    assert_eq!(
        port.commit_outcome(activation()).await,
        ReloadAuditCommitOutcome::NotCommitted(ReloadRejection::StorageUnavailable)
    );
    Ok(())
}

#[tokio::test]
async fn lost_reload_reply_after_submission_remains_indeterminate() -> TestResult {
    let (sender, mut inbox) = mpsc::channel(1);
    let port = ReloadPort { sender };
    let (outcome, received) = tokio::join!(activate(&port), async {
        let received = inbox.recv().await;
        assert!(matches!(
            received,
            Some(ReloadCoreRequest::ActivateAudited { .. })
        ));
        drop(received);
    });
    let () = received;
    assert_eq!(outcome?, AuditedReloadStart::Indeterminate);
    let (outcome, received) = tokio::join!(port.commit_outcome(activation()), async {
        let received = inbox.recv().await;
        assert!(matches!(
            received,
            Some(ReloadCoreRequest::CommitOutcome { .. })
        ));
        drop(received);
    });
    let () = received;
    assert_eq!(outcome, ReloadAuditCommitOutcome::Indeterminate);
    Ok(())
}
