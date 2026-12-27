//! What happens while the state owner ends: what it still does, and what it does not begin any more.
#![forbid(unsafe_code)]

use std::sync::atomic::{AtomicBool, Ordering};

use agenc_relay_crypto::CryptoWorkerError;
use agenc_relay_storage::{ReadPlan, StoredKey, TableId};

use super::support::{account_plan, run};
use super::*;
use crate::bridge::crypto::CryptoJobOutput;
use crate::bridge::{
    CryptoCompletionMessage, CryptoJobId, MAX_STORAGE_READS, StorageReadCompletionMessage,
    StorageReadId,
};
use crate::state_core::fanout::FanoutRequest;
use crate::state_core::inbox::{CloseReason, LifecycleFailure};
use crate::state_core::{CommandObservation, CommandRouter, RouteOutcome, StateCoreContext};
use crate::test_support::go_through;

/// Long enough to see that something waits.
const A_WHILE: Duration = Duration::from_millis(100);

#[tokio::test]
async fn what_is_staged_is_stored_before_a_cancelled_core_ends() -> TestResult {
    let mut fixture = StateCoreFixture::with_registration_router(varied_entropy())?;
    stage_account(fixture.context_mut()?, 7)?;
    let (exit, _controls, state) = run(fixture.take_run_parts()?, async |controls| {
        controls.token.cancel();
        Ok(controls)
    })
    .await?;
    assert_eq!(exit, StateCoreExit::Cancelled);
    let account = agenc_relay_testkit::account_id(7);
    assert!(state.context.domain().account(account).is_some());
    assert!(!state.context.is_storing());
    Ok(())
}

#[tokio::test]
async fn an_idle_core_stops_at_once_when_cancelled() -> TestResult {
    let mut fixture = StateCoreFixture::new(Vec::new())?;
    let (exit, _controls, state) = run(fixture.take_run_parts()?, async |controls| {
        controls.token.cancel();
        Ok(controls)
    })
    .await?;
    assert_eq!(exit, StateCoreExit::Cancelled);
    assert!(state.context.quiescing);
    Ok(())
}

#[tokio::test]
async fn a_relay_that_stops_takes_no_new_connection() -> TestResult {
    let mut fixture = StateCoreFixture::new(Vec::new())?;
    serve(fixture.take_run_parts()?, async |controls| {
        go_through(&controls.lifecycle, &[LifecyclePhase::Quiesce]).await?;
        let (message, outcome) = opened(FrameSink::new(ConnectionGeneration::new(1), true));
        send(&controls.inbox, message).await?;
        assert!(outcome.await.is_err());
        Ok(())
    })
    .await?;
    Ok(())
}

#[tokio::test]
async fn a_flush_waits_until_all_clients_have_read_everything() -> TestResult {
    let mut fixture = StateCoreFixture::new(Vec::new())?;
    let (exit, _controls, _state) = run(fixture.take_run_parts()?, async |controls| {
        let lifecycle = &controls.lifecycle;
        open_connections(&controls.inbox, &connections(1)).await?;
        go_through(lifecycle, &[LifecyclePhase::Drain]).await?;
        let mut flushing = Box::pin(lifecycle.request(LifecyclePhase::Flush));
        let early = tokio::time::timeout(A_WHILE, &mut flushing).await;
        assert!(early.is_err(), "{early:?}");
        go_through(lifecycle, &[LifecyclePhase::Drain, LifecyclePhase::Stop]).await?;
        assert_eq!(
            flushing.await,
            Err(LifecycleFailure),
            "the relay has stopped"
        );
        Ok(controls)
    })
    .await?;
    assert_eq!(exit, StateCoreExit::Stopped);
    Ok(())
}

/// A router that stages a plan for each read and each crypto job it waited
/// for, and tells whether there was room for it.
struct StagingRouter {
    next_account: u8,
    staged: mpsc::Sender<Result<(), String>>,
}

impl StagingRouter {
    fn stage(&mut self, context: &mut StateCoreContext) {
        self.next_account += 1;
        let staged = stage_account(context, self.next_account);
        let _sent = self
            .staged
            .try_send(staged.map_err(|error| error.to_string()));
    }
}

fn stage_account(context: &mut StateCoreContext, seed: u8) -> TestResult {
    let plan = account_plan(context, seed)?;
    context
        .stage_durable(plan, FanoutRequest::empty(), None)
        .map_err(|refused| format!("{refused:?}"))?;
    Ok(())
}

impl CommandRouter for StagingRouter {
    fn route(
        &mut self,
        context: &mut StateCoreContext,
        generation: ConnectionGeneration,
        message: agenc_relay_client_wire::ParsedMessage,
        observation: CommandObservation,
    ) -> RouteOutcome {
        crate::state_core::DefaultRouter.route(context, generation, message, observation)
    }

    fn crypto_completed(
        &mut self,
        context: &mut StateCoreContext,
        _message: CryptoCompletionMessage<CryptoJobOutput>,
    ) {
        self.stage(context);
    }

    fn storage_read_completed(
        &mut self,
        context: &mut StateCoreContext,
        _message: StorageReadCompletionMessage,
    ) {
        self.stage(context);
    }
}

/// Tells which of its reads are done.
struct ReadingRouter(mpsc::Sender<StorageReadId>);

impl CommandRouter for ReadingRouter {
    fn route(
        &mut self,
        context: &mut StateCoreContext,
        generation: ConnectionGeneration,
        message: agenc_relay_client_wire::ParsedMessage,
        observation: CommandObservation,
    ) -> RouteOutcome {
        crate::state_core::DefaultRouter.route(context, generation, message, observation)
    }

    fn storage_read_completed(
        &mut self,
        _context: &mut StateCoreContext,
        message: StorageReadCompletionMessage,
    ) {
        let _sent = self.0.try_send(message.read_id);
    }
}

#[tokio::test]
async fn reads_that_have_to_wait_are_answered_as_well() -> TestResult {
    let mut fixture = StateCoreFixture::new(varied_entropy())?;
    let (done, mut answered) = mpsc::channel(4 * MAX_STORAGE_READS);
    fixture.state_mut()?.router = Box::new(ReadingRouter(done));
    let context = fixture.context_mut()?;
    let mut reads = Vec::new();
    for _ in 0..3 * MAX_STORAGE_READS {
        let key = StoredKey::new(vec![1])?;
        reads.push(context.submit_storage_read(ReadPlan::exact(TableId::OpaqueRecord, key))?);
    }
    let (mut answers, _state) = serve(fixture.take_run_parts()?, async |_controls| {
        let mut answers = Vec::new();
        while answers.len() < reads.len() {
            let answer = tokio::time::timeout(PATIENCE, answered.recv()).await?;
            answers.push(answer.ok_or("the router is gone")?);
        }
        Ok(answers)
    })
    .await?;
    answers.sort_unstable();
    assert_eq!(answers, reads);
    Ok(())
}

#[tokio::test]
async fn a_router_may_stage_a_plan_for_everything_it_waited_for() -> TestResult {
    let mut fixture = StateCoreFixture::with_federation_coordinator(varied_entropy(), Vec::new())?;
    let (staged, mut outcomes) = mpsc::channel(4);
    fixture.state_mut()?.router = Box::new(StagingRouter {
        next_account: 10,
        staged,
    });
    let context = fixture.context_mut()?;
    for _ in 0..2 {
        let key = StoredKey::new(vec![1])?;
        context.submit_storage_read(ReadPlan::exact(TableId::OpaqueRecord, key))?;
    }
    let before = context.head.storage_commit_sequence;
    stage_account(context, 10)?;
    let mut parts = fixture.take_run_parts()?;
    let (crypto, completions) = mpsc::channel(2);
    for job in 1..=2 {
        crypto.try_send(CryptoCompletionMessage {
            job_id: CryptoJobId::new(job),
            output: Err(CryptoWorkerError::QueueFull),
        })?;
    }
    parts.crypto = completions;
    let ((), state) = serve(parts, async |controls| {
        for _ in 0..4 {
            let staged = tokio::time::timeout(PATIENCE, outcomes.recv()).await?;
            assert_eq!(staged, Some(Ok(())));
        }
        go_through(&controls.lifecycle, &[LifecyclePhase::Drain]).await
    })
    .await?;
    assert_eq!(state.context.head.storage_commit_sequence, before + 5);
    Ok(())
}

/// A router whose work is over when the test says so.
struct WorkingRouter {
    is_settled: Arc<AtomicBool>,
}

impl CommandRouter for WorkingRouter {
    fn route(
        &mut self,
        context: &mut StateCoreContext,
        generation: ConnectionGeneration,
        message: agenc_relay_client_wire::ParsedMessage,
        observation: CommandObservation,
    ) -> RouteOutcome {
        crate::state_core::DefaultRouter.route(context, generation, message, observation)
    }

    fn is_settled(&self) -> bool {
        self.is_settled.load(Ordering::SeqCst)
    }
}

/// A router that waits for something until it is told that a change is in vain.
#[derive(Default)]
struct PatientRouter {
    has_given_up: bool,
}

impl CommandRouter for PatientRouter {
    fn route(
        &mut self,
        context: &mut StateCoreContext,
        generation: ConnectionGeneration,
        message: agenc_relay_client_wire::ParsedMessage,
        observation: CommandObservation,
    ) -> RouteOutcome {
        crate::state_core::DefaultRouter.route(context, generation, message, observation)
    }

    fn is_settled(&self) -> bool {
        self.has_given_up
    }

    fn give_up_changes(&mut self, context: &mut StateCoreContext) {
        assert!(context.quiescing, "changes are still possible");
        self.has_given_up = true;
    }
}

#[tokio::test]
async fn a_stop_ends_the_wait_for_changes() -> TestResult {
    let mut fixture = StateCoreFixture::new(Vec::new())?;
    fixture.state_mut()?.router = Box::new(PatientRouter::default());
    serve(fixture.take_run_parts()?, async |controls| {
        go_through(&controls.lifecycle, &[LifecyclePhase::Drain]).await
    })
    .await?;
    Ok(())
}

#[tokio::test]
async fn a_stop_waits_for_the_work_of_the_router() -> TestResult {
    for is_cancelled in [false, true] {
        let mut fixture = StateCoreFixture::new(Vec::new())?;
        let is_settled = Arc::new(AtomicBool::new(false));
        fixture.state_mut()?.router = Box::new(WorkingRouter {
            is_settled: Arc::clone(&is_settled),
        });
        let (exit, _controls, _state) = run(fixture.take_run_parts()?, async |controls| {
            let sinks = connections(1);
            open_connections(&controls.inbox, &sinks).await?;
            let mut draining = Box::pin(controls.lifecycle.request(LifecyclePhase::Drain));
            let early = tokio::time::timeout(A_WHILE, &mut draining).await;
            assert!(early.is_err(), "{early:?}");
            if is_cancelled {
                controls.token.cancel();
            }
            // The state owner still works, and its clients know nothing yet.
            go_through(&controls.lifecycle, &[LifecyclePhase::Quiesce]).await?;
            assert_eq!(sinks[0].lines(), [""; 0]);

            is_settled.store(true, Ordering::SeqCst);
            // It looks again after its next step, as it does after an answer to the router.
            let _woken = controls.lifecycle.request(LifecyclePhase::Quiesce).await;
            assert_eq!(tokio::time::timeout(PATIENCE, draining).await?, Ok(()));
            let lines = sinks[0].lines().concat();
            assert!(lines.contains("Server shutting down"), "{lines}");
            assert_eq!(sinks[0].closed(), Some(CloseReason::Shutdown));
            if !is_cancelled {
                go_through(&controls.lifecycle, &[LifecyclePhase::Stop]).await?;
            }
            Ok(controls)
        })
        .await?;
        let expected = if is_cancelled {
            StateCoreExit::Cancelled
        } else {
            StateCoreExit::Stopped
        };
        assert_eq!(exit, expected);
    }
    Ok(())
}
