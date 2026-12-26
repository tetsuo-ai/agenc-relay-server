//! The running actor: cancellation, quiescence and the phases of a stop.
#![forbid(unsafe_code)]

use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use agenc_relay_crypto::CryptoWorkerError;
use agenc_relay_storage::{ReadPlan, StoredKey, TableId};

use super::support::{account_plan, run_fixture, run_parts};
use super::*;
use crate::bridge::crypto::CryptoJobOutput;
use crate::bridge::{
    CryptoCompletionMessage, CryptoJobId, MAX_STORAGE_READS, StorageReadCompletionMessage,
    StorageReadId,
};
use crate::state_core::fanout::FanoutRequest;
use crate::state_core::inbox::{CloseReason, LifecycleFailure};
use crate::state_core::{CommandObservation, CommandRouter, RouteOutcome, StateCoreContext};
use crate::test_support::varied_entropy;

#[tokio::test]
async fn cancellation_waits_for_the_staged_batch_to_become_durable() -> TestResult {
    let mut fixture = StateCoreFixture::with_registration_router(varied_entropy())?;
    let context = fixture.context_mut()?;
    let plan = account_plan(context, 7)?;
    context
        .stage_durable(plan, FanoutRequest::empty(), None)
        .map_err(|refused| format!("{refused:?}"))?;
    let (exit, _inbox, state) = run_fixture(&mut fixture, |controls| async move {
        controls.token.cancel();
        Ok(controls.inbox)
    })
    .await?;
    assert!(matches!(exit, StateCoreExit::Cancelled), "{exit:?}");
    assert!(
        state
            .context
            .domain()
            .account(agenc_relay_testkit::account_id(7))
            .is_some(),
        "the staged account committed before the core stopped"
    );
    assert!(!state.context.is_storing());
    Ok(())
}

#[tokio::test]
async fn an_idle_core_stops_at_once_when_cancelled() -> TestResult {
    let mut fixture = StateCoreFixture::new(Vec::new())?;
    let (exit, _inbox, state) = run_fixture(&mut fixture, |controls| async move {
        controls.token.cancel();
        Ok(controls.inbox)
    })
    .await?;
    assert!(matches!(exit, StateCoreExit::Cancelled), "{exit:?}");
    assert!(state.context.quiescing);
    Ok(())
}

#[tokio::test]
async fn a_connection_opened_after_quiescence_is_never_acknowledged() -> TestResult {
    let (exit, (_inbox, acknowledged)) = run_core(false, |inbox, lifecycle, _token| async move {
        lifecycle
            .request(LifecyclePhase::Quiesce)
            .await
            .map_err(|_| "quiesce")?;
        let (acknowledgement, accepted) = oneshot::channel();
        send(
            &inbox,
            StateCoreMessage::Opened {
                generation: ConnectionGeneration::new(1),
                purpose: ListenerPurpose::ClientOnion,
                source: SourceAddressKey::onion_listener(),
                sink: FrameSink::new(ConnectionGeneration::new(1), true),
                acknowledgement,
            },
        )
        .await?;
        let acknowledged = accepted.await.is_ok();
        lifecycle
            .request(LifecyclePhase::Stop)
            .await
            .map_err(|_| "stop")?;
        Ok((inbox, acknowledged))
    })
    .await?;
    assert!(matches!(exit, StateCoreExit::Stopped), "{exit:?}");
    assert!(!acknowledged, "a quiescing core admits no connection");
    Ok(())
}

#[tokio::test]
async fn a_flush_waits_until_all_clients_have_read_everything() -> TestResult {
    let (exit, (_inbox, flushed)) = run_core(false, |inbox, lifecycle, _token| async move {
        let sinks = [FrameSink::new(ConnectionGeneration::new(1), true)];
        open_connections(&inbox, &sinks).await?;
        assert_eq!(lifecycle.request(LifecyclePhase::Drain).await, Ok(()));
        let mut flushing = Box::pin(lifecycle.request(LifecyclePhase::Flush));
        let early = tokio::time::timeout(Duration::from_millis(100), &mut flushing).await;
        assert!(early.is_err(), "{early:?}");
        assert_eq!(lifecycle.request(LifecyclePhase::Drain).await, Ok(()));
        assert_eq!(lifecycle.request(LifecyclePhase::Stop).await, Ok(()));
        Ok((inbox, flushing.await))
    })
    .await?;
    assert!(matches!(exit, StateCoreExit::Stopped), "{exit:?}");
    assert_eq!(flushed, Err(LifecycleFailure), "the state owner has ended");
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
    let expected = reads.len();
    let (exit, (_inbox, mut answers), _state) = run_fixture(&mut fixture, |controls| async move {
        let mut answers = Vec::new();
        while answers.len() < expected {
            let answer = tokio::time::timeout(Duration::from_secs(5), answered.recv()).await;
            let Ok(Some(read)) = answer else { break };
            answers.push(read);
        }
        let _stopped = controls.lifecycle.request(LifecyclePhase::Stop).await;
        Ok((controls.inbox, answers))
    })
    .await?;
    assert!(matches!(exit, StateCoreExit::Stopped), "{exit:?}");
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
    let (exit, (_inbox, staged, drained), state) = run_parts(parts, |controls| async move {
        let mut staged = Vec::new();
        while staged.len() < 4 {
            let outcome = tokio::time::timeout(Duration::from_secs(5), outcomes.recv()).await;
            staged.push(outcome.unwrap_or_default());
        }
        let drained = controls.lifecycle.request(LifecyclePhase::Drain).await;
        let _stopped = controls.lifecycle.request(LifecyclePhase::Stop).await;
        Ok((controls.inbox, staged, drained))
    })
    .await?;
    assert!(matches!(exit, StateCoreExit::Stopped), "{exit:?}");
    assert_eq!(staged, vec![Some(Ok(())); 4]);
    assert_eq!(drained, Ok(()));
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
    let (exit, _ends, _state) = run_fixture(&mut fixture, |controls| async move {
        let draining = controls.lifecycle.request(LifecyclePhase::Drain);
        let drained = tokio::time::timeout(Duration::from_secs(5), draining).await?;
        assert_eq!(drained, Ok(()));
        let _stopped = controls.lifecycle.request(LifecyclePhase::Stop).await;
        Ok(controls.inbox)
    })
    .await?;
    assert_eq!(exit, StateCoreExit::Stopped);
    Ok(())
}

#[tokio::test]
async fn a_stop_waits_for_the_work_of_the_router() -> TestResult {
    const A_WHILE: Duration = Duration::from_millis(100);
    for is_cancelled in [false, true] {
        let mut fixture = StateCoreFixture::new(Vec::new())?;
        let is_settled = Arc::new(AtomicBool::new(false));
        fixture.state_mut()?.router = Box::new(WorkingRouter {
            is_settled: Arc::clone(&is_settled),
        });
        let (exit, _ends, _state) = run_fixture(&mut fixture, |controls| async move {
            let sinks = [FrameSink::new(ConnectionGeneration::new(1), true)];
            open_connections(&controls.inbox, &sinks).await?;
            let mut draining = Box::pin(controls.lifecycle.request(LifecyclePhase::Drain));
            let early = tokio::time::timeout(A_WHILE, &mut draining).await;
            assert!(early.is_err(), "{early:?}");
            if is_cancelled {
                controls.token.cancel();
            }
            // The state owner still works, and its clients know nothing yet.
            let quiesced = controls.lifecycle.request(LifecyclePhase::Quiesce).await;
            assert_eq!(quiesced, Ok(()));
            assert_eq!(sinks[0].lines(), [""; 0]);

            is_settled.store(true, Ordering::SeqCst);
            // It looks again after its next step, as it does after an answer to the router.
            let _woken = controls.lifecycle.request(LifecyclePhase::Quiesce).await;
            let drained = tokio::time::timeout(Duration::from_secs(5), draining).await?;
            assert_eq!(drained, Ok(()));
            let lines = sinks[0].lines().concat();
            assert!(lines.contains("Server shutting down"), "{lines}");
            assert_eq!(sinks[0].closed(), Some(CloseReason::Shutdown));
            if !is_cancelled {
                let _stopped = controls.lifecycle.request(LifecyclePhase::Stop).await;
            }
            Ok(controls.inbox)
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
