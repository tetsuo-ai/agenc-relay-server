//! The router hears when storage is free again, however the last batch or change has ended. Whoever
//! was refused as busy tries again then.
#![forbid(unsafe_code)]

use std::sync::{Mutex, PoisonError};

use agenc_relay_storage::{CommitOutcome, StorageError};

use super::reload_barrier_fences::provisional;
use super::support::{account_plan, submit_audit};
use super::*;
use crate::bridge::StorageCompletionMessage;
use crate::runtime_config::ReloadCoreRequest;
use crate::state_core::fanout::FanoutRequest;
use crate::state_core::{
    CommandObservation, CommandRouter, DefaultRouter, RouteOutcome, StagedOrigin, StateCore,
    StateCoreContext,
};
use crate::test_support::varied_entropy;

/// Writes down what the core tells its router about a batch.
#[derive(Clone, Default)]
pub(super) struct Heard(Arc<Mutex<Vec<&'static str>>>);

impl Heard {
    fn note(&self, word: &'static str) {
        self.words().push(word);
    }

    fn words(&self) -> std::sync::MutexGuard<'_, Vec<&'static str>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Everything since the last question.
    pub(super) fn take(&self) -> Vec<&'static str> {
        std::mem::take(&mut *self.words())
    }
}

impl CommandRouter for Heard {
    fn route(
        &mut self,
        context: &mut StateCoreContext,
        generation: ConnectionGeneration,
        message: agenc_relay_client_wire::ParsedMessage,
        observation: CommandObservation,
    ) -> RouteOutcome {
        DefaultRouter.route(context, generation, message, observation)
    }

    fn batch_rejected(
        &mut self,
        _context: &mut StateCoreContext,
        _origin: Option<StagedOrigin>,
        _error: StorageError,
    ) {
        self.note("rejected");
    }

    fn batch_applied(&mut self, _context: &mut StateCoreContext) {
        self.note("applied");
    }

    fn batch_settled(&mut self, context: &mut StateCoreContext) {
        self.note(if context.is_storing() { "busy" } else { "free" });
    }
}

/// Puts a router that listens into the core.
pub(super) fn listen(state: &mut StateCore) -> Heard {
    let heard = Heard::default();
    state.router = Box::new(heard.clone());
    heard
}

/// Stages a plan that has to be stored.
fn stage(state: &mut StateCore) -> TestResult {
    let plan = account_plan(&state.context, 7)?;
    let staged = state
        .context
        .stage_durable(plan, FanoutRequest::empty(), None);
    staged.map_err(|refused| format!("{refused:?}"))?;
    Ok(())
}

#[test]
fn a_batch_that_storage_never_gets_leaves_it_free() -> TestResult {
    let mut fixture = StateCoreFixture::new(varied_entropy())?;
    let state = fixture.state_mut()?;
    let heard = listen(state);
    stage(state)?;
    state.context.ceilings.database_max_bytes = 1;
    assert_eq!(state.step_batch(), None);
    assert_eq!(heard.take(), ["rejected", "free"], "it is too large");

    let mut fixture = StateCoreFixture::new(varied_entropy())?;
    let mut parts = fixture.take_run_parts()?;
    let state = &mut parts.state;
    let heard = listen(state);
    stage(state)?;
    drop(fixture);
    assert_eq!(state.step_batch(), None);
    assert_eq!(heard.take(), ["rejected", "free"], "storage has closed");
    Ok(())
}

#[tokio::test]
async fn storage_is_free_after_its_answer() -> TestResult {
    let refusal = CommitOutcome::Rejected(StorageError::QueueFull);
    for (refusal, first) in [(None, "applied"), (Some(refusal), "rejected")] {
        let mut fixture = StateCoreFixture::new(varied_entropy())?;
        let mut parts = fixture.take_run_parts()?;
        let state = &mut parts.state;
        let heard = listen(state);
        stage(state)?;
        assert_eq!(state.step_batch(), None);
        assert_eq!(heard.take(), [""; 0], "it is with storage");
        let mut answer = parts.storage.recv().await.ok_or("no answer")?;
        if let Some(refusal) = refusal {
            answer.outcome = refusal;
        }
        assert_eq!(state.step_completion(answer), None);
        assert_eq!(heard.take(), [first, "free"]);
    }
    Ok(())
}

#[tokio::test]
async fn storage_is_free_after_an_administrative_change() -> TestResult {
    let mut fixture = StateCoreFixture::new(varied_entropy())?;
    let mut parts = fixture.take_run_parts()?;
    let state = &mut parts.state;
    let heard = listen(state);
    let _answer = submit_audit(state)?;
    let stored = parts.storage.recv().await.ok_or("no answer")?;
    assert_eq!(heard.take(), [""; 0]);
    assert_eq!(state.step_completion(stored), None);
    assert_eq!(heard.take(), ["free"]);

    let (transaction_id, _answer) = submit_audit(state)?;
    let refused = StorageCompletionMessage {
        transaction_id,
        outcome: CommitOutcome::Rejected(StorageError::QueueFull),
    };
    assert_eq!(state.step_completion(refused), None);
    assert_eq!(heard.take(), ["free"]);
    Ok(())
}

/// The storage limits of a reload hold only once it is final.
#[tokio::test]
async fn storage_is_free_after_a_reload_when_it_is_final() -> TestResult {
    let (mut fixture, activation) = provisional()?;
    let mut parts = fixture.take_run_parts()?;
    let state = &mut parts.state;
    let heard = listen(state);
    let (reply, _answer) = oneshot::channel();
    let store_outcome = ReloadCoreRequest::CommitOutcome { activation, reply };
    assert_eq!(state.step_reload_request(store_outcome), None);
    let stored = parts.storage.recv().await.ok_or("no answer")?;
    assert_eq!(state.step_completion(stored), None);
    assert_eq!(heard.take(), [""; 0]);

    let (reply, mut answer) = oneshot::channel();
    let finalize = ReloadCoreRequest::Finalize { activation, reply };
    assert_eq!(state.step_reload_request(finalize), None);
    assert!(answer.try_recv()?.is_ok());
    assert_eq!(heard.take(), ["free"]);
    Ok(())
}
