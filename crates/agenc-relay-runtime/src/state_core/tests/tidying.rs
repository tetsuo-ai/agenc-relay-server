//! When storage refuses something that the relay does of its own accord, all work of this kind
//! pauses. Otherwise it would come again at once, and the clients would never have their turn.
#![forbid(unsafe_code)]

use agenc_relay_storage::StorageError;

use super::settled_batches::listen;
use super::support::{account_plan, run_fixture};
use super::*;
use crate::state_core::fanout::FanoutRequest;
use crate::state_core::{CommandObservation, CommandRouter, RouteOutcome, StateCoreContext};
use crate::test_support::{SteppedClock, varied_entropy};

const LINES: u64 = 4;
/// More than fits between two lines, so that a relay without a pause shows.
const ENOUGH: u32 = 1_000;

fn stage(context: &mut StateCoreContext) {
    let plan = account_plan(context, 7).unwrap();
    let staged = context.stage_durable(plan, FanoutRequest::empty(), None);
    assert!(staged.is_ok());
}

/// Somebody waits for the change that is stored.
#[test]
fn nothing_is_tidied_up_while_storage_is_busy() -> TestResult {
    let mut fixture = StateCoreFixture::new(Vec::new())?;
    let context = fixture.context_mut()?;
    stage(context);
    assert!(context.tidy_up(stage).is_none());
    Ok(())
}

#[test]
fn after_a_refusal_the_relays_own_work_waits_for_a_second() -> TestResult {
    let mut fixture = StateCoreFixture::new(varied_entropy())?;
    let state = fixture.state_mut()?;
    let heard = listen(state);
    let refused_at = state.context.now();
    assert!(state.context.tidy_up(stage).is_some());
    state.reject_fixture_batch_before_submission(StorageError::LimitExceeded)?;
    assert_eq!(heard.take(), ["rejected", "free"]);
    let end = refused_at.checked_add(1_000)?;
    assert_eq!(state.context.next_wake(), Some(end));

    // The changes of the clients do not wait, and do not end the pause.
    stage(&mut state.context);
    state.reject_fixture_batch_before_submission(StorageError::LimitExceeded)?;
    assert_eq!(heard.take(), ["rejected", "free"]);
    state.context.set_monotonic_for_test(end.get() - 1);
    state.step_wake();
    assert!(state.context.tidy_up(stage).is_none());
    assert_eq!(heard.take(), [""; 0]);

    state.context.set_monotonic_for_test(end.get());
    state.step_wake();
    assert_eq!(heard.take(), ["free"], "the router may go on");
    assert_eq!(state.context.next_wake(), None);
    assert!(state.context.tidy_up(stage).is_some());
    Ok(())
}

#[tokio::test]
async fn a_pause_that_ends_during_a_change_ends_for_the_router_when_that_is_stored() -> TestResult {
    let mut fixture = StateCoreFixture::new(varied_entropy())?;
    let state = fixture.state_mut()?;
    let heard = listen(state);
    assert!(state.context.tidy_up(stage).is_some());
    state.reject_fixture_batch_before_submission(StorageError::LimitExceeded)?;
    stage(&mut state.context);
    assert_eq!(heard.take(), ["rejected", "free"]);
    let end = state.context.now().get() + 1_000;
    state.context.set_monotonic_for_test(end);
    state.step_wake();
    assert_eq!(heard.take(), [""; 0]);
    fixture.commit_staged_batch().await?;
    assert_eq!(heard.take(), ["applied", "free"]);
    assert_eq!(fixture.context_mut()?.next_wake(), None);
    Ok(())
}

/// Otherwise clients whose changes are refused could keep the relay from tidying up.
#[test]
fn a_refused_change_of_a_client_starts_no_pause() -> TestResult {
    let mut fixture = StateCoreFixture::new(varied_entropy())?;
    let state = fixture.state_mut()?;
    stage(&mut state.context);
    state.reject_fixture_batch_before_submission(StorageError::LimitExceeded)?;
    assert!(state.context.tidy_up(stage).is_some());
    Ok(())
}

/// A router that always has something to tidy up. It notes at each line of a client how often it
/// has tried.
struct Tidy {
    tries: u32,
    noted: mpsc::Sender<u32>,
}

impl CommandRouter for Tidy {
    fn route(
        &mut self,
        context: &mut StateCoreContext,
        generation: ConnectionGeneration,
        message: agenc_relay_client_wire::ParsedMessage,
        observation: CommandObservation,
    ) -> RouteOutcome {
        let _sent = self.noted.try_send(self.tries);
        super::super::DefaultRouter.route(context, generation, message, observation)
    }

    fn batch_settled(&mut self, context: &mut StateCoreContext) {
        if self.tries < ENOUGH && context.tidy_up(stage).is_some() {
            self.tries += 1;
        }
    }
}

#[tokio::test]
async fn a_client_is_served_while_the_database_is_full() -> TestResult {
    let generation = ConnectionGeneration::new(1);
    let mut fixture = StateCoreFixture::new(Vec::new())?;
    let state = fixture.state_mut()?;
    let clock = SteppedClock::start();
    state.context.use_clock_for_test(&clock)?;
    state.context.use_system_entropy_for_test();
    state.context.ceilings.database_max_bytes = 1;
    let (noted, mut notes) = mpsc::channel(8);
    state.router = Box::new(Tidy { tries: 0, noted });
    state.router.batch_settled(&mut state.context);
    let (exit, tries, _state) = run_fixture(&mut fixture, |controls| async move {
        let (acknowledgement, _accepted) = oneshot::channel();
        let opened = StateCoreMessage::Opened {
            generation,
            purpose: ListenerPurpose::ClientOnion,
            source: SourceAddressKey::onion_listener(),
            sink: FrameSink::new(generation, true),
            acknowledgement,
        };
        controls.inbox.send(opened).await.map_err(|_| "open")?;
        let mut tries = Vec::new();
        for sequence in 1..=LINES {
            let line = parse_message(FramedLine::new("PING :busy")?)?.ok_or("line")?;
            let line = StateCoreMessage::Line {
                generation,
                sequence,
                message: Box::new(line),
                place: None,
            };
            controls.inbox.send(line).await.map_err(|_| "line")?;
            tries.push(notes.recv().await.ok_or("no note")?);
        }
        let _stopped = controls.lifecycle.request(LifecyclePhase::Stop).await;
        Ok(tries)
    })
    .await?;
    assert!(matches!(exit, StateCoreExit::Stopped), "{exit:?}");
    assert_eq!(tries, [1; 4]);
    Ok(())
}
