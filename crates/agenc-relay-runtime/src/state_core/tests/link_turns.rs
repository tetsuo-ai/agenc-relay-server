//! Links that always have something to do take turns with everybody else, and what nobody waits
//! for comes last.

#![forbid(unsafe_code)]

use agenc_relay_admin::StatsSelector;

use super::support::{Controls, account_plan, run_fixture};
use super::*;
use crate::runtime_config::{
    PreparedReload, ReloadOutcome, RuntimeConfigHandle, RuntimeConfigSnapshot,
};
use crate::state_core::fanout::FanoutRequest;
use crate::state_core::{CommandObservation, CommandRouter, RouteOutcome, StateCoreContext};
use crate::test_support::{SteppedClock, golden_config, golden_parts, golden_snapshot};

const LINES: u64 = 4;
/// More than fits between two events, so that work without turns shows.
const PARTS: u8 = 100;

#[derive(Clone, Copy, Eq, PartialEq)]
enum Work {
    OfLinks,
    /// Every part of it is a batch.
    OfLinksInBatches,
    /// Every part is a batch, and the next part follows at once unless others wait.
    OfLinksInARow,
    Idle,
}

/// A router with much to do. It notes how much of that it had done at each line of a client and
/// at a reload.
struct Busy {
    work: Work,
    done: u8,
    noted: mpsc::Sender<u8>,
}

impl Busy {
    fn note(&self) {
        let _sent = self.noted.try_send(self.done);
    }
}

impl CommandRouter for Busy {
    fn route(
        &mut self,
        context: &mut StateCoreContext,
        generation: ConnectionGeneration,
        message: agenc_relay_client_wire::ParsedMessage,
        observation: CommandObservation,
    ) -> RouteOutcome {
        self.note();
        super::super::DefaultRouter.route(context, generation, message, observation)
    }

    fn config_reloaded(
        &mut self,
        _context: &mut StateCoreContext,
        _snapshot: &RuntimeConfigSnapshot,
    ) {
        self.note();
    }

    fn has_federation_work(&self) -> bool {
        self.work != Work::Idle && self.done < PARTS
    }

    fn continue_federation(&mut self, context: &mut StateCoreContext) {
        self.done += 1;
        if self.work != Work::OfLinks {
            let plan = account_plan(context, self.done).unwrap();
            let staged = context.stage_durable(plan, FanoutRequest::empty(), None);
            assert!(staged.is_ok());
        }
    }

    fn batch_applied(&mut self, context: &mut StateCoreContext) {
        if self.work == Work::OfLinksInARow && !context.others_wait() && self.has_federation_work()
        {
            self.continue_federation(context);
        }
    }

    fn has_idle_work(&self) -> bool {
        self.work == Work::Idle && self.done < PARTS
    }

    fn continue_idle_work(&mut self, _context: &mut StateCoreContext) {
        self.done += 1;
    }
}

/// Runs a state owner that is busy with `work`, until `driver` has done its part.
async fn run_busy<Driver, Output>(
    fixture: &mut StateCoreFixture,
    work: Work,
    driver: impl FnOnce(mpsc::Receiver<u8>, Controls) -> Driver,
) -> TestResult<Output>
where
    Driver: Future<Output = TestResult<(Output, Controls)>>,
{
    let (noted, notes) = mpsc::channel(8);
    let state = fixture.state_mut()?;
    state
        .context_mut()
        .use_clock_for_test(&SteppedClock::start())?;
    state.context_mut().use_system_entropy_for_test();
    state.router = Box::new(Busy {
        work,
        done: 0,
        noted,
    });
    let (exit, output, _state) = run_fixture(fixture, |controls| async move {
        let (output, controls) = driver(notes, controls).await?;
        let _stopped = controls.lifecycle.request(LifecyclePhase::Stop).await;
        Ok(output)
    })
    .await?;
    assert!(matches!(exit, StateCoreExit::Stopped), "{exit:?}");
    Ok(output)
}

/// How much work was done when each line of a client was read. The lines were there first.
async fn work_done_at_each_line(work: Work) -> TestResult<Vec<u8>> {
    let generation = ConnectionGeneration::new(1);
    let mut fixture = StateCoreFixture::new(Vec::new())?;
    let state = fixture.state_mut()?;
    state.install_client_inputs()?;
    let (acknowledgement, mut accepted) = oneshot::channel();
    let opened = state.step_message(StateCoreMessage::Opened {
        generation,
        purpose: ListenerPurpose::ClientOnion,
        source: SourceAddressKey::onion_listener(),
        sink: FrameSink::new(generation, true),
        acknowledgement,
    });
    assert!(opened.is_none());
    let ConnectionOpenOutcome::AcceptedInput(port) = accepted.try_recv()? else {
        return Err("input port missing".into());
    };
    for sequence in 1..=LINES {
        port.send(StateCoreMessage::Line {
            generation,
            sequence,
            message: Box::new(parse_message(FramedLine::new("PING :busy")?)?.ok_or("line")?),
            place: None,
        })?;
    }
    run_busy(&mut fixture, work, |mut notes, controls| async move {
        let mut done = Vec::new();
        for _ in 0..LINES {
            done.push(notes.recv().await.ok_or("a line")?);
        }
        Ok((done, controls))
    })
    .await
}

#[tokio::test]
async fn busy_links_and_a_client_take_turns() -> TestResult {
    for work in [Work::OfLinks, Work::OfLinksInBatches, Work::OfLinksInARow] {
        assert_eq!(Box::pin(work_done_at_each_line(work)).await?, [1, 2, 3, 4]);
    }
    Ok(())
}

#[tokio::test]
async fn what_nobody_waits_for_is_done_after_all_else() -> TestResult {
    assert_eq!(Box::pin(work_done_at_each_line(Work::Idle)).await?, [0; 4]);
    Ok(())
}

#[tokio::test]
async fn an_administrator_waits_for_one_batch_of_the_links() -> TestResult {
    let mut fixture = StateCoreFixture::new(Vec::new())?;
    let port = fixture.install_admin_port()?;
    let work = Work::OfLinksInARow;
    let stored = run_busy(&mut fixture, work, |_notes, controls| async move {
        let mut stored = Vec::new();
        for _ in 0..4 {
            let answer = port
                .snapshot()
                .await
                .map_err(|error| format!("{error:?}"))?;
            stored.push(answer.values(StatsSelector::Storage)[8]);
        }
        Ok((stored, controls))
    })
    .await?;
    assert!(stored[3] <= stored[0] + 3, "batches stored: {stored:?}");
    Ok(())
}

#[tokio::test]
async fn a_reload_waits_for_one_batch_of_the_links() -> TestResult {
    let mut fixture = StateCoreFixture::new(Vec::new())?;
    let handle = RuntimeConfigHandle::new(golden_snapshot("AgenC", None)?);
    let (port, _admission) = fixture.install_reload_port(handle.clone())?;
    let parts = golden_parts("AgenC", Some("Welcome"))?;
    let mut reload = PreparedReload::new(&handle.load(), golden_config()?, parts)?;
    reload.attach_lease(handle.begin_reload()?);
    let work = Work::OfLinksInARow;
    let done = run_busy(&mut fixture, work, |mut notes, controls| async move {
        let outcome = port.activate_signal(reload).await;
        assert!(matches!(outcome, ReloadOutcome::Applied(_)), "{outcome:?}");
        Ok((notes.recv().await.ok_or("no reload")?, controls))
    })
    .await?;
    assert_eq!(done, 1);
    Ok(())
}
