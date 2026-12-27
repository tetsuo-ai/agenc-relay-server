//! Links that always have something to do take turns with everybody else, and what nobody waits
//! for comes last. A link waits while something is stored, and while it has no room.

#![forbid(unsafe_code)]

use agenc_relay_admin::StatsSelector;
use agenc_relay_client_wire::ParsedMessage;
use agenc_relay_federation_wire::FederationFrame;
use agenc_relay_types::ServerId;

use super::support::account_plan;
use super::*;
use crate::federation::link::{LinkHandle, link_queue};
use crate::federation::{FederationInbound, LinkEvent, LinkId};
use crate::runtime_config::{RuntimeConfigHandle, RuntimeConfigSnapshot};
use crate::state_core::fanout::FanoutRequest;
use crate::state_core::{
    CommandObservation, CommandRouter, DefaultRouter, RouteOutcome, StateCoreContext,
};
use crate::test_support::{SteppedClock, golden_snapshot};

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
        message: ParsedMessage,
        observation: CommandObservation,
    ) -> RouteOutcome {
        self.note();
        DefaultRouter.route(context, generation, message, observation)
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

/// Runs a state owner that is busy with `work`, until `others` have got what they want.
async fn run_busy<Output>(
    fixture: &mut StateCoreFixture,
    work: Work,
    others: impl AsyncFnOnce(mpsc::Receiver<u8>) -> TestResult<Output>,
) -> TestResult<Output> {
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
    let parts = fixture.take_run_parts()?;
    let (output, _state) = serve(parts, async |_controls| others(notes).await).await?;
    Ok(output)
}

/// How much work was done when each line of a client was read. The lines were there first.
async fn work_done_at_each_line(work: Work) -> TestResult<Vec<u8>> {
    let generation = ConnectionGeneration::new(1);
    let mut fixture = StateCoreFixture::new(Vec::new())?;
    let state = fixture.state_mut()?;
    state.install_client_inputs()?;
    let port = open_input(state, generation)?;
    for sequence in 1..=LINES {
        port.send(line(generation, sequence, "PING :busy")?)?;
    }
    run_busy(&mut fixture, work, async |mut notes| {
        let mut done = Vec::new();
        for _ in 0..LINES {
            done.push(notes.recv().await.ok_or("a line")?);
        }
        Ok(done)
    })
    .await
}

#[tokio::test]
async fn busy_links_and_a_client_take_turns() -> TestResult {
    for work in [Work::OfLinks, Work::OfLinksInBatches, Work::OfLinksInARow] {
        assert_eq!(work_done_at_each_line(work).await?, [1, 2, 3, 4]);
    }
    Ok(())
}

#[tokio::test]
async fn what_nobody_waits_for_is_done_after_all_else() -> TestResult {
    assert_eq!(work_done_at_each_line(Work::Idle).await?, [0; 4]);
    Ok(())
}

#[tokio::test]
async fn an_administrator_waits_for_one_batch_of_the_links() -> TestResult {
    let mut fixture = StateCoreFixture::new(Vec::new())?;
    let port = fixture.install_admin_port()?;
    let work = Work::OfLinksInARow;
    let stored = run_busy(&mut fixture, work, async |_notes| {
        let mut stored = Vec::new();
        for _ in 0..4 {
            let answer = port
                .snapshot()
                .await
                .map_err(|error| format!("{error:?}"))?;
            stored.push(answer.figure(StatsSelector::Storage, "storage_commit_sequence")?);
        }
        Ok(stored)
    })
    .await?;
    assert!(stored[3] <= stored[0] + 3, "batches stored: {stored:?}");
    Ok(())
}

#[tokio::test]
async fn a_reload_does_not_wait_for_a_turn() -> TestResult {
    let mut fixture = StateCoreFixture::new(Vec::new())?;
    let handle = RuntimeConfigHandle::new(golden_snapshot("AgenC", None)?);
    let (port, _admission) = fixture.install_reload_port(handle)?;
    let next = golden_snapshot("AgenC", Some("Welcome"))?;
    let work = Work::OfLinksInARow;
    let done = run_busy(&mut fixture, work, async |mut notes| {
        assert_eq!(port.apply(next).await, Ok(()));
        Ok(notes.recv().await)
    })
    .await?;
    assert_eq!(done, Some(0));
    Ok(())
}

/// Stores something for each message of a link. It notes whether nothing else was being stored.
struct Storing {
    messages: u8,
    was_free: mpsc::Sender<bool>,
}

impl CommandRouter for Storing {
    fn route(
        &mut self,
        context: &mut StateCoreContext,
        generation: ConnectionGeneration,
        message: ParsedMessage,
        observation: CommandObservation,
    ) -> RouteOutcome {
        DefaultRouter.route(context, generation, message, observation)
    }

    fn federation_inbound(&mut self, context: &mut StateCoreContext, _message: FederationInbound) {
        let is_free = !context.is_storing();
        let _sent = self.was_free.try_send(is_free);
        if is_free {
            self.messages += 1;
            let plan = account_plan(context, self.messages).unwrap();
            let staged = context.stage_durable(plan, FanoutRequest::empty(), None);
            assert!(staged.is_ok());
        }
    }
}

#[tokio::test]
async fn a_message_of_a_link_waits_until_the_change_before_it_is_stored() -> TestResult {
    const MESSAGES: usize = 4;
    let mut fixture = StateCoreFixture::new(varied_entropy())?;
    let (link, inbox) = mpsc::channel(MESSAGES);
    let (was_free, mut notes) = mpsc::channel(MESSAGES);
    let state = fixture.state_mut()?;
    state.install_federation_inbox(inbox);
    state.router = Box::new(Storing {
        messages: 0,
        was_free,
    });
    for _ in 0..MESSAGES {
        let message = FederationInbound {
            link: LinkId::new(1),
            peer: ServerId::from_bytes([1; 16]),
            event: LinkEvent::Closed,
            charge: None,
        };
        link.try_send(message).map_err(|_| "the inbox is full")?;
    }
    serve(fixture.take_run_parts()?, async |_controls| {
        for _ in 0..MESSAGES {
            let was_free = tokio::time::timeout(PATIENCE, notes.recv()).await?;
            assert_eq!(was_free, Some(true));
        }
        Ok(())
    })
    .await?;
    Ok(())
}

/// Has something to send as soon as its link has room, and says so.
struct Sending {
    link: LinkHandle,
    goes_on: mpsc::Sender<()>,
}

impl CommandRouter for Sending {
    fn route(
        &mut self,
        context: &mut StateCoreContext,
        generation: ConnectionGeneration,
        message: ParsedMessage,
        observation: CommandObservation,
    ) -> RouteOutcome {
        DefaultRouter.route(context, generation, message, observation)
    }

    fn links_without_room(&self) -> Vec<LinkHandle> {
        let is_full = !self.link.has_room();
        is_full.then(|| self.link.clone()).into_iter().collect()
    }

    fn continue_federation(&mut self, _context: &mut StateCoreContext) {
        let _sent = self.goes_on.try_send(());
    }
}

#[tokio::test]
async fn a_link_that_has_room_again_gets_what_has_waited_for_it() -> TestResult {
    let pong = FederationFrame::Pong {
        peer_server_id: ServerId::from_bytes([1; 16]),
        nonce: [2; 32],
    };
    let line = pong.render("server.example")?;
    let (link, mut queue) = link_queue(line.as_str().len().try_into()?);
    assert_eq!(link.send("server.example", &pong), Ok(()));
    let (goes_on, mut notes) = mpsc::channel(1);
    let mut fixture = StateCoreFixture::new(Vec::new())?;
    fixture.state_mut()?.router = Box::new(Sending { link, goes_on });
    serve(fixture.take_run_parts()?, async |controls| {
        open_connections(&controls.inbox, &connections(1)).await?;
        assert!(notes.try_recv().is_err());
        assert!(queue.recv().await.is_some());
        assert_eq!(
            tokio::time::timeout(PATIENCE, notes.recv()).await?,
            Some(())
        );
        Ok(())
    })
    .await?;
    Ok(())
}
