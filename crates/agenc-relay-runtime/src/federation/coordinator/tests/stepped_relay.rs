//! A coordinator over real storage that works between the messages of played edges. A test can
//! look at its state at any time, put its clock forward and start it again.
#![forbid(unsafe_code)]

use agenc_relay_storage::{ReadPlan, StoredKey};

use super::*;
use crate::test_support::SteppedClock;

pub(super) struct SteppedRelay {
    pub(super) core: StateCoreFixture,
    pub(super) coordinator: FederationCoordinator,
    /// The batches that it has stored.
    pub(super) batches: usize,
    clock: SteppedClock,
    edges: Vec<ServerId>,
    inbox: mpsc::Receiver<FederationInbound>,
}

impl SteppedRelay {
    /// A coordinator that knows one edge, and this edge.
    pub(super) fn start() -> TestResult<(Self, Edge)> {
        let (relay, [edge]) = Self::with_edges([56])?;
        Ok((relay, edge))
    }

    /// A coordinator that knows these edges.
    pub(super) fn with_edges<const COUNT: usize>(
        seeds: [u8; COUNT],
    ) -> TestResult<(Self, [Edge; COUNT])> {
        let (sender, inbox) = mpsc::channel(1_024);
        let edges = seeds.map(|seed| Edge::new(sender.clone(), seed));
        let known: Vec<ServerId> = edges.iter().map(|edge| edge.server_id).collect();
        let mut relay = Self {
            core: StateCoreFixture::with_registration_router(varied_entropy())?,
            coordinator: coordinator_of(&known),
            batches: 0,
            clock: SteppedClock::start(),
            edges: known,
            inbox,
        };
        relay.begin()?;
        Ok((relay, edges))
    }

    /// Starts it again over what it has stored.
    pub(super) fn restart(&mut self) -> TestResult {
        // A router would know of no edges, and end the sessions of their clients.
        self.core.restart_storage(varied_entropy(), false)?;
        self.coordinator = coordinator_of(&self.edges);
        self.begin()
    }

    /// Starts it again with a configuration that names this edge only.
    pub(super) fn restart_with(&mut self, edge: ServerId) -> TestResult {
        self.edges = vec![edge];
        self.restart()
    }

    fn begin(&mut self) -> TestResult {
        let context = self.core.context_mut()?;
        context.use_clock_for_test(&self.clock)?;
        context.use_system_entropy_for_test();
        self.core.restore_coordinator(&mut self.coordinator)
    }

    /// Puts the clock forward.
    pub(super) fn wait(&self, seconds: u64) {
        self.clock.step(seconds);
    }

    /// Puts the clock forward, and the relay does what is due.
    pub(super) async fn step(&mut self, seconds: u64) -> TestResult {
        self.wait(seconds);
        let context = self.core.context_mut()?;
        let now = context.now();
        while let Some(entry) = context.timers_mut().pop_due(now) {
            self.coordinator.timer_fired(context, entry);
        }
        self.settle().await
    }

    /// Takes in together what has arrived.
    pub(super) fn take_in(&mut self) -> TestResult<bool> {
        let context = self.core.context_mut()?;
        let mut has_arrived = false;
        while let Ok(message) = self.inbox.try_recv() {
            self.coordinator.take_in(context, message);
            has_arrived = true;
        }
        if has_arrived {
            self.coordinator.continue_work(context);
        }
        Ok(has_arrived)
    }

    /// Stores the open batch, unless it is refused.
    pub(super) async fn store(&mut self) -> TestResult {
        let refused = self.core.try_staged_batch().await?;
        let context = self.core.context_mut()?;
        if refused.is_some() {
            self.coordinator.batch_rejected(context);
        } else {
            self.batches += 1;
            self.coordinator.batch_applied(context);
        }
        Ok(())
    }

    /// Refuses the open batch, as a storage does that cannot take it now.
    pub(super) fn refuse_batch(&mut self) -> TestResult {
        let busy = agenc_relay_storage::StorageError::QueueFull;
        let core = self.core.state_mut()?;
        core.reject_fixture_batch_before_submission(busy)?;
        self.coordinator.batch_rejected(self.core.context_mut()?);
        Ok(())
    }

    /// Works until nothing is left to do. Nobody may have to remind the coordinator of anything.
    pub(super) async fn settle(&mut self) -> TestResult {
        loop {
            let has_arrived = self.take_in()?;
            let context = self.core.context_mut()?;
            if context.is_storing() {
                self.store().await?;
            } else if !has_arrived {
                self.coordinator.continue_idle_work(context);
                if !context.is_storing() {
                    self.coordinator.continue_work(context);
                    assert!(!context.is_storing(), "work was left behind");
                    return Ok(());
                }
            }
        }
    }

    /// Works while a test plays the edge.
    pub(super) async fn serve<Output>(
        &mut self,
        played: impl Future<Output = TestResult<Output>>,
    ) -> TestResult<Output> {
        tokio::pin!(played);
        loop {
            self.settle().await?;
            tokio::select! {
                biased;
                output = &mut played => {
                    self.settle().await?;
                    return output;
                }
                message = self.inbox.recv() => {
                    let message = message.ok_or("the edge is gone")?;
                    self.coordinator.inbound(self.core.context_mut()?, message);
                }
                read = self.core.next_storage_read() => {
                    let read = read?;
                    if self.coordinator.owns_storage_read(read.read_id) {
                        let context = self.core.context_mut()?;
                        self.coordinator.storage_read_completed(context, read);
                    }
                }
            }
        }
    }

    pub(super) fn has_session(&mut self, user: UserId) -> TestResult<bool> {
        let domain = self.core.context_mut()?.domain();
        Ok(domain.session(user).is_some())
    }

    /// How many rows the storage has whose keys have this length, and how many rows of the table
    /// the memory knows.
    pub(super) fn rows(&mut self, table: TableId, key: usize) -> TestResult<(usize, usize)> {
        let mut stored = 0;
        let mut start = StoredKey::new(vec![0; key])?;
        let end = StoredKey::new(vec![u8::MAX; key])?;
        loop {
            let plan = ReadPlan::range(table, start, end.clone(), 4_096, 1 << 24)?;
            let page = self.core.read_rows(plan)?;
            let of_length =
                |row: &&agenc_relay_storage::ReadRecord| row.key.as_bytes().len() == key;
            stored += page.records.iter().filter(of_length).count();
            let last = page.records.last().filter(|_| page.truncated);
            let Some(last) = last else { break };
            let mut next = last.key.as_bytes().to_vec();
            next.push(0);
            start = StoredKey::new(next)?;
        }
        Ok((stored, self.core.context_mut()?.index().rows_of(table)))
    }
}

/// A coordinator that keeps enough for an edge to tell it of the end of many sessions.
fn coordinator_of(edges: &[ServerId]) -> FederationCoordinator {
    let named = edges.iter().zip(1..);
    let named = named.map(|(edge, number)| peer_identity(*edge, &format!("edge-{number}.example")));
    let mut coordinator = standalone_coordinator_of(&named.collect::<Vec<_>>());
    coordinator.config.outbox_objects_per_edge = 1_024;
    coordinator
}
