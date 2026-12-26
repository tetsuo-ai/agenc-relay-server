//! The steps of the state core that only tests take: with real storage receipts, but one by one.

use agenc_relay_admin::{AdminAuditEvent, ShowTarget, StatsSelector};
use agenc_relay_client_wire::{ParsedMessage, numeric_reply};
use agenc_relay_domain::MutationPlan;
use agenc_relay_types::{MonotonicClock, UtcSecond, WallClock};
use tokio::sync::mpsc::Receiver;
use tokio::sync::oneshot;

use super::admin::AdminCoreRequest;
use super::fanout::FanoutRequest;
use super::inbox::{CloseReason, MaintenanceEvent};
use super::pending::PendingBatch;
use super::router::{CommandObservation, CommandRouter, RouteOutcome};
use super::staging::{DurableAdmission, Staging};
use super::timers::DriftMonitor;
use super::{AdminCoreResult, Shown, StateCore, StateCoreContext};
use crate::bridge::{StorageCheckpointCompletionMessage, StorageCompletionMessage};
use crate::budget::MemoryBudget;
use crate::connection::{ConnectionGeneration, ServiceRequest};
use crate::conversations::Update;
use crate::observe::adapter::RuntimeObserver;
use crate::observe::metrics::ResultClass;
use crate::runtime_config::RuntimeResourceLimits;
use crate::sync::Arc;
use crate::test_support::{FinishedWork, TestResult, close_notice};

impl StateCoreContext {
    /// Applies a change as if it was stored already. The links hear of it with a batch that is
    /// staged here.
    pub(crate) fn apply_unstored(&mut self, plan: MutationPlan) -> TestResult {
        if self.is_storing() {
            return Err("another change is being stored".into());
        }
        let after = plan.resulting_revision().checked_add(1)?;
        let mutation = std::mem::take(&mut self.next_mutation);
        let projected = self.project_next(&plan, &mutation, after.get())?;
        let request = self.with_presence_lines(&plan, FanoutRequest::empty())?;
        let reservation = self.reserve_fanout(&request);
        let reservation = reservation.map_err(|refused| format!("{refused:?}"))?;
        self.apply_plan(plan)?;
        self.commit_fanout(reservation);
        let Some((record_writes, projection)) = projected else {
            return Ok(());
        };
        let staged = self.stage_prepared(Staging {
            plan: self.domain.plan_account_service_checkpoint()?,
            request: FanoutRequest::empty(),
            origin: None,
            record_writes,
            conversations: Update::default(),
            admission: DurableAdmission::Ordinary,
            projection: Some(projection),
            history: None,
        });
        staged
            .map(drop)
            .map_err(|refused| format!("{refused:?}").into())
    }
}

impl StateCore {
    /// Tells this observer of everything from now on.
    pub(crate) fn install_observer(&mut self, observer: Arc<RuntimeObserver>) {
        self.context.observer = Some(observer);
    }

    /// Gives the router what a worker has finished, as the actor loop does.
    pub(crate) fn step_finished_work(&mut self, work: FinishedWork) {
        match work {
            FinishedWork::Crypto(message) => {
                self.router.crypto_completed(&mut self.context, message);
            }
            FinishedWork::Read(message) => {
                self.router
                    .storage_read_completed(&mut self.context, message);
            }
        }
    }

    /// Gives the router a request of a client, as the actor loop does.
    pub(crate) fn step_fixture_request(&mut self, request: ServiceRequest) {
        self.step_requests(request);
    }

    /// Says that another minute is over.
    pub(crate) fn step_fixture_minute(&mut self) {
        self.step_maintenance(MaintenanceEvent::Minute);
    }

    /// Lets the router do its own work. Returns whether there was some.
    pub(crate) fn step_fixture_work(&mut self) -> bool {
        let has_work = !self.storage_is_busy() && self.router.has_work(&self.context);
        if has_work {
            self.step_work();
        }
        has_work
    }

    /// Lets an operator change something. If that is possible, storage gets it at once, and the
    /// answer comes when it is stored.
    pub(crate) fn step_fixture_mutation(
        &mut self,
        event: AdminAuditEvent,
    ) -> TestResult<oneshot::Receiver<AdminCoreResult>> {
        let (reply, answer) = oneshot::channel();
        let request = AdminCoreRequest::CommitMutation {
            event: Box::new(event),
            reply,
        };
        match self.step_admin_request(request, 0) {
            None => Ok(answer),
            Some(exit) => Err(format!("mutation: {exit:?}").into()),
        }
    }

    /// What `SHOW` finds.
    pub(crate) fn fixture_show(&self, target: &ShowTarget) -> AdminCoreResult<Shown> {
        self.admin_show(target)
    }

    /// The figures of `STATS`.
    pub(crate) fn fixture_figures(&self, selector: StatsSelector) -> Vec<u64> {
        self.admin_snapshot(0).values(selector).to_vec()
    }

    /// Ends a connection from which `lines` lines have come.
    pub(crate) fn close_fixture_connection(
        &mut self,
        generation: ConnectionGeneration,
        lines: u64,
    ) -> TestResult {
        let notice = close_notice(generation, CloseReason::TransportLoss, lines)?;
        match self.step_physical_close(notice) {
            None => Ok(()),
            Some(exit) => Err(format!("close: {exit:?}").into()),
        }
    }

    /// Sets the limits of the storage below what there is. From now on every batch is refused that
    /// makes the rows larger.
    pub(crate) const fn fill_fixture_database(&mut self) {
        self.context.ceilings.database_max_bytes = 1;
        self.context.ceilings.backup_max_bytes = 1;
    }

    /// Refuses the staged batch as storage would.
    pub(crate) fn reject_fixture_batch_before_submission(
        &mut self,
        error: agenc_relay_storage::StorageError,
    ) -> TestResult {
        let staged = self.context.pending.take_if(|batch| !batch.is_submitted());
        let batch = staged.ok_or("no batch is staged")?;
        let rejected = self.context.reject_batch(batch, error);
        self.report_rejection(rejected);
        self.router.batch_settled(&mut self.context);
        Ok(())
    }

    /// What the staged batch changes in the conversations.
    pub(crate) fn fixture_update(&self) -> Option<&Update> {
        self.context
            .pending
            .as_ref()
            .map(PendingBatch::conversations)
    }

    /// Hands the staged batch to storage, as the actor loop does.
    pub(crate) fn submit_fixture_batch(&mut self) -> TestResult {
        if !self.has_batch_to_submit() {
            return Err("no batch is staged".into());
        }
        match self.step_batch() {
            None => Ok(()),
            Some(exit) => Err(format!("submit: {exit:?}").into()),
        }
    }

    /// Has the batch stored that is staged, or that storage has already. The result is the error if
    /// it is refused before that.
    ///
    /// The receipts are awaited without a wall-clock deadline. The storage
    /// owner is a real thread doing real `fsync`, so how long a large batch
    /// takes depends on the host: a five-second bound here failed six
    /// `delivery_restart` tests on every round of a CPU-saturated machine
    /// while the commit was still making progress. A
    /// storage owner that stops instead closes its channel, which ends the
    /// wait with an error, so no deadline is needed to observe a failure.
    pub(crate) async fn commit_fixture_batch(
        &mut self,
        storage: &mut Receiver<StorageCompletionMessage>,
    ) -> TestResult<Option<agenc_relay_storage::StorageError>> {
        if !self.context.is_storing() {
            return Err("no batch is staged".into());
        }
        let refused = self.context.submit_batch();
        if let Some(refused) = refused.map_err(|exit| format!("submit: {exit:?}"))? {
            let error = refused.error;
            self.report_rejection(refused);
            self.router.batch_settled(&mut self.context);
            return Ok(Some(error));
        }
        let completion = storage.recv().await.ok_or("storage completion closed")?;
        let exit = self.step_completion(completion);
        match exit.or_else(|| self.finish_departures()) {
            None => Ok(None),
            Some(exit) => Err(format!("commit: {exit:?}").into()),
        }
    }

    /// Installs an integrity checkpoint as soon as storage has read all rows for it.
    pub(crate) async fn install_fixture_checkpoint(
        &mut self,
        checkpoints: &mut Receiver<StorageCheckpointCompletionMessage>,
    ) -> TestResult {
        while self.checkpoint_pending.is_none() {
            tokio::time::sleep(std::time::Duration::from_millis(1)).await;
            if let Some(exit) = self.install_ready_checkpoint() {
                return Err(format!("checkpoint: {exit:?}").into());
            }
        }
        let answer = checkpoints.recv().await.ok_or("no answer")?;
        match self.step_checkpoint_completion(answer) {
            None => Ok(()),
            Some(exit) => Err(format!("checkpoint: {exit:?}").into()),
        }
    }
}

impl StateCoreContext {
    /// Observes reservation ownership in asynchronous read and writer fixtures.
    pub(crate) fn backing_budget_for_test(&self) -> Arc<MemoryBudget> {
        Arc::clone(&self.budget)
    }

    /// Discards the staged batch exactly as a storage rejection would.
    pub(crate) fn discard_pending_for_test(&mut self) {
        if let Some(batch) = self.pending.take() {
            let _rejections =
                self.reject_batch(batch, agenc_relay_storage::StorageError::Unavailable);
        }
    }

    /// Begins the end of the relay, as the supervisor does.
    pub(crate) const fn quiesce_for_test(&mut self) {
        self.quiescing = true;
    }

    /// Says whether others wait for a turn after the next batches.
    pub(crate) const fn set_others_wait_for_test(&mut self, others_wait: bool) {
        self.others_wait = others_wait;
    }

    /// Installs a trusted deterministic wall clock for retention boundary tests.
    pub(crate) fn set_wall_for_test(&mut self, seconds: u64) {
        self.wall = Box::new(agenc_relay_testkit::DeterministicWallClock::at(seconds));
        self.drift = DriftMonitor::new(self.now(), UtcSecond::from_unix_seconds(seconds));
    }

    /// Installs a trusted clock that shows a part of a second.
    pub(crate) fn set_wall_milliseconds_for_test(&mut self, milliseconds: u64) {
        self.set_wall_for_test(milliseconds / 1_000);
        self.set_untrusted_wall_milliseconds_for_test(milliseconds);
    }

    /// Installs a clock that shows a part of a second, without resetting drift detection.
    pub(crate) fn set_untrusted_wall_milliseconds_for_test(&mut self, milliseconds: u64) {
        self.wall = Box::new(agenc_relay_testkit::DeterministicWallClock::at_millisecond(
            milliseconds,
        ));
    }

    /// Installs clocks that the test keeps and sets later.
    pub(crate) fn use_clocks_for_test(
        &mut self,
        monotonic: Box<dyn MonotonicClock + Send>,
        wall: Box<dyn WallClock + Send>,
    ) {
        self.monotonic = monotonic;
        self.wall = wall;
        let now = self.wall.utc_now();
        let now = now.unwrap_or(UtcSecond::from_unix_seconds(0));
        self.drift = DriftMonitor::new(self.now(), now);
    }

    /// Installs a clock that the test keeps and puts forward later.
    pub(crate) fn use_clock_for_test(
        &mut self,
        clock: &crate::test_support::SteppedClock,
    ) -> crate::test_support::TestResult {
        self.monotonic = Box::new(clock.clone());
        self.wall = Box::new(clock.clone());
        self.drift = DriftMonitor::new(self.now(), self.wall.utc_now()?);
        Ok(())
    }

    /// Takes entropy from the system. A script is too short for very many connections.
    pub(crate) fn use_system_entropy_for_test(&mut self) {
        self.entropy = Box::new(agenc_relay_crypto::OsEntropy);
    }

    /// Suspends an account as an operator does, from now on for some seconds.
    pub(crate) fn suspend_account_for_test(
        &mut self,
        account: agenc_relay_types::AccountId,
        seconds: u64,
    ) -> crate::test_support::TestResult {
        let until = self.utc_now()?.checked_add(seconds)?;
        Ok(self.domain.admin_suspend_account(account, until)?)
    }

    /// Installs the published MOTD text a fixture's registration burst renders.
    pub(crate) fn set_motd_for_test(&mut self, motd: Option<&str>) {
        self.motd = motd.map(Arc::from);
    }

    /// Lowers the limits from the hard maximum of a fixture to those of a relay whose
    /// configuration names none.
    pub(crate) fn use_default_limits_for_test(&mut self) {
        self.resource_limits = RuntimeResourceLimits::defaults();
    }

    /// Advances a fixture's timer clock without changing its wall-clock trust anchor.
    pub(crate) fn set_monotonic_for_test(&mut self, ticks: u64) {
        self.monotonic = Box::new(agenc_relay_testkit::DeterministicMonotonicClock::at(ticks));
    }

    /// Replaces a fixture wall reading without resetting drift detection.
    pub(crate) fn set_untrusted_wall_for_test(&mut self, seconds: Option<u64>) {
        self.wall = Box::new(seconds.map_or_else(
            agenc_relay_testkit::DeterministicWallClock::unavailable,
            agenc_relay_testkit::DeterministicWallClock::at,
        ));
    }
}

/// A router that knows no command.
pub(crate) struct DefaultRouter;

impl CommandRouter for DefaultRouter {
    fn route(
        &mut self,
        context: &mut StateCoreContext,
        generation: ConnectionGeneration,
        message: ParsedMessage,
        observation: CommandObservation,
    ) -> RouteOutcome {
        let registered = context
            .sessions()
            .connection(generation)
            .is_some_and(|entry| entry.session().is_some());
        let reply = if registered {
            numeric_reply(
                context.server_prefix(),
                421,
                "*",
                &[message.command()],
                Some("Unknown command"),
            )
        } else {
            numeric_reply(
                context.server_prefix(),
                451,
                "*",
                &[],
                Some("You have not registered"),
            )
        };
        let result = match reply {
            Ok(frame) => {
                if context.send_to(generation, vec![frame]).is_ok() {
                    ResultClass::Rejected
                } else {
                    ResultClass::Busy
                }
            }
            Err(_) => ResultClass::Error,
        };
        context.complete_command_observation(observation, result);
        RouteOutcome::Continue
    }
}
