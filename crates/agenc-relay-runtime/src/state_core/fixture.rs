//! The steps of the state core that only tests take: with real storage receipts, but one by one.

use agenc_relay_admin::{AdminAuditEvent, ShowTarget, StatsSelector};
use agenc_relay_domain::MutationPlan;
use tokio::sync::mpsc::Receiver;
use tokio::sync::oneshot;

use super::admin::AdminCoreRequest;
use super::fanout::FanoutRequest;
use super::inbox::{CloseReason, MaintenanceEvent};
use super::{AdminCoreResult, DurableAdmission, Shown, Staging, StateCore, StateCoreContext};
use crate::bridge::StorageCompletionMessage;
use crate::connection::{ConnectionGeneration, ServiceRequest};
use crate::conversations::Update;
use crate::observe::adapter::RuntimeObserver;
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
        match self.step_completion(completion) {
            None => Ok(None),
            Some(exit) => Err(format!("commit: {exit:?}").into()),
        }
    }
}
