//! From a plan to a staged batch: the lines that people read when it is stored, what the edges hear,
//! and the rows. If a part of it is refused, nothing has happened.

use agenc_relay_domain::federation::MutationContext;
use agenc_relay_domain::{DomainError, DomainEvent, MutationPlan};
use agenc_relay_types::UtcMillisecond;

use super::history::HistoryMutation;
use super::{StagedOrigin, StateCoreContext};
use crate::RuntimeError;
use crate::conversations::Update;
use crate::observe::metrics::ResultClass;
use crate::state_core::durable::RecordWrite;
use crate::state_core::fanout::{FanoutRefused, FanoutRequest};
use crate::state_core::pending::{PendingBatch, StagedPlan};
use crate::state_core::projector::PendingProjection;

/// All that belongs to a change.
pub(super) struct Staging {
    pub(super) plan: MutationPlan,
    pub(super) request: FanoutRequest,
    pub(super) origin: Option<StagedOrigin>,
    pub(super) record_writes: Vec<RecordWrite>,
    pub(super) conversations: Update,
    pub(super) admission: DurableAdmission,
    pub(super) projection: Option<PendingProjection>,
    pub(super) history: Option<HistoryMutation>,
}

/// Why a change was refused. Nothing has happened.
#[derive(Debug)]
pub enum StageRefused {
    /// Its lines cannot be sent.
    Fanout(FanoutRefused),
    /// Another change is staged or with storage. Plan again after it.
    Busy,
    /// The relay stops.
    Quiescing,
    /// The change is wrong, or an edge or the history has no room for it.
    Domain(DomainError),
}

/// What has become of a change.
pub enum StageAccepted {
    /// It goes to storage.
    Staged,
    /// There was nothing to store, so it has happened already.
    AppliedInStep,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum DurableAdmission {
    Ordinary,
    /// A relay that stops still takes it.
    SessionEnds,
}

/// How many sessions a change ends.
pub(super) fn ended_sessions(plan: &MutationPlan) -> usize {
    let is_end = |event: &&DomainEvent| matches!(event, DomainEvent::SessionHidden(_));
    plan.events().iter().filter(is_end).count()
}

impl StateCoreContext {
    /// Says what the next plan does not say itself: who does it and why, how sessions end, and the
    /// tags of a client.
    pub fn set_mutation_context(&mut self, mutation: MutationContext) {
        self.next_mutation = mutation;
    }

    pub(super) fn project_next(
        &mut self,
        plan: &MutationPlan,
        mutation: &MutationContext,
        row_revision: u64,
    ) -> Result<Option<(Vec<RecordWrite>, PendingProjection)>, DomainError> {
        let Some(projector) = self.federation.as_ref() else {
            return Ok(None);
        };
        let projected = projector.project(
            &self.domain,
            plan,
            mutation,
            self.entropy.as_mut(),
            row_revision,
            &self.index,
        );
        projected.map_err(|error| match error {
            RuntimeError::LimitExceeded => DomainError::ServerBusy,
            _ => DomainError::InvariantViolation,
        })
    }

    /// Stages a plan behind its complete fanout reservation. A plan with nothing to store is
    /// carried out at once.
    pub fn stage_durable(
        &mut self,
        plan: MutationPlan,
        request: FanoutRequest,
        origin: Option<StagedOrigin>,
    ) -> Result<StageAccepted, StageRefused> {
        self.stage_durable_with_records(plan, request, origin, Vec::new())
    }

    /// Stages rows together with the plan that they belong to.
    pub(crate) fn stage_durable_with_records(
        &mut self,
        plan: MutationPlan,
        request: FanoutRequest,
        origin: Option<StagedOrigin>,
        record_writes: Vec<RecordWrite>,
    ) -> Result<StageAccepted, StageRefused> {
        self.stage_durable_inner(
            plan,
            request,
            origin,
            record_writes,
            Update::default(),
            DurableAdmission::Ordinary,
        )
    }

    /// Stages a change of conversations together with a plan.
    pub(crate) fn stage_conversations(
        &mut self,
        plan: MutationPlan,
        request: FanoutRequest,
        update: Update,
    ) -> Result<StageAccepted, StageRefused> {
        self.stage_durable_inner(
            plan,
            request,
            None,
            Vec::new(),
            update,
            DurableAdmission::Ordinary,
        )
    }

    /// Stages the end of sessions whose connections are gone. A relay that stops still ends them,
    /// but takes no other change.
    pub(crate) fn stage_session_ends(
        &mut self,
        plan: MutationPlan,
        request: FanoutRequest,
    ) -> Result<StageAccepted, StageRefused> {
        if ended_sessions(&plan) == 0 {
            return Err(StageRefused::Domain(DomainError::InvariantViolation));
        }
        self.stage_durable_inner(
            plan,
            request,
            None,
            Vec::new(),
            Update::default(),
            DurableAdmission::SessionEnds,
        )
    }

    fn stage_durable_inner(
        &mut self,
        plan: MutationPlan,
        request: FanoutRequest,
        mut origin: Option<StagedOrigin>,
        mut record_writes: Vec<RecordWrite>,
        mut conversations: Update,
        admission: DurableAdmission,
    ) -> Result<StageAccepted, StageRefused> {
        let mutation = std::mem::take(&mut self.next_mutation);
        let now = self.utc_milliseconds().map_or(0, UtcMillisecond::get);
        if conversations
            .follow(&self.conversations, &self.domain, &plan, now)
            .is_err()
        {
            self.complete_staged_origin(&mut origin, ResultClass::Error);
            return Err(StageRefused::Domain(DomainError::InvariantViolation));
        }
        let history = match self
            .history
            .as_ref()
            .map(|history| {
                history.prepare(
                    &self.domain,
                    &plan,
                    &mutation,
                    self.head
                        .state_generation
                        .checked_add(1)
                        .ok_or(RuntimeError::Overflow)?,
                    self.ceilings.database_max_bytes,
                )
            })
            .transpose()
        {
            Ok(Some((writes, mutation))) => {
                record_writes.extend(writes);
                mutation
            }
            Ok(None) => None,
            Err(_) => {
                self.complete_staged_origin(&mut origin, ResultClass::Rejected);
                return Err(StageRefused::Domain(DomainError::ServerBusy));
            }
        };
        let revision = plan.resulting_revision().get();
        let projected = match self.project_next(&plan, &mutation, revision) {
            Ok(projected) => projected,
            Err(error) => {
                let is_busy = error == DomainError::ServerBusy;
                let result = if is_busy {
                    ResultClass::Busy
                } else {
                    ResultClass::Error
                };
                self.complete_staged_origin(&mut origin, result);
                return Err(StageRefused::Domain(error));
            }
        };
        let (record_writes, projection) = match projected {
            Some((rows, projection)) => {
                let mut writes = record_writes;
                writes.extend(rows);
                (writes, Some(projection))
            }
            None => (record_writes, None),
        };
        let request = match self.with_presence_lines(&plan, request) {
            Ok(request) => request,
            Err(error) => {
                self.complete_staged_origin(&mut origin, ResultClass::Busy);
                return Err(StageRefused::Fanout(error.into()));
            }
        };
        self.stage_prepared(Staging {
            plan,
            request,
            origin,
            record_writes,
            conversations,
            admission,
            projection,
            history,
        })
    }

    pub(super) fn stage_prepared(
        &mut self,
        staging: Staging,
    ) -> Result<StageAccepted, StageRefused> {
        let Staging {
            plan,
            request,
            mut origin,
            mut record_writes,
            mut conversations,
            admission,
            projection,
            history,
        } = staging;
        if self.quiescing && admission == DurableAdmission::Ordinary {
            self.complete_staged_origin(&mut origin, ResultClass::Busy);
            return Err(StageRefused::Quiescing);
        }
        if self.is_storing() {
            self.complete_staged_origin(&mut origin, ResultClass::Busy);
            return Err(StageRefused::Busy);
        }
        let Ok((records, bulk_writes)) = conversations.take_rows(&self.conversations) else {
            self.complete_staged_origin(&mut origin, ResultClass::Error);
            return Err(StageRefused::Domain(DomainError::InvariantViolation));
        };
        record_writes.extend(records);
        let reservation = match self.reserve_fanout(&request) {
            Ok(reservation) => reservation,
            Err(error) => {
                self.complete_staged_origin(&mut origin, ResultClass::Busy);
                return Err(StageRefused::Fanout(error));
            }
        };
        if plan.durable_writes().is_empty() && record_writes.is_empty() && bulk_writes.is_empty() {
            if let Err(error) = self.apply_plan(plan) {
                self.complete_staged_origin(&mut origin, ResultClass::Error);
                return Err(StageRefused::Domain(error));
            }
            self.conversations.apply(conversations, &[]);
            self.commit_fanout(reservation);
            self.complete_staged_origin(&mut origin, ResultClass::Ok);
            return Ok(StageAccepted::AppliedInStep);
        }
        let staged = StagedPlan::with_record_writes(plan, reservation, origin, record_writes)
            .with_conversations(conversations, bulk_writes)
            .with_projection(projection)
            .with_history(history);
        self.pending = Some(PendingBatch::new(staged));
        Ok(StageAccepted::Staged)
    }

    pub(super) fn complete_staged_origin(
        &self,
        origin: &mut Option<StagedOrigin>,
        result: ResultClass,
    ) {
        if let Some(observation) = origin.as_mut().and_then(StagedOrigin::take_observation) {
            self.complete_command_observation(observation, result);
        }
    }
}
