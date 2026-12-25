//! Ordered tentative application and exact final checkpoint assembly.

use super::super::arrivals::{Arrival, Arrivals};
use super::super::{
    EdgeFederation, PendingCommit, Violation, answer, events, render, request, rows,
};
use super::{Following, MAX_RECIPIENTS, Pending, Refused, backing};
use crate::RuntimeError;
use crate::state_core::{StateCoreContext, durable::RecordWrite};
use agenc_relay_domain::federation::{ProjectedEvent, ProjectionKey};
use agenc_relay_types::{EventId, UserId};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Default)]
struct Draft {
    /// The last event so far, and how many there are.
    cursor: Option<(u64, EventId)>,
    events: usize,
    /// How many arrivals are used up with the last event: the events and the results between them.
    taken: usize,
    writes: Vec<RecordWrite>,
    keys: BTreeMap<ProjectionKey, bool>,
    /// The users whose clients get an answer after this batch.
    answered: BTreeSet<UserId>,
    fanout: render::EventFanout,
    recipients: usize,
}

pub(super) fn stage(
    edge: &mut EdgeFederation,
    context: &mut StateCoreContext,
    count: usize,
) -> Result<(), Refused> {
    if context.is_storing() || edge.commit.is_some() {
        return Err(Refused::Busy);
    }
    let link = edge.live.as_ref().ok_or(Violation::Phase)?.link;
    let permit = backing::reserve(edge, context, count)?;
    let mut arrivals = std::mem::take(&mut edge.arrivals);
    let result = prepare_and_stage(edge, context, &arrivals, count);
    let taken = result.as_ref().map_or(0, |draft| draft.taken);
    let following = arrivals.drain(taken);
    let following = following.filter_map(|arrival| Following::of(context, arrival));
    let following = following.collect();
    edge.arrivals = arrivals;
    let draft = match result {
        Ok(draft) => draft,
        Err(refused) => {
            edge.replica.take_back();
            return Err(refused);
        }
    };
    edge.commit = Some(PendingCommit::OrdinaryBatch(Box::new(Pending {
        staged_after: context.head().storage_commit_sequence,
        link,
        cursor: draft.cursor.ok_or(Violation::Consistency)?,
        events: draft.events,
        following,
        _backing: permit,
    })));
    Ok(())
}

fn prepare_and_stage(
    edge: &mut EdgeFederation,
    context: &mut StateCoreContext,
    arrivals: &Arrivals,
    count: usize,
) -> Result<Draft, Refused> {
    let revision = context
        .domain()
        .plan_account_service_checkpoint()
        .map_err(|_| Violation::Consistency)?
        .resulting_revision()
        .get();
    let mut draft = Draft::default();
    for (index, arrival) in arrivals.iter().enumerate() {
        if draft.events == count || draft.recipients >= MAX_RECIPIENTS {
            break;
        }
        match arrival {
            Arrival::Event(event) => {
                draft.apply(edge, context, event)?;
                draft.taken = index.saturating_add(1);
            }
            Arrival::Result(result) => {
                let result = answer::read(edge, result)?;
                let user = result.and_then(|result| request::answered_user(edge, &result));
                draft.answered.extend(user);
            }
        }
    }
    draft.final_rows(edge, context, revision)?;
    let fanout = std::mem::take(&mut draft.fanout).finish()?;
    let writes = std::mem::take(&mut draft.writes);
    context.stage_edge_checkpoint(revision, fanout, writes)?;
    Ok(draft)
}

impl Draft {
    fn apply(
        &mut self,
        edge: &mut EdgeFederation,
        context: &mut StateCoreContext,
        event: &events::ReceivedEvent,
    ) -> Result<(), Refused> {
        let events::ReceivedEvent {
            header, projected, ..
        } = event;
        let previous = self.cursor.or(edge.cursor);
        let expected = previous.map_or(Some(0), |(sequence, _)| sequence.checked_add(1));
        if Some(header.delivery_sequence) != expected
            || header.projection_generation != edge.replica.projection_generation()
        {
            return Err(Violation::Consistency.into());
        }
        let label = render::event_channel_label(edge, projected);
        let outcome = edge
            .replica
            .apply(projected, header.coordinator_state_generation)
            .map_err(|_| Violation::Consistency)?;
        if self.answers_one_of(projected, &outcome.local_recipients) {
            return Err(Refused::EndsBefore(self.events));
        }
        render::render_event_strict(
            edge,
            context,
            header,
            projected,
            &outcome,
            label.as_deref(),
            &mut self.fanout,
        )
        .map_err(render_refusal)?;
        self.recipients = self
            .recipients
            .saturating_add(outcome.local_recipients.len());
        for key in outcome.upserted {
            self.keys.insert(key, true);
        }
        for key in outcome.removed {
            self.keys.insert(key, false);
        }
        self.cursor = Some((header.delivery_sequence, header.event_id));
        self.events = self.events.saturating_add(1);
        Ok(())
    }

    /// Whether the event is about a client that this batch answers.
    fn answers_one_of(&self, event: &ProjectedEvent, recipients: &BTreeSet<UserId>) -> bool {
        let ended = match event {
            ProjectedEvent::SessionHidden { source, .. } => Some(source.user_id),
            _ => None,
        };
        self.answered
            .iter()
            .any(|user| recipients.contains(user) || ended == Some(*user))
    }

    fn final_rows(
        &mut self,
        edge: &EdgeFederation,
        context: &StateCoreContext,
        revision: u64,
    ) -> Result<(), Refused> {
        self.writes
            .try_reserve(
                self.keys
                    .len()
                    .checked_add(1)
                    .ok_or(RuntimeError::Overflow)?,
            )
            .map_err(|_| Refused::Resource)?;
        for (key, present) in &self.keys {
            if *present {
                self.writes.push(rows::current_entry(edge, key, revision)?);
            } else if let Some(write) = events::removal_write(edge, context, key)? {
                self.writes.push(write);
            }
        }
        self.writes.push(edge.peer_row(self.cursor, revision)?);
        Ok(())
    }
}

fn render_refusal(error: render::EventRenderRefused) -> Refused {
    match error {
        render::EventRenderRefused::Runtime(error) => error.into(),
        render::EventRenderRefused::Protocol(violation) => violation.into(),
    }
}
