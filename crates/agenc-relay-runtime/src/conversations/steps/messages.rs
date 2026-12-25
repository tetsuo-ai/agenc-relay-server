//! Messages, and what a device reads of a log.

use agenc_relay_conversations::Encoded as _;
use agenc_relay_conversations::identity::Device;
use agenc_relay_conversations::limits::MAX_OBJECT_BYTES;
use agenc_relay_conversations::service::{
    Acknowledge, Failure, Fetch, Fetched, LogEntry, Operation as _, Send, fit,
};
use agenc_relay_storage::{ReadPlan, TableId};

use super::{Next, Reading, Rows, done, read, require_time};
use crate::RuntimeError;
use crate::admission::buckets::{AdmissionRefused, BucketDemand, BucketKey, BucketKind};
use crate::conversations::ConversationService;
use crate::conversations::budgets::busy;
use crate::conversations::change::Refused;
use crate::conversations::lanes::{Caller, Order};
use crate::conversations::rows::{DataKind, data_key};
use crate::conversations::update::Update;
use crate::conversations::upkeep::Damage;
use crate::conversations::view::{Span, View};
use crate::state_core::StateCoreContext;

impl ConversationService {
    /// Adds a message to a change that contains only messages. Returns the answer.
    pub(in crate::conversations) fn send(
        &mut self,
        context: &mut StateCoreContext,
        order: &Order,
        request: &Send,
        update: &mut Update,
    ) -> Result<Vec<u8>, Refused> {
        let Caller::Device(caller) = order.caller else {
            return Err(Failure::Forbidden.into());
        };
        require_time(context)?;
        let view = View::of(context);
        view.may_send(&caller, request)?;
        let id = request.conversation;
        let is_channel = view
            .known
            .get(id)
            .is_some_and(|one| one.channel().is_some());
        let account = BucketKey::Account(caller.principal.account);
        let mut buckets = vec![(BucketKind::AccountMessage, account)];
        if is_channel {
            buckets.push((BucketKind::ChannelMessage, BucketKey::Conversation(id)));
        }
        charge_message(context, &buckets)?;
        let accepted = View::of(context).send(&caller, request, update)?;
        Ok(Send::encode_answer(&Ok(accepted))?)
    }

    pub(super) fn finish_fetch(
        &mut self,
        context: &StateCoreContext,
        caller: &Device,
        request: &Fetch,
        span: Span,
        mut rows: Rows,
    ) -> Next {
        // Some of the entries may have been deleted in the meantime.
        let now = View::of(context).entries(caller, request)?;
        let id = request.conversation;
        let mut entries: Vec<LogEntry> = Vec::new();
        for sequence in span.first..span.end {
            let row = rows.take(&data_key(id, DataKind::Entry, sequence)?);
            let is_last = rows.0.is_empty();
            let entry = row.and_then(|row| LogEntry::decode(&row).ok());
            match entry.filter(|entry| entry.sequence == sequence) {
                Some(entry) => entries.push(entry),
                // Storage does not read more at once.
                None if is_last && !entries.is_empty() => break,
                None => {
                    self.upkeep.report(context, Damage::Entry(id, sequence));
                    if entries.is_empty() {
                        let first = sequence + 1;
                        return Err(Failure::Trimmed { first }.into());
                    }
                    break;
                }
            }
        }
        done::<Fetch>(Ok(Fetched {
            entries: fit(entries),
            head: now.end - 1,
        }))
    }
}

/// Counts a message towards the limits of the base chat, all or none.
fn charge_message(
    context: &mut StateCoreContext,
    buckets: &[(BucketKind, BucketKey)],
) -> Result<(), Refused> {
    let now = context.now();
    let demands = buckets
        .iter()
        .map(|(kind, key)| BucketDemand::new(*kind, *key, 1));
    let demands: Result<Vec<_>, _> = demands.collect();
    let demands = demands.map_err(|_| RuntimeError::InvalidValue)?;
    let table = context.buckets_mut();
    let Err(refused) = table.charge_all_or_nothing(now, &demands) else {
        return Ok(());
    };
    if matches!(refused, AdmissionRefused::Insufficient(_)) {
        let waits = buckets
            .iter()
            .map(|(kind, key)| table.wait(now, *kind, *key));
        let wait = waits.max();
        busy(wait.unwrap_or(0))?;
    }
    Err(RuntimeError::MemoryExhausted.into())
}

pub(super) fn begin_fetch(view: &View<'_>, caller: &Device, request: &Fetch) -> Next {
    let span = view.entries(caller, request)?;
    if span.first == span.end {
        return done::<Fetch>(Ok(Fetched {
            entries: Vec::new(),
            head: span.end - 1,
        }));
    }
    let id = request.conversation;
    let plan = ReadPlan::range(
        TableId::ConversationData,
        data_key(id, DataKind::Entry, span.first)?,
        data_key(id, DataKind::Entry, span.end)?,
        Span::MAX_ROWS,
        MAX_OBJECT_BYTES,
    );
    let plan = plan.map_err(RuntimeError::from)?;
    read(plan, MAX_OBJECT_BYTES, Reading::Entries(span))
}

pub(super) fn acknowledge(context: &mut StateCoreContext, caller: &Device, request: &Acknowledge) {
    for position in &request.positions {
        let view = View::of(context);
        if view.read_by(position.conversation, caller).is_some() {
            context.conversations_mut().acknowledge(
                position.conversation,
                caller,
                position.sequence,
            );
        }
    }
}
