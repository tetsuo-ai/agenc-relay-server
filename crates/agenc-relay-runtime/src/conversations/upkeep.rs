//! What the relay does by itself: it deletes what nobody needs any more (section 8.3).
//!
//! An entry goes when every device that can read it has it, when it is too old, or when there is no
//! room for it. Conversations are looked at within a minute after they have changed, and all of
//! them once an hour, because entries also get old by themselves.

use std::collections::BTreeSet;

use agenc_relay_conversations::identity::ConversationId;
use agenc_relay_conversations::service::Notice;
use agenc_relay_conversations::stored::Member;
use agenc_relay_types::UtcMillisecond;

use super::rows::DeviceKey;
use super::update::{Audience, Closing, Update};
use super::view::View;
use crate::RuntimeError;
use crate::state_core::StateCoreContext;
use crate::state_core::timers::{TimedId, TimerKind};

/// The time between two sweeps.
const SWEEP_MILLIS: u64 = 60 * 1_000;
/// All conversations are looked at in one of so many sweeps.
const SWEEPS_PER_PASS: u32 = 60;
/// Rows that are changed in one batch, about.
const ROWS: usize = 1_024;
/// Rows that are deleted at once of one conversation.
const DELETED_ROWS: u16 = 1_024;
/// Conversations that are looked at in one step, and that one batch changes at most.
const CONVERSATIONS: usize = 64;
/// Devices whose key packages are looked at in one step.
const DEVICES: usize = 4_096;

/// A row of a conversation that cannot be read.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Damage {
    /// An entry. Devices that need it have to join again.
    Entry(ConversationId, u64),
    /// The group. The members have to replace the conversation.
    Group(ConversationId, u64),
    /// A Welcome. Its devices join by themselves.
    Welcome(ConversationId, u64),
}

/// How far a pass over everything has got: behind which conversation or device.
#[derive(Clone, Copy)]
enum Pass {
    Conversations(Option<ConversationId>),
    Packages(Option<DeviceKey>),
}

/// What is to be done.
#[derive(Default)]
pub(super) struct Upkeep {
    damaged: Vec<Damage>,
    /// Conversations that have to be looked at.
    due: BTreeSet<ConversationId>,
    /// Those that the last batch changes.
    staged: Vec<ConversationId>,
    /// Storage has refused a batch. Until the next sweep each one changes only one conversation or
    /// one device, so that one with a damaged page does not stop the others.
    one_by_one: bool,
    /// Storage has refused to change these. They wait for the next sweep.
    refused: BTreeSet<ConversationId>,
    pass: Option<Pass>,
    /// Where the pass goes on if storage refuses the last batch, which deletes key packages of
    /// several devices.
    before: Option<Pass>,
    /// Sweeps until the next pass.
    sweeps: u32,
    /// All conversations together are too large.
    is_full: bool,
    /// Something went wrong before storage had the batch. The next sweep goes on.
    rests: bool,
}

impl Upkeep {
    /// It is time for the next sweep, or for the first one.
    pub(super) fn sweep(&mut self, context: &mut StateCoreContext) {
        let known = context.conversations_mut();
        self.due.append(&mut known.changed);
        self.due.append(&mut self.refused);
        self.is_full = known.is_too_large();
        self.one_by_one = false;
        self.rests = false;
        if self.sweeps == 0 {
            self.pass.get_or_insert(Pass::Conversations(None));
        }
        self.sweeps = (self.sweeps + 1) % SWEEPS_PER_PASS;
        if let Ok(next) = context.now().checked_add(SWEEP_MILLIS) {
            // The heap has room for one timer per kind of every owner.
            let _scheduled =
                context
                    .timers_mut()
                    .schedule(next, TimerKind::ConversationSweep, TimedId::Global);
        }
    }

    /// A row cannot be read. The conversation has to do without it.
    pub(super) fn report(&mut self, context: &StateCoreContext, damage: Damage) {
        if !self.damaged.contains(&damage) {
            context.conversation_rows_damaged(1);
            self.damaged.push(damage);
        }
    }

    pub(super) fn has_work(&self, context: &StateCoreContext) -> bool {
        if self.rests || context.is_tidying_paused() {
            return false;
        }
        let known = context.conversations();
        let has_step = self.is_full || self.pass.is_some() || !self.due.is_empty();
        let is_told = !self.damaged.is_empty() || !known.urgent.is_empty();
        has_step || is_told || known.closing(&self.refused).is_some()
    }

    /// The next batch. It is empty if a step has found nothing to do.
    pub(super) fn next(&mut self, context: &mut StateCoreContext) -> Result<Update, RuntimeError> {
        self.staged.clear();
        self.before = None;
        self.due.append(&mut context.conversations_mut().urgent);
        let mut update = Update::default();
        let view = View::of(context);
        let sure_now = context
            .utc_milliseconds()
            .ok()
            .filter(|now| context.drift().accepts_wall(context.now(), now.second()));
        let step = Step {
            view,
            sure_now: sure_now.map(UtcMillisecond::get),
        };
        if !self.damaged.is_empty() {
            for damage in std::mem::take(&mut self.damaged) {
                step.repair(damage, &mut update)?;
            }
        } else if self.is_full {
            self.is_full = self.shrink(&step, &mut update)?;
        } else if !self.due.is_empty() {
            self.tidy_due(&step, &mut update)?;
        } else if let Some((id, is_empty)) = view.known.closing(&self.refused) {
            update.go_on_closing(if is_empty {
                Closing::Record(id)
            } else {
                Closing::Rows {
                    id,
                    limit: DELETED_ROWS,
                }
            })?;
        } else {
            self.pass = match self.pass {
                Some(Pass::Conversations(last)) => {
                    self.due.extend(view.known.after(last).take(CONVERSATIONS));
                    let next = self.due.last().copied();
                    Some(next.map_or(Pass::Packages(None), |last| Pass::Conversations(Some(last))))
                }
                Some(Pass::Packages(last)) if sure_now.is_some() => {
                    let most = if self.one_by_one { 1 } else { DEVICES };
                    let next = step.drop_old_packages(last, most, &mut update)?;
                    if update.packages.len() > 1 {
                        self.before = self.pass;
                    }
                    next.map(|last| Pass::Packages(Some(last)))
                }
                // Without a clock nothing is too old.
                Some(Pass::Packages(_)) | None => None,
            };
        }
        self.staged.extend(update.conversations());
        Ok(update)
    }

    /// The last batch is not stored. What it was for is still to be done.
    pub(super) fn rejected(&mut self, context: &StateCoreContext) {
        let changed = std::mem::take(&mut self.staged);
        if changed.len() == 1 {
            self.refused.extend(changed);
        } else {
            self.due.extend(changed);
            self.one_by_one = true;
        }
        self.pass = self.before.take().or(self.pass);
        self.is_full = context.conversations().is_too_large();
        self.rests = !context.is_tidying_paused();
    }

    /// Whether a batch may change one more conversation.
    fn has_room(&self, update: &Update) -> bool {
        let most = if self.one_by_one { 1 } else { CONVERSATIONS };
        update.drafts.len() < most
    }

    fn tidy_due(&mut self, step: &Step<'_>, update: &mut Update) -> Result<(), RuntimeError> {
        let (mut looked_at, mut rows) = (0, 0);
        while rows < ROWS
            && looked_at < CONVERSATIONS
            && self.has_room(update)
            && let Some(id) = self.due.pop_first()
        {
            looked_at += 1;
            if !self.refused.contains(&id) {
                rows += step.tidy(id, step.view.known.limits.conversation, update)?;
            }
        }
        Ok(())
    }

    /// Shortens the largest conversations, because all of them together are too large. Returns
    /// whether there is more to do.
    fn shrink(&self, step: &Step<'_>, update: &mut Update) -> Result<bool, RuntimeError> {
        let known = step.view.known;
        let mut excess = known.excess();
        let mut rows = 0;
        // The large ones are cut down to three quarters of the largest one.
        let mut level = None;
        for (bytes, id, conversation) in known.by_size() {
            let is_empty = conversation.log().is_none_or(|log| log.is_empty());
            if is_empty || self.refused.contains(&id) {
                continue;
            }
            let level = *level.get_or_insert(bytes / 4 * 3);
            if excess == 0 || rows >= ROWS || !self.has_room(update) || bytes <= level {
                return Ok(excess > 0);
            }
            let limit = bytes.saturating_sub(excess).max(level);
            rows += step.tidy(id, limit, update)?;
            excess = excess.saturating_sub(bytes - limit);
        }
        Ok(excess > 0 && rows > 0)
    }
}

/// The relay at the moment of one step.
struct Step<'a> {
    view: View<'a>,
    /// The time in Unix milliseconds, if the relay can rely on its clock.
    sure_now: Option<u64>,
}

impl Step<'_> {
    /// Deletes what nobody needs of a conversation, and its oldest entries if it has more than
    /// `limit` bytes. Returns how many rows that changes, about.
    fn tidy(
        &self,
        id: ConversationId,
        limit: u64,
        update: &mut Update,
    ) -> Result<usize, RuntimeError> {
        let known = self.view.known;
        let conversation = known.get(id);
        let group = conversation.and_then(|one| Some((one, one.group.as_ref()?)));
        let Some((conversation, group)) = group else {
            return Ok(0);
        };
        let readers = conversation.readers(self.view.domain);
        let readers: Vec<&Member> = readers.map(|(_, member)| member).collect();
        let mut log = group.log.clone();
        let read_by_all = readers.iter().map(|member| member.done()).min();
        log.trim(read_by_all.unwrap_or(log.head()) + 1);
        if let Some(now) = self.sure_now {
            log.trim(log.first_after(now, known.limits.retention));
        }
        log.trim_to(limit);
        log.forget_welcomes(|commit| readers.iter().any(|member| member.waits_for(commit)));
        if conversation.is_replaced() && log.is_empty() {
            update.close(id);
            return Ok(1);
        }
        if group.has_moved {
            update.members_mut(known, id)?;
        }
        let mut rows = 1 + group.log.epochs().count() - log.epochs().count();
        let has_old_rows = log.has_old_rows();
        if has_old_rows || log != group.log {
            *update.log_mut(known, id)? = log;
        }
        if has_old_rows {
            rows += usize::from(update.delete_old_rows(known, id, DELETED_ROWS)?);
        }
        Ok(rows)
    }

    /// Goes on without a row that cannot be read.
    fn repair(&self, damage: Damage, update: &mut Update) -> Result<(), RuntimeError> {
        let known = self.view.known;
        let (Damage::Entry(id, sequence)
        | Damage::Group(id, sequence)
        | Damage::Welcome(id, sequence)) = damage;
        let Some(log) = known.get(id).and_then(|conversation| conversation.log()) else {
            return Ok(());
        };
        match damage {
            Damage::Entry(..) => update.log_mut(known, id)?.trim(sequence + 1),
            Damage::Welcome(..) => update
                .log_mut(known, id)?
                .forget_welcomes(|commit| commit != sequence),
            Damage::Group(..) => {
                if log.group().is_some_and(|group| group.sequence == sequence) {
                    update.freeze(known, id)?;
                    update.tell(Audience::readers(id), &Notice::Changed)?;
                }
            }
        }
        Ok(())
    }

    /// Deletes the key packages behind this device that are too old, those of `most` devices at
    /// once. Returns the last device that was looked at if there are more.
    fn drop_old_packages(
        &self,
        after: Option<DeviceKey>,
        most: usize,
        update: &mut Update,
    ) -> Result<Option<DeviceKey>, RuntimeError> {
        let known = self.view.known;
        let mut rows = 0;
        let mut looked_at = 0;
        for (device, packages) in known.packages_after(after) {
            looked_at += 1;
            let mut kept = packages.clone();
            let is_good = |expires_at: u64| self.view.is_good(expires_at);
            kept.one_time.packages.retain(|one| is_good(one.expires_at));
            kept.last_resort = kept.last_resort.filter(|expires_at| is_good(*expires_at));
            if kept != *packages {
                rows += 2 + packages.one_time.packages.len() - kept.one_time.packages.len();
                if kept.last_resort != packages.last_resort {
                    update.delete_last_resort(device)?;
                }
                update.put_packages(known, device, kept)?;
            }
            if looked_at == DEVICES || rows >= ROWS || update.packages.len() == most {
                return Ok(Some(device));
            }
        }
        Ok(None)
    }
}
