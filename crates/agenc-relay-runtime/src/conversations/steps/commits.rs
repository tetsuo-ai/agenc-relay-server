//! Commits, which a worker checks beside the group of the current epoch.

use std::collections::VecDeque;
use std::collections::btree_map::Entry;

use agenc_relay_conversations::check::{Refusal, commit_epoch};
use agenc_relay_conversations::identity::Device;
use agenc_relay_conversations::service::{Commit, Failure};

use super::objects::read_object;
use super::{Next, Step, require_time};
use crate::conversations::ConversationService;
use crate::conversations::budgets::Budget;
use crate::conversations::lanes::Order;
use crate::conversations::objects::ObjectKey;
use crate::conversations::rows::DataKind;
use crate::conversations::upkeep::Damage;
use crate::conversations::view::View;
use crate::state_core::StateCoreContext;

impl ConversationService {
    pub(super) fn begin_commit(
        &mut self,
        context: &StateCoreContext,
        order: &mut Order,
        caller: &Device,
        request: &Commit,
    ) -> Next {
        require_time(context)?;
        let view = View::of(context);
        let id = request.conversation;
        let conversation = view.known_to(id, &caller.principal)?;
        let log = conversation.open_log().ok_or(Failure::Frozen)?;
        let epoch = commit_epoch(request);
        let epoch = epoch.map_err(|refusal| refusal.answer(log.epoch(), log.head()))?;
        if epoch != log.epoch() {
            return Err(conversation.stale().into());
        }
        if let Some(budget) = commit_budget(&view, caller, request) {
            self.budgets.check(context.now(), budget, 1)?;
        }
        let group = conversation.group.as_ref().zip(log.group());
        let (group, epoch) = group.ok_or(Failure::Frozen)?;
        if order.holds_group.is_none() {
            match self.commits.entry(id) {
                Entry::Occupied(_) => return Ok(Step::Wait(id)),
                Entry::Vacant(free) => free.insert(VecDeque::new()),
            };
        }
        order.holds_group = Some(group.number);
        let key = ObjectKey {
            conversation: id,
            group: group.number,
            kind: DataKind::Group,
            sequence: epoch.sequence,
        };
        match self.objects.get(key) {
            Some(group) => Ok(Step::Check(Some(group))),
            None => read_object(key, epoch.group),
        }
    }

    pub(super) fn refuse_commit(
        &mut self,
        context: &StateCoreContext,
        request: &Commit,
        refusal: &Refusal,
    ) -> Failure {
        let conversation = context.conversations().get(request.conversation);
        let Some(log) = conversation.and_then(|one| one.open_log()) else {
            return Failure::Frozen;
        };
        if let Refusal::Damaged(_) = refusal
            && let Some(group) = log.group()
        {
            let damage = Damage::Group(request.conversation, group.sequence);
            self.upkeep.report(context, damage);
        }
        refusal.answer(log.epoch(), log.head())
    }
}

/// The budget for commits. An admin needs none, and neither do the two of a direct conversation.
pub(super) fn commit_budget(view: &View<'_>, caller: &Device, request: &Commit) -> Option<Budget> {
    let conversation = view.known.get(request.conversation)?;
    let is_limited =
        conversation.channel().is_some() && !conversation.policy().is_admin(&caller.principal);
    is_limited.then_some(Budget::Commits(
        caller.principal.account,
        request.conversation,
    ))
}
