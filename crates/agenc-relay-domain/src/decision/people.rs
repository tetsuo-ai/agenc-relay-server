//! What people change about themselves: nickname, display name, absence, and whom they watch.

use agenc_relay_types::UserId;

use super::mutation::{MonitorChange, Mutation};
use super::{DomainEvent, PlanDecision, RecipientSet, TargetFailure};
use crate::{
    DisplayNameValue, DomainCommandKind, DomainError, DomainState, NicknameValue, SessionState,
};

/// Those of the nicknames that the session can watch: the ones that it watches, and others as long
/// as there is room. The rest become failures.
fn nicknames_with_room(
    session: &SessionState,
    targets: Vec<NicknameValue>,
    failures: &mut Vec<TargetFailure>,
) -> Result<Vec<NicknameValue>, DomainError> {
    let watched = &session.monitored_nicknames;
    let mut room = crate::model::MAX_MONITORED_NICKNAMES.saturating_sub(watched.len());
    let mut added = Vec::new();
    for (index, target) in targets.into_iter().enumerate() {
        if !watched.contains(&target) {
            if room == 0 {
                failures.push(TargetFailure::user(
                    index,
                    target,
                    DomainError::LimitExceeded,
                )?);
                continue;
            }
            room -= 1;
        }
        added.push(target);
    }
    Ok(added)
}

impl DomainState {
    pub(super) fn plan_nick(
        &self,
        user_id: UserId,
        nickname: NicknameValue,
    ) -> Result<PlanDecision, DomainError> {
        let holder = self.nicknames.get(&nickname);
        if holder.is_some_and(|holder| *holder != user_id) {
            return Err(DomainError::BadState);
        }
        let session = self.sessions.get(&user_id).ok_or(DomainError::NotFound)?;
        if self
            .reserved_nicknames
            .get(&nickname)
            .is_some_and(|owner| Some(*owner) != session.account_id)
        {
            return Err(DomainError::Forbidden);
        }
        let mut recipients = self.session_recipients(user_id)?;
        recipients.insert(user_id);
        self.command_plan(
            vec![Mutation::Rename { user_id, nickname }],
            vec![DomainEvent::NicknameChanged(user_id)],
            recipients,
        )
    }

    pub(super) fn plan_away(
        &self,
        user_id: UserId,
        away: Option<crate::AwayText>,
    ) -> Result<PlanDecision, DomainError> {
        let recipients = self.session_recipients(user_id)?;
        self.command_plan(
            vec![Mutation::SetAway { user_id, away }],
            vec![DomainEvent::AwayChanged(user_id)],
            recipients,
        )
    }

    pub(super) fn plan_monitor(
        &self,
        user_id: UserId,
        change: MonitorChange,
    ) -> Result<PlanDecision, DomainError> {
        let session = self.sessions.get(&user_id).ok_or(DomainError::NotFound)?;
        let mut failures = Vec::new();
        let change = match change {
            MonitorChange::Add(targets) => {
                let added = nicknames_with_room(session, targets, &mut failures)?;
                if added.is_empty() {
                    let kind = DomainCommandKind::Monitor;
                    return self.rejected_plan(kind, failures, false);
                }
                MonitorChange::Add(added)
            }
            change => change,
        };
        let mut recipients = RecipientSet::new();
        recipients.insert(user_id);
        self.command_plan_with_failures(
            vec![Mutation::SetMonitor { user_id, change }],
            Vec::new(),
            recipients,
            failures,
        )
    }

    pub(super) fn plan_setname(
        &self,
        user_id: UserId,
        display_name: DisplayNameValue,
    ) -> Result<PlanDecision, DomainError> {
        let mut recipients = self.session_recipients(user_id)?;
        recipients.insert(user_id);
        self.command_plan(
            vec![Mutation::SetDisplayName {
                user_id,
                display_name,
            }],
            vec![DomainEvent::DisplayNameChanged(user_id)],
            recipients,
        )
    }
}
