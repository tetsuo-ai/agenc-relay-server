//! Forgets the invitations that have run out. An edge that has nobody in a channel keeps it only
//! for its invitations.

use super::RegistrationRouter;
use crate::state_core::StateCoreContext;
use crate::state_core::fanout::FanoutRequest;

impl RegistrationRouter {
    /// Forgets the next invitations as soon as storage is free. A batch takes those into one
    /// channel, so this has to be called after every batch.
    pub(super) fn forget_invitations(&mut self, context: &mut StateCoreContext) {
        if self.has_old_invitations
            && let Some(may_be_more) = context.tidy_up(forget_next)
        {
            self.has_old_invitations = may_be_more;
        }
    }
}

/// Whether there was a channel with old invitations and storage has them now. After a refusal the
/// next minute is early enough.
fn forget_next(context: &mut StateCoreContext) -> bool {
    match context.domain().plan_expired_invites(context.now()) {
        Ok(Some(plan)) => {
            let staged = context.stage_durable(plan, FanoutRequest::empty(), None);
            staged.is_ok()
        }
        _ => false,
    }
}
