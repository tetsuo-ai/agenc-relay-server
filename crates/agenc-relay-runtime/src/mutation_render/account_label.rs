//! The `ACCOUNT` lines of a changed account label.

use agenc_relay_domain::{ChannelState, SessionState};
use agenc_relay_types::AccountLabel;

use super::*;

/// Names the account's new label to everyone who meets one of its sessions.
/// The session that changed it reads its answer instead.
pub(super) fn announce_account_label(
    builder: &mut FanoutBuilder<'_, '_>,
    plan: &MutationPlan,
    user_id: UserId,
    label: Option<&AccountLabel>,
) -> Result<(), RuntimeError> {
    let domain = builder.context.domain();
    let account_id = domain
        .session(user_id)
        .and_then(SessionState::account_id)
        .ok_or(RuntimeError::InvalidValue)?;
    let account = domain
        .account(account_id)
        .ok_or(RuntimeError::InvalidValue)?;
    if account.label() == label {
        return Ok(());
    }
    let label = label.map_or("*", AccountLabel::as_str);
    for holder in plan.recipients().iter() {
        let Some(session) = domain
            .session(holder)
            .filter(|session| session.account_id() == Some(account_id))
        else {
            continue;
        };
        let members = session
            .joined_channels()
            .filter_map(|channel_id| domain.channel(channel_id))
            .flat_map(ChannelState::members);
        let mut hearers: BTreeSet<_> = members.chain([holder]).collect();
        if holder == user_id {
            hearers.remove(&holder);
        }
        let hearers: Vec<_> = hearers.into_iter().collect();
        let notified = builder.users_with_capability(&hearers, "account-notify");
        let line = WireMessage::new(&session_prefix(session)?, "ACCOUNT", &[label], None)
            .map_err(|_| RuntimeError::InvalidValue)?;
        builder.push_to_users(line, &notified)?;
    }
    Ok(())
}
