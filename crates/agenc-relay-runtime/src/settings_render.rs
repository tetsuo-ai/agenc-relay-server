//! The answer to `ACCT SETTINGS`, the same on a node that owns the state and
//! on a coordinator that answers for an edge.

use agenc_relay_client_wire::{
    ReplyKind, SafeReplyContext, SafeReplyDescription, StandardReplies, WireMessage,
};
use agenc_relay_domain::{
    AccountState, DirectMessagePolicy, DomainState, GuestDirectMessagePolicy, NicknameValue,
    PresencePolicy, SessionState,
};
use agenc_relay_types::{AccountId, AccountLabel, Nickname, PublicErrorCode, UserId};

use crate::RuntimeError;
use crate::state_core::StateCoreContext;

/// No line of the answer is longer than this under the longest server name
/// of a federated node, 127 bytes.
pub(crate) const MAX_FEDERATED_LINE_BYTES: usize = 256;

/// The account of the session that asks, or none for a guest.
pub(crate) fn requester_account(domain: &DomainState, requester: UserId) -> Option<&AccountState> {
    domain
        .session(requester)
        .and_then(SessionState::account_id)
        .and_then(|account| domain.account(account))
}

/// The lines of the answer: one for the settings, one for each reserved
/// nickname and one for each contact.
pub(crate) fn line_count(account: &AccountState) -> usize {
    1 + account.reserved_nicknames().count() + account.contacts().count()
}

/// Renders the settings of the requester's account, then its reserved
/// nicknames and its contacts, each group in sorted order.
pub(crate) fn account_settings(
    context: &StateCoreContext,
    requester: UserId,
    replies: StandardReplies,
) -> Result<Vec<WireMessage>, RuntimeError> {
    let account =
        requester_account(context.domain(), requester).ok_or(RuntimeError::InvalidValue)?;
    let notes = Notes {
        prefix: context.server_prefix(),
        replies,
    };
    let mut frames = Vec::new();
    frames
        .try_reserve_exact(line_count(account))
        .map_err(|_| RuntimeError::MemoryExhausted)?;
    frames.push(notes.settings(account)?);
    for nickname in account.reserved_nicknames() {
        frames.push(notes.nickname(nickname)?);
    }
    let mut contacts: Vec<AccountId> = account.contacts().collect();
    contacts.sort_by_cached_key(|contact| contact.to_text());
    for contact in contacts {
        frames.push(notes.contact(contact)?);
    }
    Ok(frames)
}

struct Notes<'a> {
    prefix: &'a str,
    replies: StandardReplies,
}

impl Notes<'_> {
    fn settings(&self, account: &AccountState) -> Result<WireMessage, RuntimeError> {
        let label = account
            .label()
            .map(|label| AccountLabel::parse(label.as_str()))
            .transpose()
            .map_err(|_| RuntimeError::InvalidValue)?;
        self.note(
            PublicErrorCode::SETTINGS,
            &[
                SafeReplyContext::AccountLabel(label.as_ref()),
                SafeReplyContext::Word(presence_word(account.presence_policy())),
                SafeReplyContext::Word(guest_word(account.guest_direct_message_policy())),
                SafeReplyContext::Word(sender_word(account.direct_message_policy())),
            ],
            "Account settings",
        )
    }

    fn nickname(&self, nickname: &NicknameValue) -> Result<WireMessage, RuntimeError> {
        let nickname =
            Nickname::parse(nickname.presentation()).map_err(|_| RuntimeError::InvalidValue)?;
        self.note(
            PublicErrorCode::NICKNAME,
            &[SafeReplyContext::Nickname(&nickname)],
            "Reserved nickname",
        )
    }

    fn contact(&self, contact: AccountId) -> Result<WireMessage, RuntimeError> {
        self.note(
            PublicErrorCode::CONTACT,
            &[SafeReplyContext::AccountId(contact)],
            "Contact",
        )
    }

    fn note(
        &self,
        code: PublicErrorCode,
        context: &[SafeReplyContext<'_>],
        description: &'static str,
    ) -> Result<WireMessage, RuntimeError> {
        SafeReplyDescription::new(description)
            .and_then(|description| {
                self.replies.render(
                    self.prefix,
                    ReplyKind::Note,
                    "ACCT",
                    code,
                    context,
                    description,
                )
            })
            .map_err(|_| RuntimeError::InvalidValue)
    }
}

const fn presence_word(policy: PresencePolicy) -> &'static str {
    match policy {
        PresencePolicy::Public => "PUBLIC",
        PresencePolicy::Private => "PRIVATE",
    }
}

const fn guest_word(policy: GuestDirectMessagePolicy) -> &'static str {
    match policy {
        GuestDirectMessagePolicy::Allow => "ALLOW",
        GuestDirectMessagePolicy::Deny => "DENY",
    }
}

const fn sender_word(policy: DirectMessagePolicy) -> &'static str {
    match policy {
        DirectMessagePolicy::Allow => "ALLOW",
        DirectMessagePolicy::Contacts => "CONTACTS",
        DirectMessagePolicy::Deny => "DENY",
    }
}

#[cfg(test)]
#[path = "tests/settings_render.rs"]
mod tests;
