//! Whom the masks of a channel mean.

use agenc_relay_types::{AccountId, MaskSubject, TypedMask};

use crate::SessionState;
use crate::command::MaskList;

pub(super) fn effective_mask(
    channel: &crate::ChannelState,
    session: &SessionState,
    quiet: bool,
) -> bool {
    let strongest_ban = channel
        .bans
        .iter()
        .filter(|entry| entry.mask.is_quiet() == quiet)
        .filter_map(|entry| mask_strength(&entry.mask, session))
        .max();
    let strongest_exception = channel
        .exceptions
        .iter()
        .filter_map(|entry| mask_strength(&entry.mask, session))
        .max();
    strongest_ban.is_some_and(|ban| strongest_exception.is_none_or(|exception| exception < ban))
}

pub(super) fn matches_mask_list(entries: &[crate::ListEntry], session: &SessionState) -> bool {
    entries
        .iter()
        .any(|entry| mask_strength(&entry.mask, session).is_some())
}

fn mask_strength(mask: &TypedMask, session: &SessionState) -> Option<u8> {
    match mask.subject() {
        MaskSubject::Account(account) => {
            (session.account_id.map(AccountId::random) == Some(*account)).then_some(4)
        }
        MaskSubject::User(user_id) => (session.user_id == *user_id).then_some(3),
        MaskSubject::Nickname(glob) => glob.is_match(session.nickname.canonical()).then_some(2),
        MaskSubject::Cloak(glob) => {
            let mut rendered = [0_u8; 26];
            rendered[..2].copy_from_slice(b"h-");
            rendered[2..18].copy_from_slice(session.public_cloak.host_component());
            rendered[18..].copy_from_slice(b".invalid");
            std::str::from_utf8(&rendered)
                .is_ok_and(|cloak| glob.is_match(cloak))
                .then_some(1)
        }
    }
}

pub(super) fn mask_list(channel: &crate::ChannelState, list: MaskList) -> &[crate::ListEntry] {
    match list {
        MaskList::Ban => &channel.bans,
        MaskList::Exception => &channel.exceptions,
        MaskList::InviteException => &channel.invite_exceptions,
    }
}

pub(super) fn mask_list_mut(
    channel: &mut crate::ChannelState,
    list: MaskList,
) -> &mut Vec<crate::ListEntry> {
    match list {
        MaskList::Ban => &mut channel.bans,
        MaskList::Exception => &mut channel.exceptions,
        MaskList::InviteException => &mut channel.invite_exceptions,
    }
}
