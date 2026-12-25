//! Encrypted chats of people whose phones hold real connections to a running relay.

// If a phone is missing, the test has to fail anyway.
#![allow(clippy::indexing_slicing)]

mod libraries;
mod operator;
mod outages;
mod talk;

use agenc_relay_conversations::service::Notice;
use agenc_relay_interop::Party;
use agenc_relay_testkit::chats::Heard;

use crate::support::{OnlinePhone, TestResult, failure};

/// Waits until the phone hears that something has changed.
pub(crate) fn wait_for_a_change(online: &mut OnlinePhone<impl Party>) -> TestResult {
    while online.notice()? != Notice::Changed {}
    Ok(())
}

/// Waits until the phone hears of an entry that it has not read yet, and reads up to it. The relay
/// only tells the number of a long one, and nobody hears of what they said themselves.
pub(crate) fn hear(online: &mut OnlinePhone<impl Party>) -> TestResult<Heard> {
    loop {
        let (conversation, head) = match online.notice()? {
            Notice::Entry {
                conversation,
                entry,
            } => {
                if entry.sequence == online.phone.position(conversation) + 1 {
                    return Ok(online.phone.read(conversation, &entry)?);
                }
                (conversation, entry.sequence)
            }
            Notice::Advanced { conversation, head } => (conversation, head),
            Notice::Changed => continue,
        };
        if head > online.phone.position(conversation) {
            let heard = online.catch_up(conversation)?.pop();
            return heard.ok_or_else(|| failure("there is no such entry"));
        }
    }
}
