//! Common limits for immutable directory and local JOIN response pages.

use agenc_relay_client_wire::{Answer, WireMessage};

use crate::RuntimeError;

pub(crate) const MAX_PAGE_REPLIES: usize = 512;
pub(crate) const MAX_NAMES_USERS: usize = 512;
pub(crate) const MAX_PAGE_BYTES: usize = 65_536;
const PAGE_HEADER_ALLOWANCE: usize = 512;
/// The tag that a line gains in a labelled answer: `@batch=r<line> `, where the number of the
/// client's line has at most 20 digits.
pub(crate) const BATCH_TAG_BYTES: usize = "@batch=r ".len() + 20;

/// What its marks add to an answer of `lines` lines at most.
pub(crate) fn marks_bytes(answer: &Answer, lines: usize) -> usize {
    if !answer.is_labelled() {
        return 0;
    }
    lines
        .saturating_mul(BATCH_TAG_BYTES)
        .saturating_add(PAGE_HEADER_ALLOWANCE)
}

/// How many people a line of a NAMES names.
pub(crate) fn people_named(line: &WireMessage) -> usize {
    let names = line.trailing().filter(|_| line.command() == "353");
    names.map_or(0, |names| names.split_ascii_whitespace().count())
}

/// The rows that an answer takes from the limits on query snapshots: one for every person that a
/// NAMES names, and one for every other line.
pub(crate) fn rows_of(lines: &[WireMessage]) -> usize {
    lines.iter().map(|line| people_named(line).max(1)).sum()
}

#[derive(Clone, Copy)]
pub(crate) struct ReplySize {
    pub(crate) encoded: usize,
    pub(crate) rendered: usize,
    pub(crate) names_users: usize,
}

/// How many of the lines that are left fit the next page.
pub(crate) fn page_count(sizes: &[ReplySize]) -> Result<usize, RuntimeError> {
    let mut encoded = PAGE_HEADER_ALLOWANCE;
    let mut rendered = 0_usize;
    let mut users = 0_usize;
    let mut count = 0_usize;
    for size in sizes.iter().take(MAX_PAGE_REPLIES) {
        encoded = encoded
            .checked_add(size.encoded)
            .ok_or(RuntimeError::Overflow)?;
        rendered = rendered
            .checked_add(size.rendered)
            .ok_or(RuntimeError::Overflow)?;
        users = users
            .checked_add(size.names_users)
            .ok_or(RuntimeError::Overflow)?;
        if encoded > MAX_PAGE_BYTES || rendered > MAX_PAGE_BYTES || users > MAX_NAMES_USERS {
            break;
        }
        count += 1;
    }
    if count == 0 && !sizes.is_empty() {
        return Err(RuntimeError::LimitExceeded);
    }
    Ok(count)
}

#[cfg(test)]
mod tests {
    use super::*;

    const LINE: ReplySize = ReplySize {
        encoded: 10,
        rendered: 10,
        names_users: 1,
    };

    #[test]
    fn a_page_ends_at_the_limit_of_lines_of_people_or_of_bytes() -> Result<(), RuntimeError> {
        let ending = ReplySize {
            names_users: 0,
            ..LINE
        };
        assert_eq!(page_count(&[LINE; 511])?, 511);
        assert_eq!(page_count(&[LINE; 513])?, MAX_NAMES_USERS);
        assert_eq!(page_count(&[ending; 513])?, MAX_PAGE_REPLIES);
        let half = ReplySize {
            rendered: MAX_PAGE_BYTES / 2,
            ..LINE
        };
        assert_eq!(page_count(&[half, half, LINE])?, 2);
        assert_eq!(page_count(&[LINE, half, half])?, 2);
        Ok(())
    }

    #[test]
    fn a_line_that_no_page_can_hold_is_refused() {
        let long = ReplySize {
            rendered: MAX_PAGE_BYTES + 1,
            ..LINE
        };
        assert_eq!(page_count(&[long]), Err(RuntimeError::LimitExceeded));
        let crowded = ReplySize {
            names_users: MAX_NAMES_USERS + 1,
            ..LINE
        };
        assert_eq!(page_count(&[crowded]), Err(RuntimeError::LimitExceeded));
    }
}
