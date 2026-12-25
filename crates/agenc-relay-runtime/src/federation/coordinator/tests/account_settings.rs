//! The settings of an account that an edge asks for, page by page.
#![forbid(unsafe_code)]

use std::collections::BTreeSet;

use agenc_relay_domain::CanonicalCommand;

use super::admission::{Question, queries};
use super::*;
use crate::federation::codec::results::reply_line;
use crate::query_pages::{MAX_PAGE_BYTES, MAX_PAGE_REPLIES};
use crate::runtime_config::RuntimeConfigHandle;
use crate::test_support::{
    StateCoreFixture, TestResult, fill_account, golden_snapshot, seed_account, seed_session,
    text_of,
};

/// Under the default limits, the answer for the largest account is admitted
/// and takes several pages, each within the limits of a reply page.
#[test]
fn the_largest_account_is_answered_in_pages() -> TestResult {
    let mut fixture = StateCoreFixture::new(vec![7; 256])?;
    let config = golden_snapshot("account-settings", None)?;
    let _reload = fixture.install_reload_port(RuntimeConfigHandle::new(config))?;
    let context = fixture.context_mut()?;
    let account = seed_account(context, 9, 1)?;
    let user = seed_session(context, 9, "Keeper", Some(account))?;
    fill_account(context, user)?;
    let question = Question::new(context, user, "ACCT SETTINGS", &|| {
        Ok(CanonicalCommand::account_settings())
    })?;

    let mut queries = queries();
    let mut page = question.first_page(&mut queries, context)?;
    let mut lines = Vec::new();
    let mut pages = 0;
    loop {
        pages += 1;
        assert!(page.replies.len() <= MAX_PAGE_REPLIES);
        let mut encoded = 0;
        for reply in &page.replies {
            encoded += reply.encoded_len()?;
            lines.push(text_of(&reply_line(reply, "edge.example")?));
        }
        assert!(encoded <= MAX_PAGE_BYTES);
        let ResultArm::ReplyPage { next_cursor, .. } = page.arm else {
            return Err("not a reply page".into());
        };
        let Some(cursor) = next_cursor else { break };
        page = question.next_page(&mut queries, context, cursor)?;
    }
    assert_eq!(pages, 2);
    assert_eq!(lines.len(), 1_006);
    let first = lines.first().ok_or("no lines")?;
    assert_eq!(
        first,
        ":edge.example NOTE ACCT SETTINGS * PRIVATE ALLOW ALLOW :Account settings"
    );
    assert_eq!(lines.iter().collect::<BTreeSet<_>>().len(), lines.len());
    Ok(())
}
