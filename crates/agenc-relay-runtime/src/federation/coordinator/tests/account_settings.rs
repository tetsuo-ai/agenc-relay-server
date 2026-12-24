//! The settings of an account that an edge asks for, page by page.
#![forbid(unsafe_code)]

use std::collections::BTreeSet;

use agenc_relay_domain::{CanonicalCommand, PlanDecision};
use agenc_relay_testkit::DomainTestIdentity;

use super::*;
use crate::federation::codec::results::reply_parts_of;
use crate::query_pages::{MAX_PAGE_BYTES, MAX_PAGE_REPLIES};
use crate::runtime_config::RuntimeConfigHandle;
use crate::test_support::{
    StateCoreFixture, TestResult, fill_account, golden_snapshot, plan_live, seed_account,
    seed_session,
};

const SCOPE: CursorScope = CursorScope {
    coordinator: ServerId::from_bytes([2; 16]),
    network_id: NetworkId::from_bytes([3; 32]),
};

fn settings_query(
    context: &StateCoreContext,
    user: DomainTestIdentity,
) -> TestResult<(QueryIdentity, QueryPlan)> {
    let PlanDecision::Query(plan) =
        plan_live(context, user, &|| Ok(CanonicalCommand::account_settings()))?
    else {
        return Err("the settings were not planned as a query".into());
    };
    let account = context
        .domain()
        .session(user.user_id)
        .and_then(agenc_relay_domain::SessionState::account_id)
        .and_then(|account| context.domain().account(account))
        .ok_or("no account")?;
    let identity = QueryIdentity {
        session_id: user.session_id,
        user_id: user.user_id,
        account: Some((account.account_id(), account.session_generation())),
        kind: FederationDirectoryQueryKind::AccountSettings,
        arm: Vec::new(),
    };
    Ok((identity, plan))
}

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
    let (identity, plan) = settings_query(context, user)?;

    let mut queries = Queries::new([4; 32], [5; 16]);
    let mut page = queries.first_page(context, &SCOPE, &identity, &plan)?;
    let mut lines = Vec::new();
    let mut pages = 0;
    loop {
        pages += 1;
        assert!(page.replies.len() <= MAX_PAGE_REPLIES);
        let mut encoded = 0;
        for reply in &page.replies {
            encoded += reply.encoded_len()?;
            lines.push(reply_parts_of(reply)?.parameters.join(" "));
        }
        assert!(encoded <= MAX_PAGE_BYTES);
        let ResultArm::ReplyPage { next_cursor, .. } = page.arm else {
            return Err("not a reply page".into());
        };
        let Some(cursor) = next_cursor else { break };
        page = queries
            .next_page(context, &SCOPE, &identity, cursor)
            .map_err(|error| format!("page {pages}: {error:?}"))?;
    }
    assert_eq!(pages, 2);
    assert_eq!(lines.len(), 1_006);
    let first = lines.first().ok_or("no lines")?;
    assert_eq!(first, "ACCT SETTINGS * PRIVATE ALLOW ALLOW");
    assert_eq!(lines.iter().collect::<BTreeSet<_>>().len(), lines.len());
    Ok(())
}
