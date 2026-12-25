//! An edge can have a million entries. What would add more is refused; everything else goes on.
#![forbid(unsafe_code)]

use agenc_relay_domain::federation::{AccountRecord, MAX_EDGE_ENTRIES, ProjectionRecord};
use agenc_relay_domain::{
    CanonicalCommand, ChannelNameValue, ChannelTarget, DomainError, PlanDecision,
};
use agenc_relay_types::{AccountId, AccountRandomId, Generation, Revision};

use super::declared_together::linked;
use super::history_tests::complete;
use super::stepped_relay::SteppedRelay;
use super::*;
use crate::state_core::StageRefused;
use crate::state_core::fanout::FanoutRequest;
use crate::test_support::{plan_live, remote_session_seed, seed_session};

/// Gives the edge so many accounts that it has room for one entry more.
fn fill(relay: &mut SteppedRelay, edge: ServerId) -> TestResult {
    let projector = relay.core.context_mut()?.federation_mut();
    let projector = projector.ok_or("no projector")?;
    let entries = projector.index().edge(edge).ok_or("no entries")?;
    for number in entries.entry_count()..MAX_EDGE_ENTRIES - 1 {
        let mut id = [0; 16];
        id[..8].copy_from_slice(&u64::try_from(number)?.to_be_bytes());
        let account = AccountRecord {
            account_id: AccountId::from_random(AccountRandomId::from_bytes(id)),
            account_session_generation: Generation::new(1)?,
            account_revision: Revision::new(1)?,
        };
        projector.restore_key(edge, &ProjectionRecord::Account(account));
    }
    Ok(())
}

pub(super) fn is_busy(answer: &Answer) -> bool {
    matches!(answer.arm, ResultArm::Failed(PublicErrorCode::SERVERBUSY))
}

#[tokio::test]
async fn an_edge_that_is_full_gets_nothing_more_and_keeps_what_it_has() -> TestResult {
    let (mut relay, mut edge) = SteppedRelay::start()?;
    linked(&mut relay, &mut edge).await?;
    let [mut anna, mut bert, mut carl] = [61, 62, 63].map(Origin::new);
    let played = async {
        for origin in [&mut anna, &mut bert, &mut carl] {
            declare(&mut edge, origin, false).await?;
        }
        let (owner, ..) = open_session(&mut edge, &mut anna, "anna", &mut Vec::new()).await?;
        let (guest, ..) = open_session(&mut edge, &mut bert, "bert", &mut Vec::new()).await?;
        complete(&mut edge, &mut anna, &said(owner, "JOIN #room")).await?;
        Ok((owner, guest))
    };
    let (owner, guest) = relay.serve(played).await?;
    fill(&mut relay, edge.server_id)?;
    let played = async {
        let the_last = complete(&mut edge, &mut bert, &said(guest, "JOIN #room")).await?;
        assert!(!is_busy(&the_last));
        let join = complete(&mut edge, &mut anna, &said(owner, "JOIN #other")).await?;
        assert!(is_busy(&join));
        let session = complete(&mut edge, &mut carl, &session_open("carl")).await?;
        assert!(is_busy(&session));
        for line in ["NICK annie", "TOPIC #room :full", "PART #room"] {
            let answer = complete(&mut edge, &mut anna, &said(owner, line)).await?;
            assert!(!is_busy(&answer), "{line}");
        }
        open_session(&mut edge, &mut carl, "carl", &mut Vec::new()).await
    };
    relay.serve(played).await?;

    let context = relay.core.context_mut()?;
    let seed = remote_session_seed(context, edge.server_id, "dora")?;
    let plan = context.domain().plan_session_opened(seed)?;
    let refused = context.stage_durable(plan, FanoutRequest::empty(), None);
    let busy = DomainError::ServerBusy;
    assert!(matches!(refused, Err(StageRefused::Domain(error)) if error == busy));

    // People of other relays can still come into its channels. It has no entries for them.
    let elsewhere = seed_session(context, 5, "elsewhere", None)?;
    let room = ChannelNameValue::parse("#room")?;
    let join = || CanonicalCommand::join(vec![ChannelTarget::new(room.clone(), false)]);
    let PlanDecision::Mutation(plan) = plan_live(context, elsewhere, &join)? else {
        return Err("a JOIN that changes nothing".into());
    };
    let joined = context.stage_durable(plan, FanoutRequest::empty(), None);
    assert!(joined.is_ok());
    Ok(())
}
