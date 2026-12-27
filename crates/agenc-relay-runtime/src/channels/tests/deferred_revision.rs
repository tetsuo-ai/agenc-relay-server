//! The work on a key is good for a command as long as nothing changes that it was made for.

use super::support::{accepted, apply, decision, finished, key_work, locked_channel};
use super::*;
use crate::test_support::{
    StateCoreFixture, TestResult, apply_live_plan, bound, seed_account, seed_session,
};

const JOIN: &str = "JOIN #locked correct-horse-battery";
const SET_KEY: &str = "MODE #locked +k another-horse-battery";

/// The owner of `#locked` and somebody who wants to join it.
fn owner_and_joiner(context: &mut StateCoreContext) -> TestResult<(BoundSession, BoundSession)> {
    let owner = locked_channel(context)?;
    let account = seed_account(context, 41, 1)?;
    let joiner = seed_session(context, 34, "Joiner", Some(account))?;
    Ok((owner, bound(joiner)))
}

fn carry_out(work: KeyWork, context: &mut StateCoreContext) -> TestResult {
    let decision = accepted(finished(work, context))?;
    apply(decision, context)
}

#[tokio::test]
async fn a_key_is_good_although_something_else_has_changed_meanwhile() -> TestResult {
    for is_join in [true, false] {
        let mut fixture = StateCoreFixture::new(vec![41; 4096])?;
        let context = fixture.context_mut()?;
        let (owner, joiner) = owner_and_joiner(context)?;
        let (actor, line) = if is_join {
            (joiner, JOIN)
        } else {
            (owner, SET_KEY)
        };
        let work = key_work(context, actor, line)?;
        seed_account(context, 55, 1)?;
        carry_out(work, context)?;
    }
    Ok(())
}

#[tokio::test]
async fn members_who_join_with_a_key_at_the_same_time_all_get_in() -> TestResult {
    let mut fixture = StateCoreFixture::new(vec![41; 4096])?;
    let context = fixture.context_mut()?;
    let (_, first) = owner_and_joiner(context)?;
    let second = bound(seed_session(context, 35, "Second", None)?);
    let joins = [
        key_work(context, first, JOIN)?,
        key_work(context, second, JOIN)?,
    ];
    for join in joins {
        carry_out(join, context)?;
    }
    Ok(())
}

#[tokio::test]
async fn a_new_key_is_set_although_the_channel_has_changed_meanwhile() -> TestResult {
    let mut fixture = StateCoreFixture::new(vec![41; 4096])?;
    let context = fixture.context_mut()?;
    let (owner, joiner) = owner_and_joiner(context)?;
    let change = key_work(context, owner, SET_KEY)?;
    let join = key_work(context, joiner, JOIN)?;
    carry_out(join, context)?;
    carry_out(change, context)
}

#[tokio::test]
async fn a_join_is_refused_if_the_channel_has_another_key_meanwhile() -> TestResult {
    let mut fixture = StateCoreFixture::new(vec![41; 4096])?;
    let context = fixture.context_mut()?;
    let (owner, joiner) = owner_and_joiner(context)?;
    let join = key_work(context, joiner, JOIN)?;
    let mut replacement = key_work(context, owner, SET_KEY)?;
    let new_key = ChannelKeyVerifierRecord::new([51; 16], [52; 32]);
    let output = CryptoJobOutput::ChannelKeyConstruct(Ok(new_key));
    replacement
        .complete(Ok(output))
        .map_err(|_| "the key is not taken")?;
    let decision = accepted(replacement.finish(context))?;
    apply(decision, context)?;
    assert!(is_refused(
        finished(join, context),
        DomainError::StaleRevision
    ));
    Ok(())
}

#[tokio::test]
async fn a_new_key_is_refused_if_the_channel_has_gone_meanwhile() -> TestResult {
    let mut fixture = StateCoreFixture::new(vec![41; 4096])?;
    let context = fixture.context_mut()?;
    let (owner, _) = owner_and_joiner(context)?;
    let change = key_work(context, owner, SET_KEY)?;
    apply(decision(context, owner, "PART #locked")?, context)?;
    assert!(is_refused(
        finished(change, context),
        DomainError::SecretUnavailable
    ));
    Ok(())
}

#[tokio::test]
async fn a_key_is_good_for_nothing_once_its_session_has_ended() -> TestResult {
    let mut fixture = StateCoreFixture::new(vec![41; 4096])?;
    let context = fixture.context_mut()?;
    let (_, joiner) = owner_and_joiner(context)?;
    let join = key_work(context, joiner, JOIN)?;
    let disconnected = context.domain().plan_session_disconnected(joiner.user_id)?;
    apply_live_plan(context, disconnected)?;
    assert!(is_refused(finished(join, context), DomainError::NotFound));
    Ok(())
}

#[tokio::test]
async fn a_channel_can_be_closed_or_opened_while_a_key_is_compared() -> TestResult {
    let mut fixture = StateCoreFixture::new(vec![41; 4096])?;
    let context = fixture.context_mut()?;
    let (owner, joiner) = owner_and_joiner(context)?;
    let join = key_work(context, joiner, JOIN)?;
    apply(decision(context, owner, "MODE #locked +i")?, context)?;
    let PlanDecision::Rejected(refusal) = accepted(finished(join, context))? else {
        return Err("nobody has invited them".into());
    };
    let reason = refusal.failures().first().map(|failure| failure.error());
    assert_eq!(reason, Some(DomainError::InviteOnly));

    let join = key_work(context, joiner, JOIN)?;
    apply(decision(context, owner, "INVITE Joiner #locked")?, context)?;
    carry_out(join, context)
}

fn is_refused(result: Result<PlanDecision, SessionCommandError>, expected: DomainError) -> bool {
    matches!(result, Err(SessionCommandError::Public(error)) if error == expected)
}
