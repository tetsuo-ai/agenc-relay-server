//! A change that is refused before the storage gets it leaves nothing behind.
#![forbid(unsafe_code)]

use agenc_relay_domain::federation::MutationContext;
use agenc_relay_domain::{
    CanonicalCommand, ChannelCommand, DomainError, HistoryPolicy, PlanDecision,
};

use super::support::{account_plan, change, join, observe, submit_audit};
use super::*;
use crate::budget::ALLOCATION_BOOKKEEPING_BYTES;
use crate::state_core::fanout::FanoutRequest;
use crate::state_core::{CommandObservation, StageAccepted, StageRefused, StagedOrigin};
use crate::test_support::{plan_live, seed_account, seed_session, varied_entropy};

fn observed_origin() -> StagedOrigin {
    StagedOrigin::silent(ConnectionGeneration::new(1))
        .with_observation(Some(CommandObservation::command()))
}

/// The revision moves when an administrative change is stored, and storage counts on it.
#[tokio::test]
async fn no_plan_gets_between_an_administrative_change_and_its_receipt() -> TestResult {
    let mut fixture = StateCoreFixture::new(varied_entropy())?;
    let observed = observe(fixture.state_mut()?);
    let mut parts = fixture.take_run_parts()?;
    let state = &mut parts.state;
    let (_, mut stored) = submit_audit(state)?;

    let context = &mut state.context;
    let durable = account_plan(context, 7)?;
    let refused = context.stage_durable(durable, FanoutRequest::empty(), Some(observed_origin()));
    assert!(matches!(refused, Err(StageRefused::Busy)));
    assert!(context.pending.is_none());
    assert_eq!(context.domain().revision().get(), 0);
    assert_eq!(observed.rate("client_commands_busy_60s")?, 1);

    let receipt = parts.storage.recv().await.ok_or("no receipt")?;
    assert_eq!(state.step_completion(receipt), None);
    assert_eq!(stored.try_recv()?, Ok(()));
    let context = &mut state.context;
    let durable = account_plan(context, 7)?;
    assert!(matches!(
        context.stage_durable(durable, FanoutRequest::empty(), None),
        Ok(StageAccepted::Staged)
    ));
    Ok(())
}

#[test]
fn a_shutdown_session_close_without_one_hidden_session_is_refused() -> TestResult {
    let mut fixture = StateCoreFixture::new(Vec::new())?;
    let context = fixture.context_mut()?;
    let plan = account_plan(context, 7)?;
    let refused = context.stage_shutdown_session_close(plan, FanoutRequest::empty());
    assert!(
        matches!(
            refused,
            Err(StageRefused::Domain(DomainError::InvariantViolation))
        ),
        "{:?}",
        refused.err()
    );
    assert!(!context.is_storing());
    Ok(())
}

#[test]
fn a_second_plan_is_refused_busy_and_its_command_is_observed_busy() -> TestResult {
    let mut fixture = StateCoreFixture::new(Vec::new())?;
    let observed = observe(fixture.state_mut()?);
    let context = fixture.context_mut()?;
    let first = account_plan(context, 7)?;
    let second = account_plan(context, 8)?;
    assert!(
        context
            .stage_durable(first, FanoutRequest::empty(), None)
            .is_ok()
    );
    let refused = context.stage_durable(second, FanoutRequest::empty(), Some(observed_origin()));
    assert!(
        matches!(refused, Err(StageRefused::Busy)),
        "{:?}",
        refused.err()
    );
    assert!(context.is_storing());
    assert_eq!(observed.rate("client_commands_busy_60s")?, 1);
    Ok(())
}

/// Who wants a change, and why, is told together with this change only.
#[test]
fn the_next_change_does_not_get_the_description_of_a_refused_one() -> TestResult {
    let mut fixture = StateCoreFixture::new(Vec::new())?;
    let context = fixture.context_mut()?;
    let account = seed_account(context, 9, 1)?;
    let owner = seed_session(context, 1, "Warden", Some(account))?;
    let channel = join(context, owner, "#Lobby")?;
    context.enable_history_for_test(true);
    let register = ChannelCommand::Register(channel);
    change(context, owner, &|| Ok(CanonicalCommand::channel(register)))?;
    let keep = ChannelCommand::History(channel, HistoryPolicy::SevenDays);
    let planned = plan_live(context, owner, &|| Ok(CanonicalCommand::channel(keep)))?;
    let PlanDecision::Mutation(plan) = planned else {
        return Err("the command changes nothing".into());
    };

    let free = context.backing_budget_for_test().available();
    let free = usize::try_from(free - ALLOCATION_BOOKKEEPING_BYTES)?;
    let _memory = context.reserve_output_backing(free)?;
    context.set_mutation_context(MutationContext {
        actor: Some(owner.user_id),
        ..MutationContext::default()
    });
    let refused = context.stage_durable(plan, FanoutRequest::empty(), None);
    assert!(
        matches!(refused, Err(StageRefused::Domain(DomainError::ServerBusy))),
        "{:?}",
        refused.err()
    );
    assert_eq!(context.next_mutation, MutationContext::default());
    Ok(())
}
