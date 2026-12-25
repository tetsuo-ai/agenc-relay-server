//! A committed plan that no longer applies ends the core, and a query snapshot exceeds neither its
//! reservation nor the limits that all queries share.
#![forbid(unsafe_code)]

use agenc_relay_client_wire::CapabilityState;
use agenc_relay_storage::CommitOutcome;

use super::support::{account_plan, first_receipt, observe};
use super::*;
use crate::bridge::StorageCompletionMessage;
use crate::runtime_config::RuntimeConfigHandle;
use crate::state_core::fanout::FanoutRequest;
use crate::state_core::{CommandObservation, CorruptionCause, StagedOrigin};
use crate::test_support::{bind_live_session, golden_snapshot, seed_session};

#[test]
fn a_committed_plan_that_went_stale_ends_the_core_and_errors_its_command() -> TestResult {
    let mut fixture = StateCoreFixture::with_registration_router(vec![7; 4096])?;
    let observed = observe(fixture.state_mut()?);
    let state = fixture.state_mut()?;
    let plan = account_plan(&state.context, 7)?;
    let intruder = account_plan(&state.context, 9)?;
    let origin = StagedOrigin::silent(ConnectionGeneration::new(1))
        .with_observation(Some(CommandObservation::command()));
    state
        .context
        .stage_durable(plan, FanoutRequest::empty(), Some(origin))
        .map_err(|refused| format!("{refused:?}"))?;
    assert!(matches!(state.context.submit_batch(), Ok(None)));
    let transaction_id = state
        .context
        .pending
        .as_ref()
        .and_then(|batch| batch.transaction_id())
        .ok_or("no transaction in flight")?;
    // The revision moves underneath the batch storage already holds.
    state.context.apply_plan(intruder)?;
    let exit = state.step_completion(StorageCompletionMessage {
        transaction_id,
        outcome: CommitOutcome::Committed(first_receipt(transaction_id)),
    });
    assert_eq!(
        exit,
        Some(StateCoreExit::Corrupt(CorruptionCause::ApplyFailed))
    );
    assert_eq!(observed.rate("client_commands_failed_60s")?, 1);
    Ok(())
}

#[test]
fn a_query_snapshot_larger_than_its_reservation_is_refused() -> TestResult {
    let mut fixture = StateCoreFixture::new(Vec::new())?;
    let context = fixture.context_mut()?;
    let identity = seed_session(context, 5, "quill", None)?;
    let _sink = bind_live_session(context, 1, identity, CapabilityState::default(), true)?;
    let generation = ConnectionGeneration::new(1);
    for (rows, backing) in [(5, 64), (4, 65)] {
        let prepared = context.prepare_query_snapshot(generation, 4, 64)?;
        assert!(matches!(
            prepared.finish(rows, backing),
            Err(crate::RuntimeError::LimitExceeded)
        ));
    }
    let charged = context.backing_budget_for_test().charged();
    let exact = context.prepare_query_snapshot(generation, 4, 64)?;
    assert!(exact.finish(4, 64).is_ok());
    assert_eq!(context.backing_budget_for_test().charged(), charged);
    assert!(matches!(
        context.prepare_query_snapshot(ConnectionGeneration::new(9), 4, 64),
        Err(crate::RuntimeError::InvalidValue)
    ));
    Ok(())
}

#[test]
fn the_queries_of_all_connections_share_their_limits() -> TestResult {
    let mut fixture = StateCoreFixture::new(Vec::new())?;
    let config = golden_snapshot("queries", None)?;
    let _reload = fixture.install_reload_port(RuntimeConfigHandle::new(config))?;
    let context = fixture.context_mut()?;
    let mut users = Vec::new();
    for number in 1..=11 {
        let identity = seed_session(context, number, &format!("asker{number}"), None)?;
        let generation = u64::from(number);
        bind_live_session(
            context,
            generation,
            identity,
            CapabilityState::default(),
            true,
        )?;
        users.push(identity.user_id);
    }
    // So many rows, and so many bytes, that this many queries fit.
    for (rows, bytes, fit) in [(10_000, 64, 10), (1, 10 * 1_048_576, 6)] {
        let ask =
            |number| context.prepare_query_snapshot(ConnectionGeneration::new(number), rows, bytes);
        let retain = || {
            let reservations = context.query_reservations(users[0]);
            reservations.reserve_snapshot(rows, u64::try_from(bytes).unwrap())
        };
        let too_much = Some(crate::RuntimeError::LimitExceeded);
        let mut answers = Vec::new();
        for number in 1..=fit {
            answers.push(ask(number)?.finish(rows, bytes)?);
        }
        assert_eq!(ask(fit + 1).err(), too_much);
        assert_eq!(retain().err(), too_much);
        answers.pop();
        let retained = retain()?;
        assert_eq!(ask(fit + 1).err(), too_much);
        assert_eq!(retain().err(), too_much);
        drop(retained);
        assert!(ask(fit + 1).is_ok(), "{fit}");
    }
    Ok(())
}
