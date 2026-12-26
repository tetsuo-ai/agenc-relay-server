//! When the relay fails at the command of an edge's client, the edge learns that, and the link goes
//! on. It serves other clients too.

#![forbid(unsafe_code)]

use agenc_relay_domain::{CanonicalCommand, MutationPlan};

use super::abandoned_answers::{crowd, first_names, other_names};
use super::declared_together::linked;
use super::history_tests::complete;
use super::stepped_relay::SteppedRelay;
use super::*;
use crate::RuntimeError;
use crate::channels::{Metered, RemoteChange, RemoteCommand, RemoteDecision};
use crate::state_core::fanout::FanoutRequest;
use crate::state_core::session::BoundSession;

const PEER: ServerId = ServerId::from_bytes([50; 16]);

const FAILURE: PublicErrorCode = PublicErrorCode::UNAVAILABLE;

/// Hands a request to `run` and checks that its answer says that the relay has failed.
async fn assert_failure(
    run: impl FnOnce(
        &mut FederationCoordinator,
        &mut StateCoreContext,
        LinkId,
        request::FreshRequest,
    ) -> TestResult<Result<(), Violation>>,
) -> TestResult {
    let edge = peer_identity(PEER, "edge.example");
    let mut fixture = StateCoreFixture::with_federation_coordinator(varied_entropy(), vec![edge])?;
    let mut coordinator = standalone_coordinator(PEER);
    let context = fixture.context_mut()?;
    let opcode = agenc_relay_types::FederationOpcode::Command;
    let (fresh, mut edge) = fresh_request(&mut coordinator, context, opcode)?;
    let outcome = run(&mut coordinator, context, edge.link, fresh)?;
    outcome.map_err(|violation| format!("the link ends: {violation:?}"))?;
    fixture.commit_staged_batch().await?;
    coordinator.batch_applied(fixture.context_mut()?);
    let answer = answer(&mut edge, &mut Vec::new()).await?;
    assert!(matches!(answer.arm, ResultArm::Failed(FAILURE)));
    Ok(())
}

/// A command that came to this decision.
async fn assert_failed_command(
    decide: impl FnOnce(&mut StateCoreContext) -> TestResult<Result<RemoteDecision, RuntimeError>>,
) -> TestResult {
    assert_failure(|coordinator, context, link, fresh| {
        let bound = BoundSession {
            session_id: SessionId::from_bytes([70; 16]),
            user_id: UserId::from_bytes([71; 16]),
        };
        let command = RemoteCommand::read(bound, "TOPIC #room", "", RELAY.into(), Metered::No)?;
        let decision = decide(context)?;
        Ok(command::finish(
            coordinator,
            context,
            link,
            PEER,
            fresh,
            &command,
            decision,
        ))
    })
    .await
}

/// A change that does not fit the state any more, as another one came first.
fn outdated(context: &mut StateCoreContext) -> TestResult<MutationPlan> {
    let plan = context.domain().plan_account_service_checkpoint()?;
    let other = context.domain().plan_account_service_checkpoint()?;
    crate::test_support::apply_live_plan(context, other)?;
    Ok(plan)
}

#[tokio::test]
async fn an_edge_learns_that_a_command_could_not_be_decided() -> TestResult {
    assert_failed_command(|_| Ok(Err(RuntimeError::MemoryExhausted))).await
}

#[tokio::test]
async fn an_edge_learns_that_a_change_could_not_be_shown() -> TestResult {
    assert_failed_command(|context| {
        let plan = outdated(context)?;
        let command = CanonicalCommand::part_all();
        let change = RemoteChange { plan, command };
        Ok(Ok(RemoteDecision::Change(Box::new(change))))
    })
    .await
}

#[tokio::test]
async fn an_edge_learns_that_a_change_could_not_be_staged() -> TestResult {
    assert_failure(|coordinator, context, link, fresh| {
        let plan = outdated(context)?;
        let result = (ResultArm::Answered, Vec::new());
        let fanout = FanoutRequest::empty();
        Ok(request::stage(
            coordinator,
            context,
            link,
            PEER,
            fresh,
            result,
            plan,
            fanout,
        ))
    })
    .await
}

#[tokio::test]
async fn an_edge_learns_that_the_next_page_of_an_answer_has_failed() -> TestResult {
    let (mut relay, mut edge) = SteppedRelay::start()?;
    crowd(relay.core.context_mut()?)?;
    linked(&mut relay, &mut edge).await?;
    let mut origin = Origin::new(61);
    let played = async {
        declare(&mut edge, &mut origin, false).await?;
        let (session, ..) = open_session(&mut edge, &mut origin, "reader", &mut Vec::new()).await?;
        let cursor = first_names(&mut edge, &mut origin, session).await?;
        Ok((session, cursor))
    };
    let (session, cursor) = relay.serve(played).await?;
    relay.coordinator.queries.break_answers();
    let played = async {
        let others = other_names(session, cursor);
        let answer = complete(&mut edge, &mut origin, &others).await?;
        assert!(matches!(answer.arm, ResultArm::Failed(FAILURE)));
        first_names(&mut edge, &mut origin, session).await
    };
    relay.serve(played).await?;
    Ok(())
}
