//! A query of an edge's client takes its share of the limits on query snapshots.

#![forbid(unsafe_code)]

use agenc_relay_client_wire::{CapabilityState, FramedLine, ParsedMessage, parse_message};
use agenc_relay_domain::{CanonicalCommand, PlanDecision};
use agenc_relay_testkit::DomainTestIdentity;

use super::*;
use crate::runtime_config::RuntimeConfigHandle;
use crate::test_support::{self, StateCoreFixture, TestResult};

#[path = "query_lifetime.rs"]
mod lifetime;
pub(in crate::federation::coordinator) use lifetime::fixture as names_query_fixture;

const RELAY: &str = "edge.example";

/// A query as a user of an edge asked it.
pub(in crate::federation::coordinator) struct Question {
    request: ParsedMessage,
    capabilities: CapabilityState,
    identity: QueryIdentity,
    plan: QueryPlan,
}

impl Question {
    pub(super) fn new(
        context: &StateCoreContext,
        user: DomainTestIdentity,
        line: &str,
        command: &dyn Fn() -> Result<CanonicalCommand, DomainError>,
    ) -> TestResult<Self> {
        let PlanDecision::Query(plan) = test_support::plan_live(context, user, command)? else {
            return Err("not planned as a query".into());
        };
        let account = context
            .domain()
            .session(user.user_id)
            .and_then(agenc_relay_domain::SessionState::account_id)
            .and_then(|account| context.domain().account(account))
            .map(|account| (account.account_id(), account.session_generation()));
        Ok(Self {
            request: parse_message(FramedLine::new(line)?)?.ok_or("no command")?,
            capabilities: test_support::negotiated_capabilities(&["standard-replies"])?,
            identity: QueryIdentity {
                session_id: user.session_id,
                user_id: user.user_id,
                account,
                command: line.as_bytes().to_vec(),
            },
            plan,
        })
    }

    pub(super) const fn user(&self) -> UserId {
        self.identity.user_id
    }

    pub(in crate::federation::coordinator) fn first_page(
        &self,
        queries: &mut Queries,
        context: &mut StateCoreContext,
    ) -> Result<Page, DomainError> {
        let asker = Asker {
            user: self.user(),
            relay: RELAY,
            capabilities: &self.capabilities,
            request: &self.request,
        };
        queries.first_page(context, &self.identity, asker, &self.plan)
    }

    pub(super) fn next_page(
        &self,
        queries: &mut Queries,
        context: &mut StateCoreContext,
        cursor: [u8; 32],
    ) -> TestResult<Page> {
        queries
            .next_page(context, &self.identity, RELAY, cursor)
            .map_err(|error| format!("the next page: {error:?}").into())
    }
}

pub(super) fn queries() -> Queries {
    let scope = CursorScope {
        coordinator: ServerId::from_bytes([2; 16]),
        network_id: NetworkId::from_bytes([3; 32]),
    };
    Queries::new(scope, [4; 32], [5; 16])
}

#[test]
fn a_long_answer_waits_for_room_among_the_snapshots_of_its_session() -> TestResult {
    let (mut fixture, question) = names_query_fixture()?;
    let context = fixture.context_mut()?;
    let mut held = Vec::new();
    for _ in 0..4 {
        held.push(
            context
                .query_reservations(question.user())
                .reserve_snapshot(1, 0)?,
        );
    }
    assert_eq!(context.sessions().queue_snapshot().query_snapshots(), 4);
    let mut queries = queries();
    assert!(matches!(
        question.first_page(&mut queries, context),
        Err(DomainError::ServerBusy)
    ));
    drop(held);
    assert!(question.first_page(&mut queries, context).is_ok());
    Ok(())
}

/// An answer that is sent at once keeps nothing, so it needs no snapshot.
#[test]
fn a_short_answer_needs_no_snapshot() -> TestResult {
    let mut fixture = StateCoreFixture::new(vec![7; 128])?;
    let context = fixture.context_mut()?;
    let user = test_support::seed_session(context, 1, "Reader", None)?;
    let question = Question::new(
        context,
        user,
        "LIST",
        &|| CanonicalCommand::list(Vec::new()),
    )?;
    let _held = (0..4)
        .map(|_| {
            context
                .query_reservations(user.user_id)
                .reserve_snapshot(1, 0)
        })
        .collect::<Result<Vec<_>, _>>()?;
    let page = question.first_page(&mut queries(), context)?;
    assert!(matches!(page.arm, ResultArm::Answered));
    assert!(page.receipt.is_none());
    assert_eq!(context.sessions().queue_snapshot().query_snapshots(), 4);
    Ok(())
}
