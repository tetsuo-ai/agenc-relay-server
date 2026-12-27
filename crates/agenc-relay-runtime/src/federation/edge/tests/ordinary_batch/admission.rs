#![forbid(unsafe_code)]

//! Incoming events wait while storage is busy with something else.

use agenc_relay_domain::PresenceChange;

use super::*;
use crate::registration::RegistrationRouter;
use crate::state_core::CommandRouter as _;
use crate::state_core::fanout::FanoutRequest;
use crate::test_support::{command_executor, registration_config};

async fn wait_for_another_batch(is_checkpoint: bool) -> TestResult {
    let mut fixture = PrefixFixture::new()?;
    let initial_head = fixture.head()?;
    let context = fixture.core.context_mut()?;
    let plan = context.domain().plan_account_service_checkpoint()?;
    let revision = plan.resulting_revision().get();
    let write = fixture
        .edge
        .peer_row(None, revision)
        .map_err(|error| format!("peer: {error:?}"))?;
    let fanout = FanoutRequest::empty();
    if is_checkpoint {
        context
            .stage_edge_checkpoint(revision, fanout, vec![write])
            .map_err(|_| "the checkpoint is refused")?;
    } else {
        context
            .stage_durable_with_records(plan, fanout, None, vec![write])
            .map_err(|error| format!("the change is refused: {error:?}"))?;
    }
    assert!(context.is_storing());
    assert!(fixture.edge.commit.is_none());
    fixture.receive(0)?;
    fixture.take_up()?;
    assert!(fixture.edge.commit.is_none());
    assert!(fixture.edge.has_work());
    assert!(fixture.edge.cursor.is_none());
    assert_outputs(&fixture.sink, 0);
    assert_eq!(fixture.handle.queued_bytes(), 0);
    fixture.core.commit_staged_batch().await?;
    fixture.settle_edge()?;
    assert_eq!(fixture.head()?, initial_head + 1);
    fixture.take_up()?;
    assert!(matches!(
        fixture.edge.commit,
        Some(PendingCommit::Event { .. })
    ));
    assert!(!fixture.edge.has_work());
    assert!(fixture.edge.cursor.is_none());
    assert_outputs(&fixture.sink, 0);
    assert_eq!(fixture.handle.queued_bytes(), 0);
    fixture.core.commit_staged_batch().await?;
    fixture.settle_edge()?;
    assert_eq!(fixture.head()?, initial_head + 2);
    assert_eq!(fixture.edge.cursor.map(|cursor| cursor.0), Some(0));
    assert_next_ack(&mut fixture.queue, 0).await?;
    assert_outputs(&fixture.sink, 1);
    assert_eq!(fixture.edge.phase, Phase::Active);
    Ok(())
}

#[tokio::test]
async fn an_incoming_event_waits_for_another_change() -> TestResult {
    wait_for_another_batch(false).await
}

#[tokio::test]
async fn an_incoming_event_waits_for_another_checkpoint() -> TestResult {
    wait_for_another_batch(true).await
}

/// Others have their turn between two batches, however much an edge has to store.
#[tokio::test]
async fn a_batch_ends_with_the_event_that_makes_it_one_for_very_many_people() -> TestResult {
    let mut fixture = PrefixFixture::new()?;
    let watchers: Vec<UserId> = (0..1_024_u32)
        .map(|number| UserId::from_bytes((0x8000_u128 + u128::from(number)).to_be_bytes()))
        .collect();
    let sessions = watchers.iter().enumerate().map(|(number, user)| {
        let id = SessionId::from_bytes(*user.as_bytes());
        let session = session_record(id, *user, &format!("watcher{number}"), 1, 1)?;
        Ok(ProjectionRecord::Session(session))
    });
    let sessions = sessions.collect::<TestResult<Vec<_>>>()?;
    fixture.edge.replica.install(1, sessions)?;
    for sequence in 0..18 {
        let change = ProjectedEvent::PresenceChanged(PresenceChange {
            watchers: watchers.clone(),
            offline: Vec::new(),
            online: vec![Nickname::parse("somebody")?],
        });
        fixture.receive_event(sequence, sequence + 10, &change)?;
    }
    fixture.store().await?;
    assert_next_ack(&mut fixture.queue, 15).await?;
    assert!(fixture.edge.has_work());
    fixture.store().await?;
    assert_next_ack(&mut fixture.queue, 17).await?;
    assert!(!fixture.edge.has_work());
    Ok(())
}

/// There may be no room for what they bring as well, and that would end the link.
#[test]
fn an_edge_takes_no_further_messages_while_an_event_waits() -> TestResult {
    let mut fixture = PrefixFixture::new()?;
    let config = registration_config(&fixture.core.identity, EDGE_NAME);
    let mut router = RegistrationRouter::new(config, None, command_executor()?)?;
    fixture.receive(0)?;
    router = router.with_edge(fixture.edge);
    assert!(!router.takes_link_messages());
    router.continue_federation(fixture.core.context_mut()?);
    assert!(router.takes_link_messages());
    Ok(())
}
