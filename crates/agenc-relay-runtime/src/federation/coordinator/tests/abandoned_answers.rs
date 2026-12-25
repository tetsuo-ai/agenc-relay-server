//! An edge asks for the pages of an answer one after the other. If its client waits no longer for
//! the rest, the coordinator does not keep it.

use super::history_tests::{complete, run_prepared};
use super::*;
use crate::test_support::seed_channels;

/// A channel with more people than one page can name.
pub(super) fn crowd(context: &mut StateCoreContext) -> TestResult {
    seed_channels(context, &["#crowd"], 600)
}

/// The names of the first people. The others follow with the cursor that is returned.
pub(super) async fn first_names(
    edge: &mut Edge,
    origin: &mut Origin,
    session: SessionId,
) -> TestResult<[u8; 32]> {
    let answer = complete(edge, origin, &said(session, "NAMES #crowd")).await?;
    match answer.arm {
        ResultArm::ReplyPage {
            next_cursor: Some(cursor),
            ..
        } => Ok(cursor),
        _ => Err(format!("not a first page: {:?}", answer.header.result_kind).into()),
    }
}

/// The question for the names of the others.
pub(super) fn other_names(session: SessionId, cursor: [u8; 32]) -> FederatedOperation {
    let mut question = said(session, "NAMES #crowd");
    if let FederatedOperation::Command(command) = &mut question {
        command.cursor = Some(cursor);
    }
    question
}

async fn kept_answers(admin: &AdminCorePort) -> TestResult<u64> {
    let counters = admin.snapshot().await;
    let counters = counters.map_err(|failure| format!("{failure:?}"))?;
    let names = StatsSelector::Queues.fields().iter();
    let mut figures = names.zip(counters.values(StatsSelector::Queues));
    let kept = figures.find(|(name, _)| **name == "query_snapshots");
    Ok(*kept.ok_or("no figure")?.1)
}

#[tokio::test]
async fn a_client_that_gives_up_its_answers_gets_each_new_one() -> TestResult {
    run_prepared(crowd, |inbox, admin| async move {
        let mut edge = Edge::new(inbox, 41);
        let mut origin = Origin::new(61);
        edge.establish().await?;
        synchronize_ok(&mut edge, &mut [&mut origin]).await?;
        let (session, _) = open_session(&mut edge, &mut origin, "reader", &mut Vec::new()).await?;
        let given_up = first_names(&mut edge, &mut origin, session).await?;
        for _ in 0..8 {
            first_names(&mut edge, &mut origin, session).await?;
            assert_eq!(kept_answers(&admin).await?, 1);
        }
        let rest = other_names(session, given_up);
        let rest = complete(&mut edge, &mut origin, &rest).await?;
        assert!(matches!(
            rest.arm,
            ResultArm::Failed(PublicErrorCode::QUERYEXPIRED)
        ));
        Ok(())
    })
    .await
}

#[tokio::test]
async fn a_client_that_leaves_takes_the_rest_of_its_answer_along() -> TestResult {
    run_prepared(crowd, |inbox, admin| async move {
        let mut edge = Edge::new(inbox, 41);
        let mut origin = Origin::new(61);
        edge.establish().await?;
        synchronize_ok(&mut edge, &mut [&mut origin]).await?;
        let (session_id, _) =
            open_session(&mut edge, &mut origin, "reader", &mut Vec::new()).await?;
        first_names(&mut edge, &mut origin, session_id).await?;
        assert_eq!(kept_answers(&admin).await?, 1);
        let quit = FederatedOperation::SessionClose {
            session_id,
            reason: "enough".to_owned(),
        };
        let closed = complete(&mut edge, &mut origin, &quit).await?;
        assert_eq!(closed.header.result_kind, FederationResultKind::Answered);
        assert_eq!(kept_answers(&admin).await?, 0);
        Ok(())
    })
    .await
}
