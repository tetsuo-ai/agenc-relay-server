//! What the clients of edges read of the history of a channel, page by page. A repeated request
//! gets the same page again.
#![forbid(unsafe_code)]
use super::*;
use crate::test_support::{apply_live_plan, seed_account, seed_session};
use agenc_relay_domain::{
    CanonicalCommand, ChannelCommand, ChannelTarget, ExternalInputs, HistoryPolicy, PlanDecision,
};
use agenc_relay_testkit::DomainTestIdentity;
use agenc_relay_types::ChannelName;

#[path = "history/busy_storage.rs"]
mod busy_storage;
#[path = "history/lost_pages.rs"]
mod lost_pages;
#[path = "history/refusals.rs"]
mod refusals;
#[path = "history/replay_concurrency.rs"]
mod replay_concurrency;

pub(super) fn seed_history(context: &mut StateCoreContext) -> TestResult {
    open_history(context).map(|_owner| ())
}

/// Opens `#history`, a channel that keeps its messages. The result is its owner.
fn open_history(context: &mut StateCoreContext) -> TestResult<DomainTestIdentity> {
    context.enable_history_for_test(true);
    let account = seed_account(context, 180, 1)?;
    let identity = seed_session(context, 181, "HistoryOwner", Some(account))?;
    let channel = agenc_relay_types::ChannelInstanceId::from_bytes([182; 16]);
    let commands = [
        CanonicalCommand::join(vec![ChannelTarget::new(
            ChannelName::parse("#history")?,
            false,
        )])?,
        CanonicalCommand::channel(ChannelCommand::Register(channel)),
        CanonicalCommand::channel(ChannelCommand::History(channel, HistoryPolicy::OneHour)),
    ];
    for (index, command) in commands.into_iter().enumerate() {
        let inputs = ExternalInputs {
            utc_now: Some(agenc_relay_types::UtcMillisecond::from_unix_milliseconds(
                1_000_000,
            )),
            monotonic_now: (index == 0).then_some(context.now()),
            channel_ids: vec![channel],
            ..ExternalInputs::default()
        };
        let decision = agenc_relay_testkit::plan(
            context.domain(),
            identity,
            command,
            (index == 0).then_some(inputs),
        )
        .map_err(|error| format!("seed {index}: {error:?}"))?;
        let PlanDecision::Mutation(plan) = decision else {
            return Err("seed mutation".into());
        };
        apply_live_plan(context, plan)?;
    }
    Ok(identity)
}

async fn run_history<Driver, Output>(
    driver: impl FnOnce(mpsc::Sender<FederationInbound>) -> Driver,
) -> TestResult<Output>
where
    Driver: Future<Output = TestResult<Output>>,
{
    run_prepared(seed_history, |inbox, _admin| driver(inbox)).await
}

/// Runs a coordinator with a state that is there already. The driver is its edge 41.
pub(super) async fn run_prepared<Driver, Output>(
    prepare: impl FnOnce(&mut StateCoreContext) -> TestResult,
    driver: impl FnOnce(mpsc::Sender<FederationInbound>, AdminCorePort) -> Driver,
) -> TestResult<Output>
where
    Driver: Future<Output = TestResult<Output>>,
{
    let peer = peer_identity(ServerId::from_bytes([41; 16]), "edge.example");
    let mut fixture = StateCoreFixture::with_federation_coordinator(varied_entropy(), vec![peer])?;
    prepare(fixture.context_mut()?)?;
    let admin = fixture.install_admin_port()?;
    let mut parts = fixture.take_run_parts()?;
    let (inbox, inbox_receiver) = mpsc::channel(8);
    let (federation, receiver) = mpsc::channel(64);
    parts.state.install_federation_inbox(receiver);
    let (_close, close_inbox) = connection_close_channel();
    let (lifecycle, lifecycle_receiver) = lifecycle_channel();
    let driven = async move {
        let result = driver(federation, admin).await;
        let _stopped = lifecycle.request(LifecyclePhase::Stop).await;
        drop(inbox);
        result
    };
    let run = Box::pin(parts.state.run(
        inbox_receiver,
        close_inbox,
        lifecycle_receiver,
        parts.storage,
        parts.storage_reads,
        parts.checkpoints,
        parts.crypto,
        CancellationToken::root(),
    ));
    let (exit, output) = tokio::join!(run, driven);
    assert!(matches!(exit, StateCoreExit::Stopped), "{exit:?}");
    output
}

pub(super) async fn complete(
    edge: &mut Edge,
    origin: &mut Origin,
    operation: &FederatedOperation,
) -> TestResult<Answer> {
    request(edge, origin, operation).await?;
    let result = answer(edge, &mut Vec::new()).await?;
    origin.sequence += 1;
    Ok(result)
}

/// Sends the same request again.
pub(super) async fn send_again(edge: &mut Edge, bytes: &[u8]) -> TestResult {
    let object =
        SchemaObject::decode_exact("FederationRequest", bytes, &mut DecodeBudget::new(2048, 64))?;
    send_request(edge, &RequestHeader::from_object(&object)?, bytes).await
}

async fn retry(edge: &mut Edge, bytes: &[u8]) -> TestResult<Answer> {
    send_again(edge, bytes).await?;
    let mut events = Vec::new();
    let result = answer(edge, &mut events).await?;
    assert!(events.is_empty(), "read-only replay emitted an event");
    Ok(result)
}

/// Asks for the latest messages of the channel, or for the next page of the answer.
pub(super) fn latest(
    session_id: SessionId,
    limit: u16,
    cursor: Option<[u8; 32]>,
) -> FederatedOperation {
    let mut operation = said(
        session_id,
        &format!("CHATHISTORY LATEST #history * {limit}"),
    );
    if let FederatedOperation::Command(command) = &mut operation {
        command.capabilities =
            "batch message-ids message-tags server-time draft/chathistory".to_owned();
        command.cursor = cursor;
    }
    operation
}

async fn speak(edge: &mut Edge, origin: &mut Origin, session: SessionId, text: &str) -> TestResult {
    let line = format!("PRIVMSG #history :{text}");
    let spoke = complete(edge, origin, &said(session, &line)).await?;
    assert!(spoke.is_silent(), "{:?}", spoke.lines);
    Ok(())
}

#[tokio::test]
async fn a_history_stays_as_it_was_selected_and_ends_with_the_rights_of_its_reader() -> TestResult {
    run_history(|inbox| async move {
        let mut edge = Edge::new(inbox, 41);
        let mut origin = Origin::new(61);
        edge.establish().await?;
        synchronize_ok(&mut edge, &mut [&mut origin]).await?;
        let (session, _) = open_session(&mut edge, &mut origin, "reader", &mut Vec::new()).await?;
        join_channel(&mut edge, &mut origin, session, "#history").await?;
        for number in 0..10 {
            speak(
                &mut edge,
                &mut origin,
                session,
                &format!("original-{number}"),
            )
            .await?;
        }
        let query = latest(session, 100, None);
        let original_request = request(&mut edge, &mut origin, &query).await?;
        let mut events = Vec::new();
        let first = answer(&mut edge, &mut events).await?;
        origin.sequence += 1;
        assert!(events.is_empty());
        let ResultArm::HistoryPage(first_page) = &first.arm else {
            return Err(format!("not history page: {:?}", first.header.result_kind).into());
        };
        assert_eq!(first_page.messages()?.len(), 7);
        let cursor = first_page.next_cursor()?.ok_or("next cursor")?;
        let next = latest(session, 100, Some(cursor));
        let second = complete(&mut edge, &mut origin, &next).await?;
        let ResultArm::HistoryPage(second_page) = &second.arm else {
            return Err("second page".into());
        };
        assert_eq!(second_page.messages()?.len(), 3);
        assert!(second_page.next_cursor()?.is_none());
        let stale = complete(&mut edge, &mut origin, &next).await?;
        assert!(matches!(
            stale.arm,
            ResultArm::Failed(PublicErrorCode::QUERYEXPIRED)
        ));
        assert_eq!(
            retry(&mut edge, &original_request).await?.bytes,
            first.bytes
        );
        let part = said(session, "PART #history :done");
        let parted = complete(&mut edge, &mut origin, &part).await?;
        assert!(parted.says("PART"), "{:?}", parted.lines);
        let expired = retry(&mut edge, &original_request).await?;
        let ResultArm::HistoryExpired {
            original_result_object_id,
        } = expired.arm
        else {
            return Err("expected terminal expiry".into());
        };
        assert_eq!(
            original_result_object_id,
            *federation_object_id(&first.bytes).as_bytes()
        );
        join_channel(&mut edge, &mut origin, session, "#history").await?;
        assert_eq!(
            retry(&mut edge, &original_request).await?.bytes,
            expired.bytes
        );
        Ok(())
    })
    .await
}
