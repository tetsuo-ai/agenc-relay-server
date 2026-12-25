//! Storage reads for so many at a time. A request whose rows have to be read waits until there is
//! room, and the link goes on.
#![forbid(unsafe_code)]

use agenc_relay_domain::{MessageCommand, MessageKind, MessageTarget, MessageText};
use agenc_relay_types::MessageId;

use super::*;
use crate::registration::RegistrationRouter;
use crate::state_core::CommandRouter;
use crate::state_core::fanout::FanoutRequest;
use crate::test_support::{command_executor, registration_config};

/// The server whose clients the fixture seeds.
const HOME: u8 = 240;

/// The coordinator's node. Its storage reads for others whenever a link brings something.
struct BusyNode {
    fixture: StateCoreFixture,
    router: RegistrationRouter,
    links: mpsc::Receiver<FederationInbound>,
}

impl BusyNode {
    async fn work(&mut self) -> TestResult {
        loop {
            tokio::select! {
                Some(message) = self.links.recv() => {
                    self.fixture.occupy_storage()?;
                    let context = self.fixture.context_mut()?;
                    self.router.federation_inbound(context, message);
                }
                read = self.fixture.next_storage_read() => {
                    let context = self.fixture.context_mut()?;
                    self.router.storage_read_completed(context, read?);
                }
            }
            if self.fixture.context_mut()?.is_storing() {
                self.fixture.commit_staged_batch().await?;
                let context = self.fixture.context_mut()?;
                self.router.batch_applied(context);
                self.router.batch_settled(context);
            }
        }
    }
}

/// Has somebody say something in `#history`.
async fn keep_a_message(fixture: &mut StateCoreFixture, speaker: DomainTestIdentity) -> TestResult {
    let context = fixture.context_mut()?;
    let channel = ChannelNameValue::parse("#history")?;
    let target = vec![MessageTarget::Channel(channel)];
    let text = Some(MessageText::parse("kept")?);
    let inputs = ExternalInputs {
        utc_now: Some(context.utc_milliseconds()?),
        message_ids: vec![MessageId::from_bytes([183; 16])],
        ..ExternalInputs::default()
    };
    let decision = agenc_relay_testkit::plan(
        context.domain(),
        speaker,
        CanonicalCommand::message(MessageCommand::new(MessageKind::Privmsg, target, text)?),
        Some(inputs),
    )?;
    let PlanDecision::Mutation(plan) = decision else {
        return Err("nothing was said".into());
    };
    let nobody = FanoutRequest::empty();
    let staged = context.stage_durable(plan, nobody, None);
    staged.map_err(|error| format!("{error:?}"))?;
    fixture.commit_staged_batch().await
}

#[tokio::test]
async fn a_request_is_answered_and_answered_again_while_storage_is_busy() -> TestResult {
    let mut fixture = StateCoreFixture::with_registration_router(varied_entropy())?;
    let reader = open_history(fixture.context_mut()?)?;
    keep_a_message(&mut fixture, reader).await?;
    let (inbox, links) = mpsc::channel(8);
    let (mut edge, mut origin) = (Edge::new(inbox, HOME), Origin::new(61));
    let mut coordinator = standalone_coordinator(edge.server_id);
    let key = declared(&mut coordinator, fixture.context_mut()?, &edge, &origin)?;
    super::origin::session_opened(&mut coordinator, key, reader.user_id);
    let config = registration_config(&fixture.identity, COORDINATOR_NAME);
    let router = RegistrationRouter::new(config, None, command_executor()?)?;
    let mut node = BusyNode {
        fixture,
        router: router.with_federation(coordinator),
        links,
    };
    let asks = async {
        let operation = latest(reader.session_id, 5, None);
        let bytes = request(&mut edge, &mut origin, &operation).await?;
        let first = answer(&mut edge, &mut Vec::new()).await?;
        let ResultArm::HistoryPage(page) = &first.arm else {
            return Err(format!("not a page: {:?}", first.header.result_kind).into());
        };
        assert_eq!(page.messages()?.len(), 1);
        let again = retry(&mut edge, &bytes).await?;
        assert_eq!(again.bytes, first.bytes);
        Ok(())
    };
    tokio::select! {
        asked = asks => asked,
        stopped = node.work() => stopped,
    }
}
