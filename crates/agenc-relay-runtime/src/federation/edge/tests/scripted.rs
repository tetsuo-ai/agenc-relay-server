#![forbid(unsafe_code)]

//! A client of an edge whose coordinator is played by the test.

use super::*;

pub(super) const LABELS: &str = "message-tags batch labeled-response echo-message standard-replies";

/// Quinn, who is a member of `#Edge`.
pub(super) struct Quinn {
    pub(super) client: Client,
    user_id: UserId,
    channel_id: ChannelInstanceId,
    channel_revision: u64,
}

impl Quinn {
    /// Connects, registers and joins the channel.
    pub(super) async fn enter(
        hub: &mut Hub,
        inbox: mpsc::Sender<StateCoreMessage>,
    ) -> TestResult<Self> {
        let mut client = Client::open(inbox, 1).await?;
        hub.ack_origin().await?;
        client.line("NICK quinn").await?;
        client.line("USER quinn 0 * :Quinn Real").await?;
        let (header, _, bytes) = hub.next_request().await?;
        let (_, user_id) = hub.open_session((&header, &bytes), "quinn", None).await?;
        client.wait_for(" 001 quinn ").await?;
        hub.ack_origin().await?;
        client.line("JOIN #Edge").await?;
        let (header, _, bytes) = hub.next_request().await?;
        for event in joined(hub, user_id)? {
            hub.event(&event).await?;
        }
        let topic = numeric(331, &["#Edge"], "No topic is set")?;
        hub.answer((&header, &bytes), vec![topic]).await?;
        let (header, _, bytes) = hub.next_request().await?;
        let names = numeric(366, &["#Edge"], "End of NAMES list")?;
        hub.result((&header, &bytes), &last_page(), vec![names])
            .await?;
        client.wait_for(" 366 quinn #Edge ").await?;
        Ok(Self {
            client,
            user_id,
            channel_id: ChannelInstanceId::from_bytes([63; 16]),
            channel_revision: hub.state_generation,
        })
    }

    pub(super) async fn ask_for(&mut self, capabilities: &str) -> TestResult {
        self.client
            .line(&format!("CAP REQ :{capabilities}"))
            .await?;
        self.client
            .wait_for(&format!(" ACK :{capabilities}"))
            .await?;
        Ok(())
    }

    /// Her message to the channel.
    pub(super) fn delivered(&self, text: &str) -> TestResult<ProjectedEvent> {
        Ok(ProjectedEvent::MessageDelivered(
            agenc_relay_domain::federation::DeliveredMessageRecord {
                message_id: agenc_relay_types::MessageId::from_bytes([64; 16]),
                kind: agenc_relay_domain::MessageKind::Privmsg,
                target: agenc_relay_domain::federation::DeliveryTarget::Channel(self.channel_id),
                sender: source(self.user_id, "quinn", 1)?,
                target_revision: Revision::new(self.channel_revision),
                received_unix_milliseconds: 1,
                tags: Vec::new(),
                body: text.to_owned(),
            },
        ))
    }

    /// Her departure from the channel.
    pub(super) fn parted(&self, state_generation: u64) -> TestResult<ProjectedEvent> {
        let revision = Revision::new(state_generation);
        Ok(ProjectedEvent::MemberParted {
            channel_id: self.channel_id,
            source: source(self.user_id, "quinn", 1)?,
            resulting_revision: revision,
            home_session_revision: Some(revision),
            reason: Some("Later".to_owned()),
        })
    }

    /// The lines she has heard that contain `text`.
    pub(super) fn heard(&self, text: &str) -> Vec<String> {
        let lines = self.client.sink.lines();
        lines
            .into_iter()
            .filter(|line| line.contains(text))
            .collect()
    }

    /// Waits until the edge has taken every line that she sent before.
    pub(super) async fn settle(&mut self, marker: &str) -> TestResult {
        self.client.line(&format!("PING :{marker}")).await?;
        self.client.wait_for(&format!(" :{marker}")).await?;
        Ok(())
    }
}

/// The delivery of one message and the result of its request.
pub(super) async fn commit_message(
    hub: &mut Hub,
    quinn: &Quinn,
    request: (&RequestHeader, &[u8]),
    text: &str,
) -> TestResult {
    hub.state_generation += 1;
    let message = quinn.delivered(text)?;
    hub.event(&message).await?;
    hub.answer(request, Vec::new()).await
}

pub(super) fn last_page() -> ResultArm {
    ResultArm::ReplyPage {
        snapshot_token: [3; 32],
        page_sequence: 0,
        next_cursor: None,
    }
}

/// Starts an edge that is in step with its coordinator, and lets quinn enter.
pub(super) async fn run_with_quinn<Driver>(driver: impl FnOnce(Hub, Quinn) -> Driver) -> TestResult
where
    Driver: Future<Output = TestResult>,
{
    run_edge(|federation, inbox| async move {
        let mut hub = Hub::new(federation);
        hub.establish().await?;
        hub.synchronize().await?;
        let quinn = Quinn::enter(&mut hub, inbox).await?;
        Box::pin(driver(hub, quinn)).await
    })
    .await
}

pub(super) async fn lose_link(hub: &Hub) -> TestResult {
    hub.send(LinkEvent::Closed).await
}

/// The commands of the lines of an answer.
pub(super) fn commands(answer: &[String]) -> Vec<&str> {
    answer
        .iter()
        .filter_map(|line| untagged_fields(line).get(1).copied())
        .collect()
}
