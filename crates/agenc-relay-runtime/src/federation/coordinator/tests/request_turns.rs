//! The coordinator takes one request at a time; the others wait for their
//! turn, and every one of them is answered on the link that carried it.

use super::history_tests::send_again;
use super::join_results::asked_again;
use super::stepped_relay::SteppedRelay;
use super::*;

/// One edge with a user who operates a channel.
struct Operator {
    edge: Edge,
    origin: Origin,
    session: SessionId,
    channel: String,
}

impl Operator {
    async fn on(
        inbox: &mpsc::Sender<FederationInbound>,
        seed: u8,
        channel: &str,
    ) -> TestResult<Self> {
        let mut edge = Edge::new(inbox.clone(), seed);
        let mut origin = Origin::new(seed + 20);
        edge.establish().await?;
        synchronize_ok(&mut edge, &mut [&mut origin]).await?;
        let nickname = format!("user{seed}");
        let (session, _) = open_session(&mut edge, &mut origin, &nickname, &mut Vec::new()).await?;
        join_channel(&mut edge, &mut origin, session, channel).await?;
        Ok(Self {
            edge,
            origin,
            session,
            channel: channel.to_owned(),
        })
    }

    async fn ask(&mut self, operation: &FederatedOperation) -> TestResult<Vec<u8>> {
        let bytes = request(&mut self.edge, &mut self.origin, operation).await?;
        self.origin.sequence += 1;
        Ok(bytes)
    }

    /// Sets a key, which the coordinator has to derive first.
    async fn set_key(&mut self) -> TestResult {
        let line = format!("MODE {} +k secretkey", self.channel);
        self.ask(&said(self.session, &line)).await?;
        Ok(())
    }

    /// Asks for something that the coordinator refuses.
    async fn ask_in_vain(&mut self) -> TestResult<Vec<u8>> {
        self.ask(&said(self.session, "PART #nowhere")).await
    }

    async fn answer(&mut self) -> TestResult<Answer> {
        answer(&mut self.edge, &mut Vec::new()).await
    }
}

fn edges(seeds: &[u8]) -> Vec<PeerIdentity> {
    seeds
        .iter()
        .map(|seed| {
            peer_identity(
                ServerId::from_bytes([*seed; 16]),
                &format!("edge-{seed}.example"),
            )
        })
        .collect()
}

#[tokio::test]
async fn a_crowd_of_requests_waits_while_a_key_is_derived() -> TestResult {
    run_coordinator(&edges(&[41]), |inbox| async move {
        let mut user = Operator::on(&inbox, 41, "#keyed").await?;
        user.set_key().await?;
        for _ in 0..60 {
            user.ask_in_vain().await?;
        }
        let first = user.answer().await?;
        assert!(first.says("MODE"), "{:?}", first.lines);
        for _ in 0..60 {
            let refused = user.answer().await?;
            assert!(refused.says("403"), "{:?}", refused.lines);
        }
        Ok(())
    })
    .await
}

#[tokio::test]
async fn a_request_waits_until_its_link_has_room_for_the_answer() -> TestResult {
    let (mut relay, mut edge) = SteppedRelay::start()?;
    let mut guest = Origin::new(61);
    let synchronized = async {
        edge.establish().await?;
        synchronize_ok(&mut edge, &mut [&mut guest]).await
    };
    relay.serve(synchronized).await?;
    while edge.handle.has_room() {
        let line = FederationFrame::ResumeSnapshot {
            edge_server_id: edge.server_id,
        };
        assert_eq!(edge.handle.send(COORDINATOR_NAME, &line), Ok(()));
    }
    let batches = relay.batches;
    request(&mut edge, &mut guest, &session_open("guest")).await?;
    relay.settle().await?;
    assert_eq!(relay.batches, batches);
    assert_eq!(relay.coordinator.links_without_room().len(), 1);

    while edge.handle.queued_bytes() > 0 {
        let _line = edge.queue.recv().await.ok_or("a line")?;
    }
    let context = relay.core.context_mut()?;
    relay.coordinator.continue_work(context);
    relay.settle().await?;
    let kind = answer(&mut edge, &mut Vec::new()).await?.header.result_kind;
    assert_eq!(kind, FederationResultKind::SessionRegistered);
    assert!(relay.coordinator.links_without_room().is_empty());
    Ok(())
}

/// While the coordinator reads the rows that an answer needs, the requests of all edges gather.
#[tokio::test]
async fn edges_take_turns_with_the_requests_that_have_gathered() -> TestResult {
    let (mut relay, [mut busy, mut other]) = SteppedRelay::with_edges([56, 57])?;
    let [mut one, mut two, mut three] = [61, 62, 63].map(Origin::new);
    let mut client = Origin::new(64);
    let asked = async {
        busy.establish().await?;
        synchronize_ok(&mut busy, &mut [&mut one, &mut two, &mut three]).await?;
        other.establish().await?;
        synchronize_ok(&mut other, &mut [&mut client]).await?;
        let asked = request(&mut busy, &mut one, &session_open("one")).await?;
        answer(&mut busy, &mut Vec::new()).await?;
        Ok(asked)
    };
    let asked = relay.serve(asked).await?;
    send_again(&mut busy, &asked).await?;
    for (origin, nickname) in [(&mut two, "two"), (&mut three, "three")] {
        request(&mut busy, origin, &session_open(nickname)).await?;
    }
    request(&mut other, &mut client, &session_open("client")).await?;
    relay.take_in()?;
    assert!(relay.coordinator.pending.is_none(), "it still reads");
    let read = relay.core.next_storage_read().await?;
    let context = relay.core.context_mut()?;
    relay.coordinator.storage_read_completed(context, read);
    let mut served = Vec::new();
    while let Some(PendingCommit::Request { peer, .. }) = &relay.coordinator.pending {
        served.push(if *peer == busy.server_id {
            "busy"
        } else {
            "other"
        });
        relay.store().await?;
    }
    assert_eq!(served, ["other", "busy", "busy"]);
    Ok(())
}

#[tokio::test]
async fn every_result_that_is_asked_for_again_is_sent_again() -> TestResult {
    run_coordinator(&edges(&[42]), |inbox| async move {
        let mut user = Operator::on(&inbox, 42, "#lost").await?;
        let mut answered = Vec::new();
        for _ in 0..12 {
            let bytes = user.ask_in_vain().await?;
            answered.push((bytes, user.answer().await?.bytes));
        }
        for (request, result) in &answered {
            assert_eq!(&asked_again(&mut user.edge, request).await?.bytes, result);
        }
        Ok(())
    })
    .await
}

#[tokio::test]
async fn two_edges_set_a_key_at_the_same_time() -> TestResult {
    run_coordinator(&edges(&[43, 44]), |inbox| async move {
        let mut one = Operator::on(&inbox, 43, "#one").await?;
        let mut other = Operator::on(&inbox, 44, "#other").await?;
        one.set_key().await?;
        other.set_key().await?;
        for user in [&mut one, &mut other] {
            let answer = user.answer().await?;
            assert!(answer.says("MODE"), "{:?}", answer.lines);
        }
        Ok(())
    })
    .await
}

#[tokio::test]
async fn a_derived_key_waits_for_the_batch_of_another_edge() -> TestResult {
    run_coordinator(&edges(&[45, 46]), |inbox| async move {
        let mut one = Operator::on(&inbox, 45, "#one").await?;
        let mut other = Operator::on(&inbox, 46, "#other").await?;
        one.set_key().await?;
        other.ask_in_vain().await?;
        let changed = one.answer().await?;
        assert!(changed.says("MODE"), "{:?}", changed.lines);
        let refused = other.answer().await?;
        assert!(refused.says("403"), "{:?}", refused.lines);
        Ok(())
    })
    .await
}

#[tokio::test]
async fn logins_that_waited_for_a_key_take_turns() -> TestResult {
    run_coordinator(&edges(&[47]), |inbox| async move {
        let mut user = Operator::on(&inbox, 47, "#keyed").await?;
        let mut visitors = [Origin::new(101), Origin::new(102)];
        for visitor in &mut visitors {
            declare(&mut user.edge, visitor, false).await?;
        }
        user.set_key().await?;
        for visitor in &mut visitors {
            request(&mut user.edge, visitor, &login_of_nobody()?).await?;
        }
        let changed = user.answer().await?;
        assert!(changed.says("MODE"), "{:?}", changed.lines);
        for _ in &visitors {
            let kind = user.answer().await?.header.result_kind;
            assert_eq!(kind, FederationResultKind::LoginAnswered);
        }
        Ok(())
    })
    .await
}
