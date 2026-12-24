//! The coordinator takes one request at a time; the others wait for their
//! turn, and every one of them is answered on the link that carried it.

use agenc_relay_domain::federation::ModeDirection;
use agenc_relay_types::{ChannelInstanceId, FederationOpcode};

use super::*;
use crate::federation::codec::operations::ModeChangeArg;

const KEY_MODE: u16 = 4;

/// One edge with a user who operates a channel.
struct Operator {
    edge: Edge,
    origin: Origin,
    session: SessionId,
    channel: ChannelInstanceId,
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
        let (session, _, revision) =
            open_session(&mut edge, &mut origin, &nickname, &mut Vec::new()).await?;
        let channel = join_channel(&mut edge, &mut origin, session, revision, channel).await?;
        Ok(Self {
            edge,
            origin,
            session,
            channel,
        })
    }

    async fn ask(&mut self, operation: &FederatedOperation) -> TestResult<Vec<u8>> {
        let bytes = request(&mut self.edge, &mut self.origin, operation).await?;
        self.origin.sequence += 1;
        Ok(bytes)
    }

    /// Sets a key, which the coordinator has to derive first.
    async fn set_key(&mut self) -> TestResult {
        let expected_channel_revision = *self
            .edge
            .channel_revisions
            .get(&self.channel)
            .ok_or("channel revision")?;
        self.ask(&FederatedOperation::ChannelMode {
            session_id: self.session,
            channel_id: self.channel,
            expected_channel_revision,
            changes: vec![ModeChangeArg {
                direction: ModeDirection::Add,
                mode_code: KEY_MODE,
                argument: zeroize::Zeroizing::new(b"secretkey".to_vec()),
            }],
        })
        .await?;
        Ok(())
    }

    /// Asks for a nickname at a revision that the session never had, which
    /// the coordinator refuses.
    async fn ask_too_late(&mut self) -> TestResult<Vec<u8>> {
        self.ask(&FederatedOperation::NickChange {
            session_id: self.session,
            expected_session_revision: u64::from(u32::MAX),
            nickname: "late".to_owned(),
        })
        .await
    }

    async fn answer(&mut self) -> TestResult<Answer> {
        answer(&mut self.edge, &mut Vec::new()).await
    }
}

/// The last step of a login that never began.
fn end_of_no_login(seed: u8) -> TestResult<FederatedOperation> {
    let envelope = crate::test_support::sealed_authentication_finish(
        NETWORK,
        RecoveryEpoch::from_bytes([34; 16]),
        seed,
    )?;
    let mut budget = DecodeBudget::new(8_192, 64);
    Ok(FederatedOperation::AccountService {
        opcode: FederationOpcode::OpaqueAuthFinish,
        session_id: None,
        envelope: SchemaObject::decode_exact("AccountServiceEnvelope", &envelope, &mut budget)?,
    })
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
            user.ask_too_late().await?;
        }
        let first = user.answer().await?;
        assert_eq!(first.header.result_kind, FederationResultKind::Committed);
        for _ in 0..60 {
            let late = user.answer().await?;
            assert!(matches!(late.arm, ResultArm::Failed { code, .. } if code == "STALE_STATE"));
        }
        Ok(())
    })
    .await
}

#[tokio::test]
async fn every_result_that_is_asked_for_again_is_sent_again() -> TestResult {
    run_coordinator(&edges(&[42]), |inbox| async move {
        let mut user = Operator::on(&inbox, 42, "#lost").await?;
        let mut answered = Vec::new();
        for _ in 0..12 {
            let bytes = user.ask_too_late().await?;
            answered.push((bytes, user.answer().await?.bytes));
        }
        for (bytes, _) in &answered {
            let header = RequestHeader::from_object(&SchemaObject::decode_exact(
                "FederationRequest",
                bytes,
                &mut DecodeBudget::new(1 << 20, 4_096),
            )?)?;
            send_request(&mut user.edge, &header, bytes).await?;
        }
        for (_, result) in &answered {
            assert_eq!(&user.answer().await?.bytes, result);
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
            let kind = user.answer().await?.header.result_kind;
            assert_eq!(kind, FederationResultKind::Committed);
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
        other.ask_too_late().await?;
        let kind = one.answer().await?.header.result_kind;
        assert_eq!(kind, FederationResultKind::Committed);
        let kind = other.answer().await?.header.result_kind;
        assert_eq!(kind, FederationResultKind::Failed);
        Ok(())
    })
    .await
}

#[tokio::test]
async fn account_requests_that_waited_for_a_key_take_turns() -> TestResult {
    run_coordinator(&edges(&[47]), |inbox| async move {
        let mut user = Operator::on(&inbox, 47, "#keyed").await?;
        let mut visitors = [Origin::new(101), Origin::new(102)];
        for visitor in &mut visitors {
            declare(&mut user.edge, visitor, false).await?;
        }
        user.set_key().await?;
        for (seed, visitor) in (171..).zip(&mut visitors) {
            request(&mut user.edge, visitor, &end_of_no_login(seed)?).await?;
        }
        let kind = user.answer().await?.header.result_kind;
        assert_eq!(kind, FederationResultKind::Committed);
        for _ in &visitors {
            let kind = user.answer().await?.header.result_kind;
            assert_eq!(kind, FederationResultKind::Failed);
        }
        Ok(())
    })
    .await
}
