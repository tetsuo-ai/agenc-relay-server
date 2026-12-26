//! One day after a connection has ended, nothing of it is left: no rows, whatever its client asked
//! for, and nothing in memory.
#![forbid(unsafe_code)]

use super::declared_together::{linked, many, send_declaration};
use super::stepped_relay::SteppedRelay;
use super::*;
use crate::accounts::{AcceptedLogin, LoginReply};

pub(super) const DAY: u64 = 86_400;

/// How much the coordinator holds about connections.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Held {
    origin_rows: (usize, usize),
    pub(super) result_rows: (usize, usize),
    session_rows: (usize, usize),
    pub(super) all_rows: usize,
    origins: usize,
    declarations: usize,
    pub(super) results: usize,
    has_logins: bool,
    ended: usize,
    pub(super) pages: usize,
    sessions: usize,
}

pub(super) fn held(relay: &mut SteppedRelay, connections: &[Origin]) -> TestResult<Held> {
    let origin_rows = relay.rows(TableId::FederationOrigin, 48)?;
    let result_rows = relay.rows(TableId::RequestResult, ReplayKey::BYTES)?;
    let session_rows = relay.rows(TableId::Session, 16)?;
    let index = relay.core.context_mut()?.index();
    let all_rows = index.len() - index.rows_of(TableId::EdgeOutbox);
    let coordinator = &relay.coordinator;
    let logged_in = |origin: &Origin| {
        let mut keys = coordinator.held_origins.keys();
        keys.any(|key| key.origin_id == origin.id && coordinator.logins.of(key).is_some())
    };
    let has_logins = connections.iter().any(logged_in);
    let origins = coordinator.peers.iter().filter_map(|(peer, state)| {
        let origins = &coordinator.origins;
        Some(origins.origins_of(*peer, state.incarnation?).count())
    });
    let hosted = relay.core.context_mut()?.domain();
    let hosted = hosted.retained_peer_sessions(ServerId::from_bytes([56; 16]));
    Ok(Held {
        origin_rows,
        result_rows,
        session_rows,
        all_rows,
        origins: origins.sum(),
        declarations: coordinator.held_origins.len(),
        results: coordinator.retained.len(),
        has_logins,
        ended: coordinator.retention.len(),
        pages: coordinator.history.available.len(),
        sessions: hosted.count(),
    })
}

/// Lets a client log in, take a name, join a channel, write to it and read its history.
pub(super) async fn visit(
    relay: &mut SteppedRelay,
    edge: &mut Edge,
    seed: u8,
) -> TestResult<Origin> {
    let mut origin = Origin::new(seed);
    relay.serve(declare(edge, &mut origin, false)).await?;
    relay
        .serve(request(edge, &mut origin, &login_of_nobody()?))
        .await?;
    let question = relay.coordinator.take_questions().pop().ok_or("question")?;
    let login = AcceptedLogin {
        account_id: agenc_relay_testkit::account_id(seed),
        device: None,
        generation: agenc_relay_types::Generation::new(1),
    };
    let context = relay.core.context_mut()?;
    let reply = LoginReply::Accepted(login, vec![1, 2, 3]);
    relay.coordinator.login_answered(context, question.0, reply);
    relay
        .serve(async {
            answer(edge, &mut Vec::new()).await?;
            origin.sequence += 1;
            let nickname = format!("visitor-{seed}");
            let events = &mut Vec::new();
            let (session, ..) = open_session(edge, &mut origin, &nickname, events).await?;
            let name = format!("#room-{seed}");
            join_channel(edge, &mut origin, session, &name).await?;
            write(edge, &mut origin, session, &name).await?;
            Ok(origin)
        })
        .await
}

pub(super) async fn write(
    edge: &mut Edge,
    origin: &mut Origin,
    session: SessionId,
    channel: &str,
) -> TestResult {
    let line = format!("PRIVMSG {channel} :hello");
    ask(edge, origin, &said(session, &line)).await
}

pub(super) async fn ask(
    edge: &mut Edge,
    origin: &mut Origin,
    operation: &FederatedOperation,
) -> TestResult {
    request(edge, origin, operation).await?;
    let answered = answer(edge, &mut Vec::new()).await?;
    origin.sequence += 1;
    if let ResultArm::Failed(code) = answered.arm {
        return Err(format!("refused: {code:?}").into());
    }
    Ok(())
}

fn deletion(edge: &Edge, origin: &Origin) -> FederationFrame {
    FederationFrame::OriginDel {
        coordinator_server_id: COORDINATOR,
        server_incarnation: edge.incarnation,
        origin_id: origin.id,
        generation: origin.generation,
        next_operation_sequence: origin.sequence,
    }
}

/// Ends the connections.
async fn leave(relay: &mut SteppedRelay, edge: &mut Edge, visitors: &[Origin]) -> TestResult {
    let ended = async {
        for origin in visitors {
            edge.frame(deletion(edge, origin)).await?;
        }
        let mut waiting = visitors.len();
        while waiting > 0 {
            match edge.next_wire_frame().await? {
                FederationFrame::OriginAck { .. } => waiting -= 1,
                event => edge.buffered_events.push_back(event),
            }
        }
        Ok(())
    };
    relay.serve(ended).await
}

pub(super) async fn sweep(relay: &mut SteppedRelay) -> TestResult {
    let context = relay.core.context_mut()?;
    relay.coordinator.sweep(context);
    relay.settle().await
}

async fn started() -> TestResult<(SteppedRelay, Edge)> {
    let (mut relay, mut edge) = SteppedRelay::start()?;
    linked(&mut relay, &mut edge).await?;
    Ok((relay, edge))
}

#[tokio::test]
async fn nothing_is_left_of_a_connection_one_day_after_its_end() -> TestResult {
    let (mut relay, mut edge) = Box::pin(started()).await?;
    let start = held(&mut relay, &[])?;
    let mut sizes = Vec::new();
    for round in 0..3 {
        let mut visitors = Vec::new();
        for number in 0..8 {
            let seed = 60 + 8 * round + number;
            visitors.push(Box::pin(visit(&mut relay, &mut edge, seed)).await?);
        }
        let open = held(&mut relay, &visitors)?;
        assert!(open.has_logins);
        assert_eq!((open.origins, open.sessions, open.ended), (8, 8, 0));
        assert_eq!(open.origin_rows, (8, 8));
        assert_eq!(open.result_rows, (16, 16));
        assert_eq!(open.session_rows, (8, 8));

        leave(&mut relay, &mut edge, &visitors).await?;
        relay.step(DAY - 60).await?;
        sweep(&mut relay).await?;
        let ended = Held {
            has_logins: false,
            session_rows: start.session_rows,
            all_rows: start.all_rows + 24,
            sessions: 0,
            ended: 8,
            ..open
        };
        assert_eq!(held(&mut relay, &visitors)?, ended);

        relay.step(60).await?;
        sweep(&mut relay).await?;
        assert_eq!(held(&mut relay, &visitors)?, start);
        sizes.push(open);
    }
    assert_eq!(
        sizes[0], sizes[2],
        "no round leaves anything to the next one"
    );
    Ok(())
}

#[tokio::test]
async fn an_open_connection_keeps_its_rows() -> TestResult {
    let (mut relay, mut edge) = Box::pin(started()).await?;
    let open = Box::pin(visit(&mut relay, &mut edge, 60)).await?;
    let ended = Box::pin(visit(&mut relay, &mut edge, 61)).await?;
    leave(&mut relay, &mut edge, &[ended]).await?;
    relay.step(3 * DAY).await?;
    sweep(&mut relay).await?;
    let held = held(&mut relay, &[])?;
    assert_eq!((held.origins, held.declarations, held.ended), (1, 1, 0));
    assert_eq!((held.origin_rows, held.result_rows), ((1, 1), (2, 2)));
    assert_eq!(held.results, 2);
    // Its last request is still answered from its row.
    let mut open = Origin {
        sequence: open.sequence - 1,
        ..open
    };
    let (session, _) = open.session.ok_or("session")?;
    let replayed = relay.coordinator.counters().requests_replayed;
    relay
        .serve(write(&mut edge, &mut open, session, "#room-60"))
        .await?;
    assert_eq!(relay.coordinator.counters().requests_replayed, replayed + 1);
    Ok(())
}

#[tokio::test]
async fn the_day_after_the_end_goes_on_over_a_restart() -> TestResult {
    let (mut relay, mut edge) = Box::pin(started()).await?;
    let start = held(&mut relay, &[])?;
    let visitor = Box::pin(visit(&mut relay, &mut edge, 60)).await?;
    leave(&mut relay, &mut edge, std::slice::from_ref(&visitor)).await?;
    relay.step(DAY / 2).await?;
    let ended = held(&mut relay, &[])?;
    assert_eq!((ended.ended, ended.origins, ended.results), (1, 1, 2));

    relay.restart()?;
    relay.settle().await?;
    assert_eq!(held(&mut relay, &[])?, ended);
    relay.step(DAY / 2 - 60).await?;
    sweep(&mut relay).await?;
    assert_eq!(held(&mut relay, &[])?, ended);

    // The start itself catches up with what fell due while the relay was down.
    relay.step(60).await?;
    relay.restart()?;
    relay.settle().await?;
    assert_eq!(held(&mut relay, &[])?, start);
    Ok(())
}

/// Declares very many connections that ask for nothing and ends them again.
pub(super) async fn come_and_go(
    relay: &mut SteppedRelay,
    edge: &mut Edge,
    count: u16,
) -> TestResult {
    for mut origin in many(count) {
        send_declaration(edge, &mut origin).await?;
        edge.frame(deletion(edge, &origin)).await?;
    }
    relay.settle().await
}

#[tokio::test]
async fn a_sweep_deletes_many_rows_with_each_batch_but_not_all_at_once() -> TestResult {
    let (mut relay, mut edge) = Box::pin(started()).await?;
    let start = held(&mut relay, &[])?;
    let visitor = Box::pin(visit(&mut relay, &mut edge, 60)).await?;
    come_and_go(&mut relay, &mut edge, 255).await?;
    // The visitor goes last. One of its two results has room in the first batch.
    relay.step(60).await?;
    leave(&mut relay, &mut edge, &[visitor]).await?;
    let ended = held(&mut relay, &[])?;
    assert_eq!((ended.ended, ended.result_rows), (256, (2, 2)));
    relay.step(DAY).await?;
    let before = relay.batches;
    sweep(&mut relay).await?;
    assert_eq!(held(&mut relay, &[])?, start);
    assert_eq!(relay.batches - before, 2);
    Ok(())
}

#[tokio::test]
async fn the_day_begins_when_the_clock_can_be_trusted_again() -> TestResult {
    let (mut relay, mut edge) = Box::pin(started()).await?;
    let start = held(&mut relay, &[])?;
    let context = relay.core.context_mut()?;
    let now = context.utc_now()?.get();
    context.set_untrusted_wall_for_test(Some(now + 10 * DAY));
    come_and_go(&mut relay, &mut edge, 3).await?;
    sweep(&mut relay).await?;
    assert_eq!(held(&mut relay, &[])?.origins, 3);

    // The start trusts the clock that it finds.
    relay.restart()?;
    relay.settle().await?;
    relay.step(DAY - 60).await?;
    sweep(&mut relay).await?;
    assert_eq!(held(&mut relay, &[])?.origins, 3);
    relay.step(60).await?;
    sweep(&mut relay).await?;
    assert_eq!(held(&mut relay, &[])?, start);
    Ok(())
}

#[tokio::test]
async fn the_pages_of_the_history_go_with_their_connection() -> TestResult {
    let (mut relay, mut edge) = Box::pin(started()).await?;
    super::history_tests::seed_history(relay.core.context_mut()?)?;
    let start = held(&mut relay, &[])?;
    let mut reader = Origin::new(60);
    relay
        .serve(async {
            declare(&mut edge, &mut reader, false).await?;
            let events = &mut Vec::new();
            let (session, ..) = open_session(&mut edge, &mut reader, "reader", events).await?;
            join_channel(&mut edge, &mut reader, session, "#history").await?;
            write(&mut edge, &mut reader, session, "#history").await?;
            let query = super::history_tests::latest(session, 1, None);
            ask(&mut edge, &mut reader, &query).await
        })
        .await?;
    assert_eq!(held(&mut relay, &[])?.pages, 1);
    leave(&mut relay, &mut edge, &[reader]).await?;
    assert_eq!(held(&mut relay, &[])?.pages, 1);
    relay.step(DAY).await?;
    sweep(&mut relay).await?;
    let end = held(&mut relay, &[])?;
    // The channel and what was written to it are still there.
    let start = Held {
        all_rows: end.all_rows,
        ..start
    };
    assert_eq!(end, start);
    Ok(())
}
