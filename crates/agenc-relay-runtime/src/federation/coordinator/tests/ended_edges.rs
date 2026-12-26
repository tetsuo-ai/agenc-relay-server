//! An edge that is back in time goes on. One that stays away for too long ends with its connections
//! and their sessions, many with each batch. When it comes back, it starts again.
#![forbid(unsafe_code)]

use agenc_relay_client_wire::CapabilityState;
use agenc_relay_domain::federation::OriginStatus;
use agenc_relay_domain::{CanonicalCommand, ChannelNameValue, ChannelTarget, PlanDecision};

use super::declared_together::{linked, many, send_declaration};
use super::history_tests::complete;
use super::old_generations::start_over;
use super::stepped_relay::SteppedRelay;
use super::*;
use crate::budget::{ALLOCATION_BOOKKEEPING_BYTES, MEMORY_QUANTUM_BYTES};
use crate::state_core::session::MAX_ENDED;
use crate::test_support::{apply_live_plan, bind_live_session, plan_live, seed_session};

pub(super) const HALF_THE_GRACE: u64 = ORIGIN_DISCONNECT_GRACE_SECONDS / 2;

fn phase(relay: &SteppedRelay, edge: &Edge) -> TestResult<PeerPhase> {
    let state = relay.coordinator.peers.get(&edge.server_id);
    Ok(state.ok_or("peer")?.phase)
}

pub(super) fn is_linked(relay: &SteppedRelay, edge: &Edge) -> TestResult<bool> {
    let state = relay.coordinator.peers.get(&edge.server_id);
    Ok(state.ok_or("peer")?.live.is_some())
}

/// An edge with some clients.
pub(super) async fn with_clients(count: u8) -> TestResult<(SteppedRelay, Edge, Vec<Origin>)> {
    let (mut relay, mut edge) = SteppedRelay::start()?;
    let mut origins: Vec<Origin> = (1..=count).map(Origin::new).collect();
    relay
        .serve(async {
            edge.establish().await?;
            synchronize_ok(&mut edge, &mut []).await?;
            for origin in &mut origins {
                declare(&mut edge, origin, false).await?;
                let nickname = format!("client-{}", origin.id.as_bytes()[0]);
                open_session(&mut edge, origin, &nickname, &mut Vec::new()).await?;
            }
            Ok(())
        })
        .await?;
    Ok((relay, edge, origins))
}

/// The link is lost, and half of the time passes in which the edge has to be back.
pub(super) async fn stay_away(relay: &mut SteppedRelay, edge: &Edge) -> TestResult {
    edge.close().await?;
    relay.settle().await?;
    relay.step(HALF_THE_GRACE).await?;
    assert_eq!(phase(relay, edge)?, PeerPhase::Suspended);
    Ok(())
}

/// Each lost link gives it the whole time again. When it has a link, it can take as long as it
/// wants until it has declared its clients.
#[tokio::test]
async fn an_edge_that_is_back_in_time_keeps_its_clients() -> TestResult {
    let (mut relay, mut edge, origins) = Box::pin(with_clients(1)).await?;
    let (_, user) = origins[0].session.ok_or("session")?;
    for seconds_with_a_link in [0, 2 * HALF_THE_GRACE] {
        stay_away(&mut relay, &edge).await?;
        assert!(relay.has_session(user)?);
        edge.establish().await?;
        relay.settle().await?;
        relay.step(seconds_with_a_link).await?;
        assert!(is_linked(&relay, &edge)?);
        assert!(relay.has_session(user)?);
    }
    stay_away(&mut relay, &edge).await?;
    assert!(relay.has_session(user)?);
    relay.step(HALF_THE_GRACE).await?;
    assert!(!relay.has_session(user)?);
    Ok(())
}

#[tokio::test]
async fn after_a_start_every_edge_has_the_whole_time_to_come_back() -> TestResult {
    let (mut relay, edge, origins) = Box::pin(with_clients(1)).await?;
    let (_, user) = origins[0].session.ok_or("session")?;
    stay_away(&mut relay, &edge).await?;
    relay.restart()?;
    relay.settle().await?;
    relay.step(HALF_THE_GRACE).await?;
    assert!(relay.has_session(user)?);
    relay.step(HALF_THE_GRACE).await?;
    assert!(!relay.has_session(user)?);
    assert_eq!(phase(&relay, &edge)?, PeerPhase::Clean);
    Ok(())
}

#[tokio::test]
async fn an_edge_that_stayed_away_for_too_long_comes_back() -> TestResult {
    let (mut relay, mut edge, origins) = Box::pin(with_clients(3)).await?;
    stay_away(&mut relay, &edge).await?;
    relay.step(HALF_THE_GRACE).await?;
    assert_eq!(phase(&relay, &edge)?, PeerPhase::Clean);
    for origin in &origins {
        let (_, user) = origin.session.ok_or("session")?;
        assert!(!relay.has_session(user)?);
    }

    // The same edge with the same database: its connections are gone, and a new one is open.
    let mut newcomer = Origin::new(90);
    relay
        .serve(async {
            start_over(&mut edge).await?;
            declare(&mut edge, &mut newcomer, false).await?;
            request(&mut edge, &mut newcomer, &session_open("newcomer")).await?;
            Ok(())
        })
        .await?;
    assert!(is_linked(&relay, &edge)?);
    assert_eq!(phase(&relay, &edge)?, PeerPhase::Ready);
    let nickname = agenc_relay_domain::NicknameValue::parse("newcomer")?;
    let domain = relay.core.context_mut()?.domain();
    assert!(domain.resolve_nickname(&nickname).is_some());
    Ok(())
}

/// Its old link can still be there when it comes back.
#[tokio::test]
async fn an_edge_with_another_database_gets_a_link_when_its_old_sessions_have_ended() -> TestResult
{
    for has_lost_its_link in [true, false] {
        let (mut relay, mut edge, origins) = Box::pin(with_clients(1)).await?;
        if has_lost_its_link {
            edge.close().await?;
            relay.settle().await?;
        }
        edge.incarnation = ServerIncarnation::from_bytes([99; 16]);
        edge.establish().await?;
        relay.settle().await?;
        assert!(!is_linked(&relay, &edge)?);
        edge.expect_closed().await?;
        assert_eq!(edge.queue.ended().await, LinkCloseReason::Refused);
        assert_eq!(relay.coordinator.counters().violations, 0);
        assert_eq!(phase(&relay, &edge)?, PeerPhase::Clean);
        let (_, user) = origins[0].session.ok_or("session")?;
        assert!(!relay.has_session(user)?);

        relay.serve(start_over(&mut edge)).await?;
        assert_eq!(phase(&relay, &edge)?, PeerPhase::Ready);
        assert_eq!(relay.coordinator.counters().violations, 0);
    }
    Ok(())
}

#[tokio::test]
async fn an_edge_that_is_being_ended_gets_no_link() -> TestResult {
    let (mut relay, mut edge, origins) = Box::pin(with_clients(1)).await?;
    stay_away(&mut relay, &edge).await?;
    let state = relay.coordinator.peers.get_mut(&edge.server_id);
    state.ok_or("peer")?.fence_pending = true;
    let context = relay.core.context_mut()?;
    relay.coordinator.continue_background(context);
    let expected = [PeerPhase::Suspended, PeerPhase::Expired, PeerPhase::Expired];
    for phase_before in expected {
        assert_eq!(phase(&relay, &edge)?, phase_before);
        edge.establish().await?;
        relay.take_in()?;
        assert!(!is_linked(&relay, &edge)?, "{phase_before:?}");
        edge.expect_closed().await?;
        relay.store().await?;
    }
    assert_eq!(phase(&relay, &edge)?, PeerPhase::Clean);
    let (_, user) = origins[0].session.ok_or("session")?;
    assert!(!relay.has_session(user)?);
    edge.establish().await?;
    relay.take_in()?;
    assert!(is_linked(&relay, &edge)?);
    Ok(())
}

/// Two edges with one client each: kate has a channel, and gina is with her. The edge of gina has
/// been away for too long, and this is as good as stored.
async fn with_an_edge_that_ends() -> TestResult<(SteppedRelay, Edge, Origin, UserId)> {
    let (mut relay, [mut away, mut here]) = SteppedRelay::with_edges([56, 57])?;
    let (mut gina, mut kate) = (Origin::new(1), Origin::new(2));
    let joined = async {
        for (edge, origin, nickname) in [
            (&mut here, &mut kate, "kate"),
            (&mut away, &mut gina, "gina"),
        ] {
            edge.establish().await?;
            synchronize_ok(edge, &mut [origin]).await?;
            let (session, _) = open_session(edge, origin, nickname, &mut Vec::new()).await?;
            complete(edge, origin, &said(session, "JOIN #room")).await?;
        }
        let (session, _) = kate.session.ok_or("session")?;
        complete(&mut here, &mut kate, &said(session, "JOIN #other")).await?;
        Ok(())
    };
    relay.serve(joined).await?;
    stay_away(&mut relay, &away).await?;
    let state = relay.coordinator.peers.get_mut(&away.server_id);
    state.ok_or("peer")?.fence_pending = true;
    relay
        .coordinator
        .continue_background(relay.core.context_mut()?);
    let (_, user) = gina.session.ok_or("session")?;
    Ok((relay, here, kate, user))
}

/// The coordinator answers others between the batches that end the people of an edge.
#[tokio::test]
async fn people_of_an_edge_that_ends_are_there_until_others_read_of_their_end() -> TestResult {
    let commands = [
        ("NAMES #room", "353"),
        ("WHO gina", "352"),
        ("KICK #room gina", "KICK"),
        ("MODE #room +v gina", "MODE"),
        ("INVITE gina #other", "341"),
    ];
    for (command, reply) in commands {
        let (mut relay, mut here, mut kate, user) = Box::pin(with_an_edge_that_ends()).await?;
        let (session, _) = kate.session.ok_or("session")?;
        request(&mut here, &mut kate, &said(session, command)).await?;
        relay.settle().await?;
        assert!(!relay.has_session(user)?);
        let answered = answer(&mut here, &mut Vec::new()).await?;
        let mut lines = answered.lines.iter();
        let is_named = lines.any(|line| line.contains(reply) && line.contains("gina"));
        assert!(is_named, "{command}: {:?}", answered.lines);
    }
    Ok(())
}

#[tokio::test]
async fn one_batch_ends_many_connections_and_their_sessions() -> TestResult {
    const CLIENTS: usize = MAX_ENDED + 12;
    let clients = u8::try_from(CLIENTS)?;
    let (mut relay, edge, origins) = Box::pin(with_clients(clients)).await?;
    stay_away(&mut relay, &edge).await?;
    let before = relay.batches;
    relay.step(HALF_THE_GRACE).await?;
    // The fence, two times many connections, and the end of the edge. The rest is not urgent.
    let old_rows = relay.batches - before - 4;
    assert!((1..=4).contains(&old_rows), "{old_rows}");
    assert_eq!(phase(&relay, &edge)?, PeerPhase::Clean);
    for origin in &origins {
        let (_, user) = origin.session.ok_or("session")?;
        assert!(!relay.has_session(user)?);
    }
    let table = &relay.coordinator.origins;
    let mut entries = table.origins_of(edge.server_id, edge.incarnation);
    assert!(entries.all(|(_, entry)| entry.status == OriginStatus::Fenced));
    let expired = relay.coordinator.counters().sessions_expired;
    assert_eq!(expired, u64::try_from(CLIENTS)?);
    Ok(())
}

#[tokio::test]
async fn a_batch_that_was_too_large_is_tried_again_with_half_as_much() -> TestResult {
    let (mut relay, mut edge) = SteppedRelay::start()?;
    linked(&mut relay, &mut edge).await?;
    for origin in &mut many(100) {
        send_declaration(&mut edge, origin).await?;
    }
    relay.settle().await?;
    stay_away(&mut relay, &edge).await?;
    let state = relay.coordinator.peers.get_mut(&edge.server_id);
    state.ok_or("peer")?.fence_pending = true;
    let context = relay.core.context_mut()?;
    relay.coordinator.continue_background(context);
    relay.store().await?;
    let ending = |relay: &SteppedRelay| -> TestResult<usize> {
        let state = relay.coordinator.peers.get(&edge.server_id);
        Ok(state.ok_or("peer")?.ending_origins.len())
    };
    assert_eq!(ending(&relay)?, 100);
    let too_large = agenc_relay_storage::StorageError::LimitExceeded;
    for _ in 0..2 {
        relay
            .core
            .state_mut()?
            .reject_fixture_batch_before_submission(too_large)?;
        let context = relay.core.context_mut()?;
        relay.coordinator.batch_rejected(context);
        relay.coordinator.continue_background(context);
    }
    relay.store().await?;
    assert_eq!(ending(&relay)?, 100 - 25);
    relay.store().await?;
    assert_eq!(
        ending(&relay)?,
        100 - 25 - 50,
        "the next one is larger again"
    );
    relay.settle().await?;
    assert_eq!(phase(&relay, &edge)?, PeerPhase::Clean);
    Ok(())
}

/// Opens a session at an edge that no connection of the edge owns.
async fn open_without_connection(
    relay: &mut SteppedRelay,
    edge: &Edge,
    number: u8,
    nickname: &str,
) -> TestResult {
    let context = relay.core.context_mut()?;
    let mut seed = remote_session_seed(context, ServerId::from_bytes([number; 16]), nickname)?;
    seed.home_server_id = edge.server_id;
    let plan = context.domain().plan_session_opened(seed)?;
    relay.core.store_plan(plan).await
}

/// Somebody else can end it between two batches: an operator, or its owner with another login.
#[tokio::test]
async fn a_session_that_has_ended_meanwhile_does_not_stop_the_end_of_its_edge() -> TestResult {
    for has_connections in [true, false] {
        let clients = if has_connections { 2 } else { 0 };
        let (mut relay, edge, _origins) = Box::pin(with_clients(clients)).await?;
        if !has_connections {
            open_without_connection(&mut relay, &edge, 71, "gina").await?;
            open_without_connection(&mut relay, &edge, 72, "kate").await?;
        }
        stay_away(&mut relay, &edge).await?;
        let state = relay.coordinator.peers.get_mut(&edge.server_id);
        let state = state.ok_or("peer")?;
        state.fence_pending = true;
        state.ended_at_once = 1;
        relay.core.context_mut()?.set_others_wait_for_test(true);
        for _ in 0..2 {
            let context = relay.core.context_mut()?;
            relay.coordinator.continue_work(context);
            relay.store().await?;
        }
        let context = relay.core.context_mut()?;
        let left: Vec<UserId> = context.domain().sessions_at(edge.server_id).collect();
        assert_eq!(left.len(), 1);
        let plan = context.domain().plan_session_disconnected(left[0])?;
        apply_live_plan(context, plan)?;
        context.set_others_wait_for_test(false);
        relay.settle().await?;
        assert_eq!(phase(&relay, &edge)?, PeerPhase::Clean);
    }
    Ok(())
}

/// A client of the coordinator hears of the end of every session, and there is hardly any memory
/// for these lines.
#[tokio::test]
async fn as_many_sessions_end_together_as_there_is_memory_for() -> TestResult {
    let (mut relay, mut edge, mut origins) = Box::pin(with_clients(20)).await?;
    let room = ChannelNameValue::parse("#room")?;
    let join = || CanonicalCommand::join(vec![ChannelTarget::new(room.clone(), false)]);
    let context = relay.core.context_mut()?;
    let here = seed_session(context, 200, "here", None)?;
    let screen = bind_live_session(context, 1, here, CapabilityState::default(), true)?;
    let PlanDecision::Mutation(joined) = plan_live(context, here, &join)? else {
        return Err("no JOIN".into());
    };
    apply_live_plan(context, joined)?;
    let joined = async {
        for origin in &mut origins {
            let (session, _) = origin.session.ok_or("session")?;
            complete(&mut edge, origin, &said(session, "JOIN #room")).await?;
        }
        Ok(())
    };
    relay.serve(joined).await?;
    stay_away(&mut relay, &edge).await?;

    let context = relay.core.context_mut()?;
    let free = context.backing_budget_for_test().available();
    let few_lines = 4 * MEMORY_QUANTUM_BYTES;
    let taken = usize::try_from(free - few_lines - ALLOCATION_BOOKKEEPING_BYTES)?;
    let _memory = context.reserve_output_backing(taken)?;
    relay.step(HALF_THE_GRACE).await?;
    assert_eq!(phase(&relay, &edge)?, PeerPhase::Clean);
    let lines = screen.lines();
    let ends = lines.iter().filter(|line| line.contains(" QUIT "));
    assert_eq!(ends.count(), origins.len());
    Ok(())
}

#[tokio::test]
async fn a_restart_goes_on_ending_an_edge() -> TestResult {
    let (mut relay, mut edge, origins) = Box::pin(with_clients(4)).await?;
    stay_away(&mut relay, &edge).await?;
    let state = relay.coordinator.peers.get_mut(&edge.server_id);
    let state = state.ok_or("peer")?;
    state.fence_pending = true;
    state.ended_at_once = 1;
    let context = relay.core.context_mut()?;
    relay.coordinator.continue_background(context);
    relay.store().await?;
    relay.store().await?;
    let context = relay.core.context_mut()?;
    context.discard_pending_for_test();
    relay.restart()?;
    assert_eq!(phase(&relay, &edge)?, PeerPhase::Expired);
    let mut open = 0;
    for origin in &origins {
        let (_, user) = origin.session.ok_or("session")?;
        open += usize::from(relay.has_session(user)?);
        let domain = relay.core.context_mut()?.domain();
        assert!(!domain.session_authority_available(user));
    }
    assert_eq!(open, 3);
    relay.settle().await?;
    assert_eq!(phase(&relay, &edge)?, PeerPhase::Clean);
    for origin in &origins {
        let (_, user) = origin.session.ok_or("session")?;
        assert!(!relay.has_session(user)?);
    }
    edge.establish().await?;
    relay.take_in()?;
    assert!(is_linked(&relay, &edge)?);
    Ok(())
}

#[tokio::test]
async fn what_an_edge_does_not_declare_again_ends_before_it_is_ready() -> TestResult {
    const CLIENTS: usize = MAX_ENDED + 12;
    let clients = u8::try_from(CLIENTS)?;
    let (mut relay, mut edge, mut origins) = Box::pin(with_clients(clients)).await?;
    let mut stayed = origins.pop().ok_or("origin")?;
    edge.close().await?;
    relay.settle().await?;
    let before = relay.batches;
    let resumed = async {
        edge.establish().await?;
        edge.buffered_events.clear();
        synchronize_ok(&mut edge, &mut [&mut stayed]).await
    };
    relay.serve(resumed).await?;
    // The edge has heard of the end of every session before it is ready.
    assert_eq!(edge.buffered_events.len(), origins.len());
    // Two times many connections, and the row of the edge.
    assert_eq!(relay.batches - before, 3);
    for origin in &origins {
        let (_, user) = origin.session.ok_or("session")?;
        assert!(!relay.has_session(user)?);
    }
    let (_, user) = stayed.session.ok_or("session")?;
    assert!(relay.has_session(user)?);
    let table = &relay.coordinator.origins;
    let entries = table.origins_of(edge.server_id, edge.incarnation);
    let live = entries.filter(|(_, entry)| entry.status == OriginStatus::Live);
    let live: Vec<OriginId> = live.map(|(key, _)| key.origin_id).collect();
    assert_eq!(live, [stayed.id]);
    assert_eq!(phase(&relay, &edge)?, PeerPhase::Ready);
    Ok(())
}

/// The answer got lost with the link, so the edge does not name the session.
#[tokio::test]
async fn a_session_that_its_edge_does_not_know_yet_stays_over_a_restart() -> TestResult {
    let (mut relay, mut edge) = SteppedRelay::start()?;
    let mut origin = Origin::new(60);
    let opened = async {
        edge.establish().await?;
        synchronize_ok(&mut edge, &mut [&mut origin]).await?;
        request(&mut edge, &mut origin, &session_open("fay")).await?;
        answer(&mut edge, &mut Vec::new()).await
    };
    let ResultArm::SessionRegistered(registered) = relay.serve(opened).await?.arm else {
        return Err("no session".into());
    };
    edge.close().await?;
    relay.settle().await?;
    relay.restart()?;
    edge.buffered_events.clear();
    let again = async {
        edge.establish().await?;
        synchronize_ok(&mut edge, &mut [&mut origin]).await
    };
    relay.serve(again).await?;
    assert!(relay.has_session(registered.user_id)?);
    Ok(())
}
