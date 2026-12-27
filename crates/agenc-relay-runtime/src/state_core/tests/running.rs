//! What the loop serves besides the clients, and when it ends by itself.
#![forbid(unsafe_code)]

use agenc_relay_client_wire::ParsedMessage;
use agenc_relay_domain::{
    CanonicalCommand, ChannelCommand, HistoryPolicy, MessageCommand, MessageKind, MessageTarget,
    MessageText, PlanDecision,
};
use agenc_relay_storage::TableId;
use agenc_relay_types::{ChannelName, UserId};

use super::support::{Controls, join, run};
use super::*;
use crate::observe::health::STATE_CORE_STALE_MILLIS;
use crate::state_core::admin::AdminCoreFailure;
use crate::state_core::{
    CommandObservation, CommandRouter, DefaultRouter, RouteOutcome, StateCoreContext,
};
use crate::test_support::{plan_live, seed_account, seed_session};

/// Tells of the maintenance that it is asked for.
struct MaintenanceProbe(mpsc::Sender<MaintenanceEvent>);

impl CommandRouter for MaintenanceProbe {
    fn route(
        &mut self,
        context: &mut StateCoreContext,
        generation: ConnectionGeneration,
        message: ParsedMessage,
        observation: CommandObservation,
    ) -> RouteOutcome {
        DefaultRouter.route(context, generation, message, observation)
    }

    fn maintenance(&mut self, _context: &mut StateCoreContext, event: MaintenanceEvent) {
        let _sent = self.0.try_send(event);
    }
}

#[tokio::test]
async fn maintenance_does_not_wait_behind_the_lines_of_clients() -> TestResult {
    let mut fixture = StateCoreFixture::new(Vec::new())?;
    let (maintenance, receiver) = mpsc::channel(1);
    let (observed, mut events) = mpsc::channel(1);
    let state = fixture.state_mut()?;
    state.install_maintenance_inbox(receiver);
    state.router = Box::new(MaintenanceProbe(observed));
    serve(fixture.take_run_parts()?, async |controls| {
        let stranger = ConnectionGeneration::new(99);
        while controls.inbox.capacity() != 0 {
            send(&controls.inbox, line(stranger, 1, "PING :busy")?).await?;
        }
        maintenance.try_send(MaintenanceEvent::Hour)?;
        let event = tokio::time::timeout(PATIENCE, events.recv()).await?;
        assert_eq!(event, Some(MaintenanceEvent::Hour));
        Ok(())
    })
    .await?;
    Ok(())
}

#[tokio::test]
async fn admin_requests_reach_a_running_core() -> TestResult {
    let mut fixture = StateCoreFixture::new(Vec::new())?;
    let port = fixture.install_admin_port()?;
    let nobody = UserId::from_bytes([9; 16]);
    let ask = async |_: &Controls| Ok((port.snapshot().await.is_ok(), port.kill(nobody).await));
    let (answers, _state) = serve(fixture.take_run_parts()?, ask).await?;
    assert_eq!(answers, (true, Err(AdminCoreFailure::InvalidTarget)));
    Ok(())
}

/// Otherwise `INFO` would call a relay dead that has nothing to do.
#[tokio::test(start_paused = true)]
async fn a_state_owner_shows_that_it_is_alive_although_nobody_wants_anything() -> TestResult {
    let mut fixture = StateCoreFixture::new(Vec::new())?;
    let state = fixture.state_mut()?;
    state
        .context
        .set_monotonic_for_test(STATE_CORE_STALE_MILLIS);
    let (now, liveness) = (state.context.now(), Arc::clone(&state.liveness));
    liveness.record_supervisor(now);
    assert!(!liveness.is_live(now));
    serve(fixture.take_run_parts()?, async |_controls| {
        let has_moved = async {
            while !liveness.is_live(now) {
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        };
        Ok(tokio::time::timeout(PATIENCE, has_moved).await?)
    })
    .await?;
    Ok(())
}

/// The message first, and then the row of a channel that keeps no messages any more.
#[tokio::test]
async fn the_rows_of_an_old_history_go_although_nobody_wants_anything() -> TestResult {
    let mut fixture = StateCoreFixture::new(varied_entropy())?;
    let context = fixture.context_mut()?;
    context.enable_history_for_test(true);
    let account = seed_account(context, 20, 1)?;
    let owner = seed_session(context, 21, "owner", Some(account))?;
    let channel = join(context, owner, "#kept")?;
    let keep = |policy| CanonicalCommand::channel(ChannelCommand::History(channel, policy));
    let message = || {
        MessageCommand::new(
            MessageKind::Privmsg,
            vec![MessageTarget::Channel(ChannelName::parse("#kept")?)],
            Some(MessageText::parse("hello")?),
        )
    };
    let commands: [&dyn Fn() -> _; 4] = [
        &|| Ok(CanonicalCommand::channel(ChannelCommand::Register(channel))),
        &|| Ok(keep(HistoryPolicy::OneHour)),
        &|| Ok(CanonicalCommand::message(message()?)),
        &|| Ok(keep(HistoryPolicy::Off)),
    ];
    for command in commands {
        let PlanDecision::Mutation(plan) = plan_live(fixture.context_mut()?, owner, command)?
        else {
            return Err("the command changes nothing".into());
        };
        fixture.store_plan(plan).await?;
    }
    let context = fixture.context_mut()?;
    assert_eq!(context.index.rows_of(TableId::History), 2);
    let years_later = 4_000_000_000;
    context.set_wall_for_test(years_later);

    let clients = connections(2);
    let (first, next) = clients.split_at(1);
    let (_opened, state) = serve(fixture.take_run_parts()?, async |controls| {
        open_connections(&controls.inbox, first).await?;
        tokio::time::pause();
        tokio::time::advance(Duration::from_millis(STATE_CORE_STALE_MILLIS)).await;
        tokio::time::resume();
        // While something is being stored nobody gets in.
        open_connections(&controls.inbox, next).await
    })
    .await?;
    assert_eq!(state.context.index.rows_of(TableId::History), 0);
    Ok(())
}

#[tokio::test]
async fn a_closed_inbox_ends_the_state_owner() -> TestResult {
    let mut fixture = StateCoreFixture::new(Vec::new())?;
    let parts = fixture.take_run_parts()?;
    let (exit, (), _state) = run(parts, async |_controls| Ok(())).await?;
    assert_eq!(exit, StateCoreExit::InboxClosed);
    Ok(())
}
