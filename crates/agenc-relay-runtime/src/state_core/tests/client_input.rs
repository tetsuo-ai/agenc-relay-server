//! The lines of a client come through a queue of its connection, beside the inbox of the state
//! owner. Neither of the two holds up the other.

#![forbid(unsafe_code)]

use std::sync::OnceLock;

use agenc_relay_client_wire::ParsedMessage;

use super::*;
use crate::state_core::{
    CommandObservation, CommandRouter, DefaultRouter, RouteOutcome, StateCoreContext,
};

const CLIENT: ConnectionGeneration = ConnectionGeneration::new(1);
const OTHER: ConnectionGeneration = ConnectionGeneration::new(2);
/// More than fits between two events, so that a wait without an end shows.
const ENOUGH: u64 = 512;

fn ping(generation: ConnectionGeneration, sequence: u64) -> TestResult<StateCoreMessage> {
    line(generation, sequence, &format!("PING :{sequence}"))
}

/// Tells of each line that is carried out.
struct Listening(mpsc::Sender<(ConnectionGeneration, String)>);

impl CommandRouter for Listening {
    fn route(
        &mut self,
        context: &mut StateCoreContext,
        generation: ConnectionGeneration,
        message: ParsedMessage,
        observation: CommandObservation,
    ) -> RouteOutcome {
        let _sent = self.0.try_send((generation, message.parameters().concat()));
        DefaultRouter.route(context, generation, message, observation)
    }
}

#[tokio::test]
async fn the_lines_of_a_client_come_in_order_while_the_inbox_is_full() -> TestResult {
    let mut fixture = StateCoreFixture::new(Vec::new())?;
    let state = fixture.state_mut()?;
    state.install_client_inputs()?;
    assert!(state.install_client_inputs().is_err());
    let port = open_input(state, CLIENT)?;
    let (routed, mut lines) = mpsc::channel(4);
    state.router = Box::new(Listening(routed));
    serve(fixture.take_run_parts()?, async |controls| {
        let stranger = ConnectionGeneration::new(99);
        while controls.inbox.capacity() != 0 {
            send(&controls.inbox, ping(stranger, 1)?).await?;
        }
        for sequence in 1..=4 {
            port.send(ping(CLIENT, sequence)?)?;
        }
        for sequence in 1..=4 {
            let routed = tokio::time::timeout(PATIENCE, lines.recv()).await?;
            assert_eq!(routed, Some((CLIENT, sequence.to_string())));
        }
        Ok(())
    })
    .await?;
    Ok(())
}

/// Its client sends the next line as soon as the last one is carried out. Tells how many there
/// were when another connection was opened.
struct BusyClient {
    port: ClientInputPort,
    lines: u64,
    opened: mpsc::Sender<u64>,
}

impl CommandRouter for BusyClient {
    fn connection_opened(
        &mut self,
        _context: &mut StateCoreContext,
        _generation: ConnectionGeneration,
    ) {
        let _sent = self.opened.try_send(self.lines);
    }

    fn route(
        &mut self,
        context: &mut StateCoreContext,
        generation: ConnectionGeneration,
        message: ParsedMessage,
        observation: CommandObservation,
    ) -> RouteOutcome {
        self.lines += 1;
        if self.lines < ENOUGH
            && let Ok(next) = ping(generation, self.lines + 1)
        {
            let _sent = self.port.send(next);
        }
        DefaultRouter.route(context, generation, message, observation)
    }
}

#[tokio::test]
async fn a_new_connection_does_not_wait_for_a_busy_client() -> TestResult {
    let mut fixture = StateCoreFixture::new(Vec::new())?;
    let state = fixture.state_mut()?;
    state.install_client_inputs()?;
    let port = open_input(state, CLIENT)?;
    port.send(ping(CLIENT, 1)?)?;
    let (opened, mut lines) = mpsc::channel(1);
    state.router = Box::new(BusyClient {
        port,
        lines: 0,
        opened,
    });
    let (lines, _state) = serve(fixture.take_run_parts()?, async |controls| {
        let sink = FrameSink::new(OTHER, true);
        let outcomes = open_connections(&controls.inbox, &[sink]).await?;
        assert!(matches!(
            outcomes[..],
            [ConnectionOpenOutcome::AcceptedInput(_)]
        ));
        Ok(lines.recv().await)
    })
    .await?;
    assert!(lines.is_some_and(|lines| lines <= 1), "{lines:?}");
    Ok(())
}

/// Connection 2 has its next line in the inbox as soon as the last one is carried out. Tells how
/// many there were when connection 1 had its turn.
struct BusyInbox {
    inbox: Arc<OnceLock<mpsc::Sender<StateCoreMessage>>>,
    lines: u64,
    routed: mpsc::Sender<u64>,
}

impl CommandRouter for BusyInbox {
    fn route(
        &mut self,
        context: &mut StateCoreContext,
        generation: ConnectionGeneration,
        message: ParsedMessage,
        observation: CommandObservation,
    ) -> RouteOutcome {
        if generation == CLIENT {
            let _sent = self.routed.try_send(self.lines);
        } else {
            self.lines += 1;
            if self.lines < ENOUGH
                && let Some(inbox) = self.inbox.get()
                && let Ok(next) = ping(generation, self.lines + 1)
            {
                let _sent = inbox.try_send(next);
            }
        }
        DefaultRouter.route(context, generation, message, observation)
    }
}

#[tokio::test]
async fn the_line_of_a_client_does_not_wait_for_a_busy_inbox() -> TestResult {
    let mut fixture = StateCoreFixture::new(Vec::new())?;
    let state = fixture.state_mut()?;
    state.install_client_inputs()?;
    let port = open_input(state, CLIENT)?;
    let _other = open_input(state, OTHER)?;
    let inbox = Arc::new(OnceLock::new());
    let (routed, mut lines) = mpsc::channel(1);
    state.router = Box::new(BusyInbox {
        inbox: Arc::clone(&inbox),
        lines: 0,
        routed,
    });
    let (lines, _state) = serve(fixture.take_run_parts()?, async |controls| {
        let _inbox = inbox.get_or_init(|| controls.inbox.clone());
        port.send(ping(CLIENT, 1)?)?;
        send(&controls.inbox, ping(OTHER, 1)?).await?;
        Ok(lines.recv().await)
    })
    .await?;
    assert!(lines.is_some_and(|lines| lines <= 1), "{lines:?}");
    Ok(())
}
