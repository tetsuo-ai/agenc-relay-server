//! Tests of the state owner.
#![forbid(unsafe_code)]

use std::time::Duration;

use tokio::sync::{mpsc, oneshot};

use self::support::serve;
use super::client_input::ClientInputPort;
use super::inbox::{
    ConnectionOpenOutcome, LifecyclePhase, MaintenanceEvent, SourceAddressKey, StateCoreMessage,
};
use super::{StateCore, StateCoreExit};
use crate::connection::{ClientSink, ConnectionGeneration};
use crate::purpose::ListenerPurpose;
use crate::sync::Arc;
use crate::test_support::{
    FrameSink, PATIENCE, StateCoreFixture, TestResult, received, varied_entropy,
};

mod admin_requests;
mod admin_revision;
mod admin_show;
mod apply_and_query_fences;
mod checkpoint_receipts;
mod checkpoints;
mod client_input;
mod clients;
mod completion_exits;
mod direct_steps;
mod edge_rows;
mod invitations;
mod last_lines;
mod link_turns;
mod local_join;
mod overload_ladder;
mod presence;
mod refusals;
mod reload;
mod requests;
mod requests_over_sockets;
mod run_loop_barriers;
mod running;
mod settled_batches;
mod shutdown_commits;
mod staging_refusals;
mod stopping;
mod support;
mod tidying;

async fn send(inbox: &mpsc::Sender<StateCoreMessage>, message: StateCoreMessage) -> TestResult {
    inbox
        .send(message)
        .await
        .map_err(|_| "the core closed its inbox")?;
    Ok(())
}

/// A new connection of the onion service, and where the state owner says whether it may stay.
fn opened(
    sink: Arc<dyn ClientSink>,
) -> (StateCoreMessage, oneshot::Receiver<ConnectionOpenOutcome>) {
    let (acknowledgement, outcome) = oneshot::channel();
    let message = StateCoreMessage::Opened {
        generation: sink.generation(),
        purpose: ListenerPurpose::ClientOnion,
        source: SourceAddressKey::onion_listener(),
        sink,
        acknowledgement,
    };
    (message, outcome)
}

/// A line of a client, as the reader of its connection hands it on.
fn line(
    generation: ConnectionGeneration,
    sequence: u64,
    text: &str,
) -> TestResult<StateCoreMessage> {
    Ok(StateCoreMessage::Line {
        generation,
        sequence,
        message: Box::new(received(text.as_bytes())?),
        place: None,
    })
}

/// Opens a connection and returns where its lines come in.
fn open_input(
    state: &mut StateCore,
    generation: ConnectionGeneration,
) -> TestResult<ClientInputPort> {
    let (message, mut outcome) = opened(FrameSink::new(generation, true));
    assert!(state.step_message(message).is_none());
    match outcome.try_recv()? {
        ConnectionOpenOutcome::AcceptedInput(port) => Ok(port),
        _ => Err("the connection has no input of its own".into()),
    }
}

/// The connections of so many clients.
fn connections(count: u64) -> Vec<Arc<FrameSink>> {
    let numbers = (1..=count).map(ConnectionGeneration::new);
    numbers.map(|number| FrameSink::new(number, true)).collect()
}

/// Opens one connection after the other.
async fn open_connections(
    inbox: &mpsc::Sender<StateCoreMessage>,
    sinks: &[Arc<FrameSink>],
) -> TestResult<Vec<ConnectionOpenOutcome>> {
    let mut outcomes = Vec::new();
    for sink in sinks {
        let (message, outcome) = opened(Arc::clone(sink) as Arc<dyn ClientSink>);
        send(inbox, message).await?;
        outcomes.push(outcome.await?);
    }
    Ok(outcomes)
}

/// Sends lines, each with the number of its connection. `WAIT text` is no line: the script goes on
/// when that connection has got a line with this text.
async fn drive_script(
    inbox: &mpsc::Sender<StateCoreMessage>,
    sinks: &[Arc<FrameSink>],
    script: &[(u64, &str)],
) -> TestResult {
    let mut sequences = vec![0_u64; sinks.len()];
    for (connection, line) in script {
        let slot = usize::try_from(*connection)? - 1;
        let sink = sinks.get(slot).ok_or("unknown connection")?;
        let sequence = sequences.get_mut(slot).ok_or("unknown connection")?;
        if let Some(text) = line.strip_prefix("WAIT ") {
            let has_come = async {
                while !sink.has_line(text) {
                    tokio::time::sleep(Duration::from_millis(2)).await;
                }
            };
            if tokio::time::timeout(PATIENCE, has_come).await.is_err() {
                let lines: Vec<_> = sinks.iter().map(|sink| sink.lines()).collect();
                return Err(format!("client {connection} never got {text:?}: {lines:?}").into());
            }
            continue;
        }
        *sequence += 1;
        let generation = ConnectionGeneration::new(*connection);
        send(inbox, self::line(generation, *sequence, line)?).await?;
    }
    Ok(())
}

/// Lets so many clients follow a script on a new relay, and returns what each of them has got.
async fn play(count: u64, script: &[(u64, &str)]) -> TestResult<Vec<Vec<String>>> {
    let mut fixture = StateCoreFixture::with_registration_router(varied_entropy())?;
    let sinks = connections(count);
    serve(fixture.take_run_parts()?, async |controls| {
        open_connections(&controls.inbox, &sinks).await?;
        drive_script(&controls.inbox, &sinks, script).await
    })
    .await?;
    Ok(sinks.iter().map(|sink| sink.lines()).collect())
}
