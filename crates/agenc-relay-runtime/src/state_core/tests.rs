//! Tests of the state owner.
#![forbid(unsafe_code)]

use agenc_relay_client_wire::{FramedLine, parse_message};
use tokio::sync::{mpsc, oneshot};

use super::StateCoreExit;
use super::inbox::{
    ConnectionOpenOutcome, LifecycleControl, LifecyclePhase, MaintenanceEvent, SourceAddressKey,
    StateCoreMessage, connection_close_channel, lifecycle_channel,
};
use crate::cancel::CancellationToken;
use crate::connection::{ClientSink, ConnectionGeneration};
use crate::purpose::ListenerPurpose;
use crate::sync::Arc;
use crate::test_support::{FrameSink, StateCoreFixture, TestResult};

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

/// Runs the actor with fresh control channels and returns its exit
/// together with whatever the driver produced. The driver must keep the
/// inbox sender alive until the actor exits, otherwise the closed inbox
/// ends the run first.
async fn run_core<Driver, Output>(
    registration: bool,
    driver: impl FnOnce(mpsc::Sender<StateCoreMessage>, LifecycleControl, CancellationToken) -> Driver,
) -> TestResult<(StateCoreExit, Output)>
where
    Driver: Future<Output = TestResult<Output>>,
{
    run_core_with(
        registration,
        |_| Ok(()),
        |inbox, lifecycle, token, ()| driver(inbox, lifecycle, token),
    )
    .await
}

/// Like `run_core`, with a setup step that may install private ports on
/// the fixture before the actor starts and hand them to the driver.
async fn run_core_with<Ports, Driver, Output>(
    registration: bool,
    setup: impl FnOnce(&mut StateCoreFixture) -> TestResult<Ports>,
    driver: impl FnOnce(
        mpsc::Sender<StateCoreMessage>,
        LifecycleControl,
        CancellationToken,
        Ports,
    ) -> Driver,
) -> TestResult<(StateCoreExit, Output)>
where
    Driver: Future<Output = TestResult<Output>>,
{
    let mut fixture = if registration {
        // Distinct bytes per draw so every session seed and transaction
        // identity differs; a constant script would collide on the second
        // registration.
        StateCoreFixture::with_registration_router(
            (0_u32..65_536)
                .map(|index| u8::try_from((index * 7 + 3) % 256).unwrap_or_default())
                .collect(),
        )?
    } else {
        StateCoreFixture::new(Vec::new())?
    };
    let ports = setup(&mut fixture)?;
    let mut parts = fixture.take_run_parts()?;
    let (inbox, inbox_receiver) = mpsc::channel(8);
    let (_close_port, close_inbox) = connection_close_channel();
    let (lifecycle, lifecycle_receiver) = lifecycle_channel();
    let token = CancellationToken::root();
    let driven = driver(inbox, lifecycle, token.child()?, ports);
    let run = parts.state.run(
        inbox_receiver,
        close_inbox,
        lifecycle_receiver,
        parts.storage,
        parts.storage_reads,
        parts.checkpoints,
        parts.crypto,
        token,
    );
    let (exit, output) = tokio::join!(run, driven);
    Ok((exit, output?))
}

async fn send(inbox: &mpsc::Sender<StateCoreMessage>, message: StateCoreMessage) -> TestResult {
    inbox
        .send(message)
        .await
        .map_err(|_| "the core closed its inbox")?;
    Ok(())
}

/// Opens one admitted onion connection per sink, acknowledging each.
async fn open_connections(
    inbox: &mpsc::Sender<StateCoreMessage>,
    sinks: &[Arc<FrameSink>],
) -> TestResult<Vec<ConnectionOpenOutcome>> {
    let mut outcomes = Vec::new();
    for (index, sink) in sinks.iter().enumerate() {
        let (acknowledgement, accepted) = oneshot::channel();
        send(
            inbox,
            StateCoreMessage::Opened {
                generation: ConnectionGeneration::new(u64::try_from(index)? + 1),
                purpose: ListenerPurpose::ClientOnion,
                source: SourceAddressKey::onion_listener(),
                sink: Arc::clone(sink) as Arc<dyn ClientSink>,
                acknowledgement,
            },
        )
        .await?;
        outcomes.push(accepted.await?);
    }
    Ok(outcomes)
}

/// Feeds `(connection, line)` entries in order. A line of the form
/// `WAIT <text>` blocks until that connection has received a line
/// containing `<text>`, which is how the script stays behind durable
/// commits without racing the actor.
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
        if let Some(needle) = line.strip_prefix("WAIT ") {
            let mut delivered = false;
            for _ in 0..5_000 {
                if sink.lines().iter().any(|line| line.contains(needle)) {
                    delivered = true;
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(2)).await;
            }
            if !delivered {
                let lines: Vec<_> = sinks.iter().map(|sink| sink.lines()).collect();
                return Err(format!(
                    "connection {connection} never received {needle:?}: {lines:?}"
                )
                .into());
            }
            continue;
        }
        *sequence += 1;
        let message = parse_message(FramedLine::new(line)?)?.ok_or("empty line")?;
        send(
            inbox,
            StateCoreMessage::Line {
                generation: ConnectionGeneration::new(*connection),
                sequence: *sequence,
                message: Box::new(message),
                place: None,
            },
        )
        .await?;
        // The inbox is held while a batch is pending; pacing keeps the
        // WAIT markers simple rather than being required for correctness.
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    Ok(())
}
