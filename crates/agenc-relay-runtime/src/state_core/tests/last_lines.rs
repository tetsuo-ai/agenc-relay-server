//! What a client still reads when its connection ends, or when it was too fast.
#![forbid(unsafe_code)]

use agenc_relay_config::{RateKey, RateTable};
use agenc_relay_storage::StorageError;

use super::*;
use crate::admission::{BucketDemand, BucketKey};
use crate::connection::queue::{QueueLimits, QueuePop, WriterQueue};
use crate::state_core::{StagedOrigin, StateCore};
use crate::test_support::{seed_channels, varied_entropy};

const GENERATION: ConnectionGeneration = ConnectionGeneration::new(1);

fn open_connection(core: &mut StateCore) -> TestResult<Arc<WriterQueue>> {
    open_with(core, QueueLimits::DEFAULT)
}

fn open_with(core: &mut StateCore, limits: QueueLimits) -> TestResult<Arc<WriterQueue>> {
    let queue = WriterQueue::new(GENERATION, limits);
    let (acknowledgement, mut accepted) = oneshot::channel();
    let opened = StateCoreMessage::Opened {
        generation: GENERATION,
        purpose: ListenerPurpose::ClientOnion,
        source: SourceAddressKey::onion_listener(),
        sink: Arc::clone(&queue) as Arc<dyn ClientSink>,
        acknowledgement,
    };
    assert!(core.step_message(opened).is_none());
    assert!(matches!(
        accepted.try_recv()?,
        ConnectionOpenOutcome::Accepted
    ));
    Ok(queue)
}

fn send_line(core: &mut StateCore, sequence: u64, line: &str) -> TestResult {
    let message = parse_message(FramedLine::new(line)?)?.ok_or("message")?;
    let end = core.route_line(GENERATION, sequence, message, None);
    assert!(end.is_none());
    Ok(())
}

fn send_lines(core: &mut StateCore, lines: &[&str]) -> TestResult {
    for (sequence, line) in (1..).zip(lines) {
        send_line(core, sequence, line)?;
    }
    Ok(())
}

fn next_line(queue: &WriterQueue) -> TestResult<String> {
    let QueuePop::Frame(frame) = queue.pop() else {
        return Err("there is no line".into());
    };
    Ok(std::str::from_utf8(frame.as_bytes())?.to_owned())
}

fn assert_ends_with(queue: &WriterQueue, last: &str) -> TestResult {
    let line = next_line(queue)?;
    assert!(line.contains(last), "{line}");
    assert!(matches!(queue.pop(), QueuePop::Closed(_)));
    Ok(())
}

#[test]
fn a_client_that_quits_reads_an_error_before_the_end() -> TestResult {
    let mut fixture = StateCoreFixture::with_registration_router(varied_entropy())?;
    let core = fixture.state_mut()?;
    let queue = open_connection(core)?;
    send_lines(core, &["QUIT :leaving"])?;
    assert_ends_with(&queue, " ERROR :leaving")
}

#[test]
fn a_client_that_is_too_fast_before_it_registers_stays_connected() -> TestResult {
    let mut fixture = StateCoreFixture::with_registration_router(varied_entropy())?;
    let core = fixture.state_mut()?;
    let queue = open_connection(core)?;
    let rates = RateTable::defaults();
    core.context.buckets_mut().reload(rates);
    let everything = BucketDemand::new(
        RateKey::PreauthCommand,
        BucketKey::Connection(GENERATION),
        rates.get(RateKey::PreauthCommand).burst,
    );
    let now = core.context.now();
    core.context
        .buckets_mut()
        .charge_all_or_nothing(now, &[everything])
        .map_err(|_| "there is less credit than expected")?;
    send_lines(core, &["PING :retry-later"])?;
    let line = next_line(&queue)?;
    assert!(line.contains(" 263 * PING :"), "{line}");
    assert!(matches!(queue.pop(), QueuePop::Empty));
    assert_eq!(queue.closed_reason(), None);
    Ok(())
}

#[test]
fn a_client_whose_registration_cannot_be_stored_reads_an_error_before_the_end() -> TestResult {
    let mut fixture = StateCoreFixture::with_registration_router(varied_entropy())?;
    let core = fixture.state_mut()?;
    let queue = open_connection(core)?;
    send_lines(core, &["NICK pressure", "USER pressure 0 * :Pressure"])?;
    assert!(core.context.is_storing());
    core.router.batch_rejected(
        &mut core.context,
        Some(StagedOrigin::silent(GENERATION)),
        StorageError::Unavailable,
    );
    assert_eq!(core.context.domain().session_count(), 0);
    let line = next_line(&queue)?;
    assert!(
        line.contains(" 263 pressure USER :Server is busy"),
        "{line}"
    );
    assert_ends_with(&queue, " ERROR :Registration rejected")
}

/// Lets the relay look at the queue of the client once more, 50 milliseconds later.
fn look_again(core: &mut StateCore) {
    let now = core.context.now().get() + 50;
    core.context.set_monotonic_for_test(now);
    core.step_wake();
}

/// The members of the channel are more lines than the queue holds.
#[tokio::test]
async fn a_client_reads_a_long_answer_as_slowly_as_it_likes() -> TestResult {
    const MEMBERS: u16 = 1_500;
    let mut fixture = StateCoreFixture::with_registration_router(varied_entropy())?;
    seed_channels(fixture.context_mut()?, &["#crowd"], MEMBERS)?;
    let limits = QueueLimits {
        lines: 1_024,
        ..QueueLimits::DEFAULT
    };
    let queue = open_with(fixture.state_mut()?, limits)?;
    send_lines(fixture.state_mut()?, &["NICK slow", "USER slow 0 * :Slow"])?;
    fixture.commit_staged_batch().await?;
    send_line(fixture.state_mut()?, 3, "JOIN #crowd")?;
    fixture.commit_staged_batch().await?;
    send_line(fixture.state_mut()?, 4, "WHO #crowd")?;
    let core = fixture.state_mut()?;
    let mut members = 0;
    for _ in 0..10_000 {
        // It reads a hundred lines in a second.
        look_again(core);
        assert_eq!(queue.closed_reason(), None, "after {members} members");
        for _ in 0..5 {
            let QueuePop::Frame(frame) = queue.pop() else {
                break;
            };
            let line = std::str::from_utf8(frame.as_bytes())?;
            members += u16::from(line.contains(" 352 "));
            if line.contains(" 315 ") {
                assert_eq!(members, MEMBERS + 1);
                return Ok(());
            }
        }
    }
    Err("the answer has no end".into())
}
