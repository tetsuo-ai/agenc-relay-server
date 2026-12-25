//! Which events a checkpoint may replace.
#![forbid(unsafe_code)]

use agenc_relay_admin::AdminAuditPhase::{Intent, Observed, OutcomeSuccess};
use agenc_relay_admin::AuditEvent;

use super::super::*;
use super::support::{
    DAMAGED, KEY_END, Log, Scribe, TestResult, audit_event_at, audit_key, event_row, forged,
    signed_command,
};

const DAY: u64 = 24 * 60 * 60;

/// An action that began at second 100 and ended at 200, two commands around it, and one from
/// before the clock was set.
fn written() -> TestResult<Scribe> {
    let mut scribe = Scribe::new();
    let backup = "BACKUP CREATE :weekly";
    for (second, command, phase) in [
        (100, "VERSION", Observed),
        (100, backup, Intent),
        (200, backup, OutcomeSuccess),
        (300, "VERSION", Observed),
        (150, "VERSION", Observed),
    ] {
        scribe.second = second;
        scribe.tell(command, &[phase])?;
    }
    Ok(scribe)
}

/// How many of the oldest events may go at a second, if they are kept for so long.
fn deletable(log: &Log, now: u64, keep_seconds: u64) -> TestResult<Option<u64>> {
    let authority = log.authority.as_ref().map_err(|error| *error)?;
    let job = authority.retention(now, keep_seconds).ok_or("no job")?;
    Ok(job.run()?.map(|end| end.next_sequence))
}

#[test]
fn only_what_is_old_goes() -> TestResult {
    let log = written()?.read()?;
    for (cutoff, end) in [
        (100, None),
        // Not without its outcome.
        (101, Some(1)),
        (200, Some(1)),
        (201, Some(3)),
        // The older one behind it stays.
        (300, Some(3)),
        (301, Some(5)),
    ] {
        assert_eq!(deletable(&log, 1_000, 1_000 - cutoff)?, end, "{cutoff}");
    }
    Ok(())
}

#[test]
fn a_checkpoint_has_to_wait_for_a_good_moment() -> TestResult {
    let mut scribe = written()?;
    let log = scribe.read()?;
    let authority = log.authority.as_ref().map_err(|error| *error)?;
    for (now, keep_seconds, is_due) in [
        (300, 0, true),
        // The clock runs behind the log.
        (299, 0, false),
        // The relay is younger than its events may become.
        (300, 301, false),
        (KEY_END - 1, 0, true),
        (KEY_END, 0, false),
    ] {
        let job = authority.retention(now, keep_seconds);
        assert_eq!(job.is_some(), is_due, "{now}");
    }

    // One a day is enough.
    scribe.second = 1_000;
    scribe.cut(1)?;
    let authority = scribe.read()?.authority?;
    assert!(authority.retention(1_000 + DAY - 1, 0).is_none());
    assert!(authority.retention(1_000 + DAY, 0).is_some());

    // Events of the stopped relay count as well.
    scribe.second = 2 * DAY;
    scribe.maintain(0)?;
    let authority = scribe.read()?.authority?;
    assert!(authority.retention(2 * DAY - 1, 0).is_none());
    assert!(authority.retention(2 * DAY, 0).is_some());

    // The log is not finished.
    scribe.tell("REHASH :limits", &[Intent])?;
    let authority = scribe.read()?.authority?;
    assert!(authority.retention(2 * DAY, 0).is_none());
    Ok(())
}

#[test]
fn the_checkpoint_continues_the_log() -> TestResult {
    let mut scribe = written()?;
    let mut place = AuditChainCursor::genesis();
    // Twice, so that the second one follows on the first.
    for (now, keep_seconds, next, count) in [(500, 350, 1, 1), (500 + DAY, DAY + 200, 3, 2)] {
        let log = scribe.read()?;
        let mut authority = log.authority?;
        let job = authority.retention(now, keep_seconds).ok_or("no job")?;
        let end = job.run()?.ok_or("nothing to delete")?;
        let checkpoint = authority.sign_checkpoint(end, now)?;
        let tbs = checkpoint.tbs();
        assert_eq!(tbs.deleted_first_sequence, place.next_sequence);
        assert_eq!(tbs.deleted_count, count);
        assert_eq!(tbs.next_retained_sequence, next);
        assert_eq!(tbs.created_at, now);
        assert!(!is_full(&checkpoint));
        assert!(authority.retention(now, keep_seconds).is_some());
        authority.checkpoint_stored(&checkpoint)?;
        assert!(authority.retention(now, keep_seconds).is_none());
        assert_eq!(authority.checkpoint_stored(&checkpoint).err(), DAMAGED);

        scribe
            .events
            .retain(|event| event.link().audit_sequence >= next);
        scribe.checkpoints.push(checkpoint);
        place = end;
    }
    let authority = scribe.read()?.authority?;
    let next = authority.sign(&signed_command("VERSION")?, Observed, 500 + DAY)?;
    assert_eq!(next.link().audit_sequence, 5);

    // Nothing stands for events that are not there yet.
    let beyond = AuditChainCursor {
        next_sequence: 6,
        ..scribe.place
    };
    assert_eq!(authority.sign_checkpoint(beyond, 500 + DAY).err(), DAMAGED);
    Ok(())
}

/// The events are checked once more, because after this only the checkpoint tells of them.
#[test]
fn a_changed_event_is_not_deleted() -> TestResult {
    let scribe = written()?;
    let start = AuditChainCursor::genesis();
    let command = signed_command("VERSION")?;
    let first = scribe.events.first().ok_or("no event")?;
    // The event after this one does not follow on it.
    let other = audit_event_at(&audit_key(), start, Observed, &command, 99)?;
    for changed in [forged(first)?, AuditEvent::Admin(other)] {
        let mut rows = vec![event_row(&changed)?];
        for event in &scribe.events[1..] {
            rows.push(event_row(event)?);
        }
        let log = Log::with_rows(rows)?;
        let job = RetentionJob::new(log.unchecked()?, start, 101, 10);
        assert_eq!(job.run().err(), DAMAGED);
    }
    Ok(())
}

#[test]
fn a_checkpoint_stands_for_so_many_events_at_most() -> TestResult {
    let log = written()?.read()?;
    let start = AuditChainCursor::genesis();
    for (most, end) in [
        (0, None),
        (1, Some(1)),
        (2, Some(1)),
        (3, Some(3)),
        (9, Some(5)),
    ] {
        let job = RetentionJob::new(log.unchecked()?, start, 1_000, most);
        let found = job.run()?.map(|end| end.next_sequence);
        assert_eq!(found, end, "{most}");
    }
    Ok(())
}

/// After a checkpoint that could not take all old events, the next one need not wait a day.
#[test]
fn a_full_checkpoint_is_followed_at_once() -> TestResult {
    let mut scribe = Scribe::new();
    scribe.tell("VERSION", &[Observed; 2])?;
    scribe.cut(1)?;
    let small = scribe.checkpoints.first().ok_or("no checkpoint")?;
    let most = u64::try_from(MAX_AUDIT_RETENTION_EVENTS)?;
    assert!(CheckpointChain::default().next_is_due(100));
    // One event is missing if it is an action whose outcome does not fit.
    for (count, is_enough) in [
        (1, false),
        (most - 2, false),
        (most - 1, true),
        (most, true),
    ] {
        let mut tbs = *small.tbs();
        tbs.deleted_count = count;
        tbs.deleted_last_sequence = count - 1;
        tbs.next_retained_sequence = count;
        let checkpoint = AdminAuditCheckpoint::sign(tbs, &scribe.key)?;
        assert_eq!(is_full(&checkpoint), is_enough, "{count}");
        let chain = CheckpointChain::default().after(&checkpoint)?;
        assert_eq!(chain.next_is_due(100), is_enough, "{count}");
    }
    Ok(())
}
