//! What an operator gets to read.
#![forbid(unsafe_code)]

use agenc_relay_admin::AdminAuditPhase::Observed;
use agenc_relay_admin::{AuditEvent, MAX_ADMIN_OUTPUT_LINE_BYTES, MAX_AUDIT_EVENT_BYTES};

use super::super::*;
use super::support::{
    DAMAGED, Log, Scribe, TestResult, audit_event_at, audit_key, forged, signed_command,
};

/// Ten events. Two checkpoints stand for the first five.
fn written() -> TestResult<Scribe> {
    let mut scribe = Scribe::new();
    scribe.tell("VERSION", &[Observed; 10])?;
    scribe.cut(3)?;
    scribe.cut(5)?;
    Ok(scribe)
}

/// The kind of every line, without the records.
fn kinds(lines: &[String]) -> Vec<&str> {
    lines
        .iter()
        .filter_map(|line| line.trim_start_matches("NOTE AUDIT ").split(' ').next())
        .collect()
}

#[test]
fn a_range_is_shown_without_a_gap() -> TestResult {
    const CHECKPOINT: &str = "CHECKPOINT";
    const EVENT: &str = "EVENT";
    let log = written()?.read()?;
    let authority = log.authority.as_ref().map_err(|error| *error)?;
    // The event that the export leaves behind.
    let own = authority.sign(&signed_command("AUDIT EXPORT 0 9")?, Observed, 100)?;
    for (from, to, expected) in [
        (0, u64::MAX, [&[CHECKPOINT; 2][..], &[EVENT; 6]].concat()),
        (0, 9, [&[CHECKPOINT; 2][..], &[EVENT; 5]].concat()),
        (0, 2, vec![CHECKPOINT]),
        (2, 3, vec![CHECKPOINT; 2]),
        (3, 6, vec![CHECKPOINT, EVENT, EVENT]),
        (4, 4, vec![CHECKPOINT]),
        (5, 5, vec![EVENT]),
        (6, 7, vec![EVENT; 2]),
        (9, 10, vec![EVENT; 2]),
        (10, 10, vec![EVENT]),
        (11, 20, vec![]),
    ] {
        let export = authority.export(AuditRange::new(from, to)?)?.run()?;
        let lines = export.render(own.clone())?;
        let last = lines.last().ok_or("no line")?;
        let expected = [&expected[..], &["OK"]].concat();
        assert_eq!(kinds(&lines), expected, "{from} {to}: {last}");
    }
    Ok(())
}

#[test]
fn a_long_range_has_to_be_asked_in_parts() -> TestResult {
    let log = written()?.read()?;
    let authority = log.authority.as_ref().map_err(|error| *error)?;
    let stored = log.unchecked()?;
    let job = |from, to, next_sequence| -> TestResult<_> {
        let end = AuditChainCursor {
            next_sequence,
            ..AuditChainCursor::genesis()
        };
        let range = AuditRange::new(from, to)?;
        let job = ExportJob::new(Arc::clone(&stored), range, &authority.checkpoints, end);
        Ok(job.map(|job| job.memory_bytes()))
    };
    let line = u64::try_from(MAX_AUDIT_EVENT_BYTES + MAX_ADMIN_OUTPUT_LINE_BYTES)?;
    // With the event of the export itself, and with room for the last line.
    assert_eq!(job(5, u64::MAX, 6_004)?, Ok(6_001 * line));
    assert_eq!(job(5, u64::MAX, 6_005)?, Err(RuntimeError::LimitExceeded));
    assert_eq!(job(5, 6_004, 60_000)?, Ok(6_001 * line));
    assert_eq!(job(5, 6_005, 60_000)?, Err(RuntimeError::LimitExceeded));
    assert_eq!(job(100, 109, 60_000)?, Ok(11 * line));
    // The checkpoints before the first event count as well.
    assert_eq!(job(4, 5, 10)?, Ok(4 * line));
    assert_eq!(job(20, 30, 10)?, Ok(line));
    Ok(())
}

#[test]
fn a_changed_log_is_not_exported() -> TestResult {
    let mut scribe = written()?;
    let log = scribe.read()?;
    let authority = log.authority.as_ref().map_err(|error| *error)?;
    let end = scribe.place;
    let export = |log: &Log, from, to| -> TestResult<_> {
        let range = AuditRange::new(from, to)?;
        let job = ExportJob::new(log.unchecked()?, range, &authority.checkpoints, end)?;
        Ok(job.run().err())
    };
    assert_eq!(export(&log, 0, 9)?, None);

    let command = signed_command("TIME")?;
    let last = scribe.events.pop().ok_or("no event")?;
    let place = AuditChainCursor {
        previous_event_hash: last.link().previous_event_hash,
        next_sequence: last.link().audit_sequence,
    };
    let other = audit_event_at(&audit_key(), place, Observed, &command, 100)?;
    // The last event is gone, is another one, or its signature is wrong.
    for change in [None, Some(AuditEvent::Admin(other)), Some(forged(&last)?)] {
        scribe.events.truncate(4);
        scribe.events.extend(change);
        let changed = Log::with_rows(scribe.rows()?)?;
        assert_eq!(export(&changed, 0, 9)?, DAMAGED);
        assert_eq!(export(&changed, 5, u64::MAX)?, DAMAGED);
        assert_eq!(export(&changed, 0, 8)?, None);
    }

    // The signature of the second checkpoint is wrong.
    let mut bytes = scribe.checkpoints.pop().ok_or("no checkpoint")?.encode();
    *bytes.last_mut().ok_or("no signature")? ^= 1;
    let forged = AdminAuditCheckpoint::decode_exact(&bytes)?;
    scribe.checkpoints.push(forged);
    let changed = Log::with_rows(scribe.rows()?)?;
    assert_eq!(export(&changed, 3, 8)?, DAMAGED);
    assert_eq!(export(&changed, 0, 2)?, None);
    Ok(())
}
