//! What a start reads and what it refuses.
#![forbid(unsafe_code)]

use agenc_relay_admin::AdminAuditPhase::{
    CommittedMutation, Intent, Observed, OutcomeFailure, OutcomeSuccess,
};
use agenc_relay_admin::AuditEvent;
use agenc_relay_storage::{PersistentRecordValue, StoredKey, TableId};

use super::super::*;
use super::chain::{commands, has_outcome};
use super::support::{
    DAMAGED, KEY_END, Log, Scribe, TestResult, audit_event_at, audit_key, checkpoint_row,
    event_row, rotation, row, signed_command,
};
use crate::state_core::durable::{audit_event_row, audit_key as audit_row_key};

#[test]
fn an_empty_log_begins_at_the_beginning() -> TestResult {
    let log = Scribe::new().read()?;
    let mut authority = log.authority?;
    assert!(authority.unfinished().is_none());
    let command = signed_command("VERSION")?;
    let event = authority.sign(&command, Observed, 100)?;
    assert_eq!(event.link().audit_sequence, 0);
    assert_eq!(event.link().previous_event_hash, [0; 32]);

    // It counts only when it is stored.
    let again = authority.sign(&command, Observed, 101)?;
    assert_eq!(again.link().audit_sequence, 0);
    authority.event_stored(&again)?;
    let next = authority.sign(&command, Observed, 101)?;
    assert_eq!(next.link().audit_sequence, 1);
    assert_eq!(next.link().previous_event_hash, again.hash());
    assert_eq!(authority.event_stored(&event).err(), DAMAGED);
    Ok(())
}

/// Every command, with all events that a relay writes for it. Between them, the stopped relay got
/// a new key for its logins.
#[test]
fn a_start_goes_on_where_the_log_ended() -> TestResult {
    let mut scribe = Scribe::new();
    for (number, (command, first)) in commands().into_iter().enumerate() {
        let Some(first) = first else { continue };
        scribe.tell(&command, &[first])?;
        if has_outcome(&command) {
            let outcome = [OutcomeSuccess, OutcomeFailure][number % 2];
            scribe.tell(&command, &[outcome])?;
        }
        scribe.second += 1;
        if let step @ (0 | 1) = number.wrapping_sub(8) {
            scribe.maintain(step)?;
        }
    }
    let authority = scribe.read()?.authority?;
    assert!(authority.unfinished().is_none());
    let next = authority.sign(&signed_command("VERSION")?, Observed, scribe.second)?;
    assert_eq!(next.link().audit_sequence, scribe.place.next_sequence);
    assert_eq!(
        next.link().previous_event_hash,
        scribe.place.previous_event_hash
    );
    Ok(())
}

#[test]
fn a_start_finds_the_action_without_an_outcome() -> TestResult {
    let mut scribe = Scribe::new();
    scribe.tell("VERSION", &[Observed])?;
    scribe.tell("BACKUP CREATE :weekly", &[Intent])?;
    let mut authority = scribe.read()?.authority?;
    let intent = authority.unfinished().ok_or("no action")?.clone();
    assert_eq!(intent.link(), scribe.events[1].link());

    // Nothing else can come before the outcome.
    let command = signed_command("VERSION")?;
    assert_eq!(authority.sign(&command, Observed, 100).err(), DAMAGED);
    let [step, _] = rotation()?;
    assert!(authority.maintenance_event(step, 7, 100).is_err());
    let outcome = authority.sign(&intent.tbs().command, OutcomeFailure, 100)?;
    authority.event_stored(&outcome)?;
    assert!(authority.unfinished().is_none());

    // In a finished log it is no trouble that the relay was stopped by a command.
    let mut scribe = Scribe::new();
    scribe.tell("DIE :move", &[Intent])?;
    assert!(scribe.read()?.authority?.unfinished().is_none());
    Ok(())
}

#[test]
fn a_log_that_somebody_changed_is_refused() -> TestResult {
    let mut scribe = Scribe::new();
    scribe.tell("VERSION", &[Observed; 4])?;
    assert_eq!(scribe.read()?.refusal(), None);
    let rows = |events: &[AuditEvent]| -> TestResult<_> {
        let rows: TestResult<Vec<_>> = events.iter().map(event_row).collect();
        Ok(Log::with_rows(rows?)?.refusal())
    };

    // An event is gone.
    for missing in 0..3 {
        let mut events = scribe.events.clone();
        events.remove(missing);
        assert_eq!(rows(&events)?, DAMAGED, "{missing}");
    }
    // Another event is in the place of one.
    let command = signed_command("TIME")?;
    let place = |event: &AuditEvent| AuditChainCursor {
        previous_event_hash: event.link().previous_event_hash,
        next_sequence: event.link().audit_sequence,
    };
    for changed in 0..3 {
        let mut events = scribe.events.clone();
        let place = place(&events[changed]);
        let other = audit_event_at(&audit_key(), place, Observed, &command, 100)?;
        events[changed] = AuditEvent::Admin(other);
        assert_eq!(rows(&events)?, DAMAGED, "{changed}");
    }
    // Somebody else signed the last event, or the key did when it did not count.
    let place = place(&scribe.events[3]);
    let foreign = SigningKey::from_seed(&[99; 64]);
    for (key, second, is_good) in [
        (&audit_key(), 50, true),
        (&audit_key(), KEY_END - 1, true),
        (&foreign, 100, false),
        (&audit_key(), 49, false),
        (&audit_key(), KEY_END, false),
    ] {
        let mut events = scribe.events.clone();
        events[3] = AuditEvent::Admin(audit_event_at(key, place, Observed, &command, second)?);
        let refusal = if is_good { None } else { DAMAGED };
        assert_eq!(rows(&events)?, refusal, "{second}");
    }
    Ok(())
}

#[test]
fn a_signature_is_checked_and_not_only_who_made_it() -> TestResult {
    let mut scribe = Scribe::new();
    scribe.tell("VERSION", &[Observed])?;
    let event = scribe.events.first().ok_or("no event")?;
    let (key, _) = audit_event_row(event)?;
    let mut bytes = event.encode();
    let last = bytes.last_mut().ok_or("no signature")?;
    *last ^= 1;
    let value = PersistentRecordValue::new(TableId::Audit, 1, 1, 0, None, Vec::new(), bytes)?;
    let rows = vec![row(TableId::Audit, key, &value)?];
    assert_eq!(Log::with_rows(rows)?.refusal(), DAMAGED);
    Ok(())
}

/// The row says a few things about its event that nothing else checks.
#[test]
fn a_row_fits_the_event_in_it() -> TestResult {
    let mut scribe = Scribe::new();
    scribe.tell("VERSION", &[Observed])?;
    let event = scribe.events.first().ok_or("no event")?.encode();
    let zero = || audit_row_key(0);
    let expiry = Some(500);
    let rows: [(StoredKey, u16, u64, u64, Option<u64>, bool); 6] = [
        (zero()?, 1, 1, 0, None, true),
        // Another number, kind, revision or generation, or an end of its time.
        (audit_row_key(1)?, 1, 1, 0, None, false),
        (zero()?, 2, 1, 0, None, false),
        (zero()?, 1, 2, 0, None, false),
        (zero()?, 1, 1, 1, None, false),
        (zero()?, 1, 1, 0, expiry, false),
    ];
    for (key, kind, revision, generation, expires_at, is_good) in rows {
        let body = event.clone();
        let table = TableId::Audit;
        let value = PersistentRecordValue::new(
            table,
            kind,
            revision,
            generation,
            expires_at,
            Vec::new(),
            body,
        )?;
        let refusal = Log::with_rows(vec![row(table, key, &value)?])?.refusal();
        assert_eq!(
            refusal,
            if is_good { None } else { DAMAGED },
            "{kind} {revision}"
        );
    }
    Ok(())
}

#[test]
fn checkpoints_take_the_place_of_old_events() -> TestResult {
    let mut scribe = Scribe::new();
    scribe.tell("VERSION", &[Observed; 7])?;
    let whole = scribe.events.clone();
    scribe.cut(3)?;
    scribe.cut(5)?;
    let authority = scribe.read()?.authority?;
    let next = authority.sign(&signed_command("VERSION")?, Observed, 100)?;
    assert_eq!(next.link().audit_sequence, 7);

    let rows = |events: &[AuditEvent], checkpoints: &[AdminAuditCheckpoint]| -> TestResult<_> {
        let events = events.iter().map(event_row);
        let rows: TestResult<Vec<_>> = events
            .chain(checkpoints.iter().map(checkpoint_row))
            .collect();
        Ok(Log::with_rows(rows?)?.refusal())
    };
    let (events, checkpoints) = (&scribe.events, &scribe.checkpoints);
    assert_eq!(rows(events, checkpoints)?, None);
    // A deleted event is back, or one more is gone.
    assert_eq!(rows(&whole, checkpoints)?, DAMAGED);
    assert_eq!(rows(&whole[4..], checkpoints)?, DAMAGED);
    assert_eq!(rows(&whole[6..], checkpoints)?, DAMAGED);
    // A checkpoint is gone.
    assert_eq!(rows(events, &checkpoints[..1])?, DAMAGED);
    assert_eq!(rows(events, &checkpoints[1..])?, DAMAGED);
    assert_eq!(rows(events, &[])?, DAMAGED);
    // All events can be gone.
    assert_eq!(rows(&[], checkpoints)?, None);
    Ok(())
}

#[test]
fn a_checkpoint_follows_on_the_one_before_it() -> TestResult {
    let mut scribe = Scribe::new();
    scribe.tell("VERSION", &[Observed; 5])?;
    scribe.cut(2)?;
    scribe.cut(4)?;
    let foreign = SigningKey::from_seed(&[99; 64]);
    let own = audit_key();
    type Change = fn(&mut AdminAuditCheckpointTbs);
    let changes: [(&str, &SigningKey, Change, bool); 6] = [
        ("nothing", &own, |_| (), true),
        ("number", &own, |tbs| tbs.checkpoint_sequence = 2, false),
        (
            "hash",
            &own,
            |tbs| tbs.previous_checkpoint_hash = [7; 32],
            false,
        ),
        (
            "first event",
            &own,
            |tbs| {
                tbs.deleted_first_sequence = 1;
                tbs.deleted_count = 3;
            },
            false,
        ),
        ("key", &foreign, |_| (), false),
        ("time", &own, |tbs| tbs.created_at = KEY_END, false),
    ];
    for (what, key, change, is_good) in changes {
        let [first, second] = scribe.checkpoints.as_slice() else {
            return Err("two checkpoints".into());
        };
        let mut tbs = *second.tbs();
        change(&mut tbs);
        tbs.audit_key_fingerprint = key.public_key().fingerprint();
        let second = AdminAuditCheckpoint::sign(tbs, key)?;
        let mut rows = vec![checkpoint_row(first)?, checkpoint_row(&second)?];
        for event in &scribe.events {
            rows.push(event_row(event)?);
        }
        let refusal = Log::with_rows(rows)?.refusal();
        assert_eq!(refusal, if is_good { None } else { DAMAGED }, "{what}");
    }
    Ok(())
}

#[test]
fn a_key_signs_only_while_it_counts() -> TestResult {
    let log = Scribe::new().read()?;
    let command = signed_command("VERSION")?;
    let [step, _] = rotation()?;
    for (second, is_good) in [
        (49, false),
        (50, true),
        (KEY_END - 1, true),
        (KEY_END, false),
    ] {
        let authority = log.authority.as_ref().map_err(|error| *error)?;
        let event = authority.maintenance_event(step, 7, second);
        assert_eq!(event.is_ok(), is_good, "{second}");
        assert_eq!(authority.may_sign_at(second), is_good, "{second}");
        let signed = authority.sign(&command, Observed, second);
        assert_eq!(signed.is_ok(), is_good, "{second}");
    }
    Ok(())
}

#[test]
fn nothing_is_signed_that_the_next_start_would_refuse() -> TestResult {
    let authority = Scribe::new().read()?.authority?;
    for (command, first) in commands() {
        let signed = signed_command(&command)?;
        for phase in [CommittedMutation, Intent, OutcomeSuccess, Observed] {
            let event = authority.sign(&signed, phase, 100);
            assert_eq!(event.is_ok(), first == Some(phase), "{command} {phase:?}");
        }
    }
    Ok(())
}

/// The event of a step of the stopped relay names the generations of the state around it.
#[test]
fn a_maintenance_event_comes_with_its_row() -> TestResult {
    let mut scribe = Scribe::new();
    scribe.tell("VERSION", &[Observed])?;
    let log = scribe.read()?;
    let authority = log.authority.as_ref().map_err(|error| *error)?;
    let [step, _] = rotation()?;
    let (event, stored) = authority.maintenance_event(step, 41, 100)?;
    let position = event.tbs().position;
    assert_eq!(position.audit_sequence(), 1);
    assert_eq!(position.preceding_state_generation(), 41);
    assert_eq!(position.resulting_state_generation(), 42);
    assert_eq!(
        position.previous_event_hash(),
        scribe.place.previous_event_hash
    );
    assert_eq!(event.tbs().transition, step);
    let (key, _) = audit_event_row(&AuditEvent::Maintenance(event))?;
    assert!(stored.table() == TableId::Audit && *stored.key() == key);
    assert!(authority.maintenance_event(step, u64::MAX, 100).is_err());
    Ok(())
}
