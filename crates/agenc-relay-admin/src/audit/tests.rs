use agenc_relay_types::{
    DatabaseId, NetworkId, OperatorId, RecoveryEpoch, ServerId, ServerIncarnation,
};

use super::event::MAX_EVENT_TBS_BYTES;
use super::*;
use crate::{
    AdminCommandTbs, AdminReply, AdminSessionId, AuditRange, MAX_ADMIN_COMMAND_BYTES,
    MAX_ADMIN_OUTPUT_LINE_BYTES, MAX_AUDIT_EXPORT_BYTES, SignedCommand,
};

const RELAY: RelayIdentity = RelayIdentity {
    network_id: NetworkId::from_bytes([1; 32]),
    server_id: ServerId::from_bytes([2; 16]),
};
/// Where the audit sequence of an administration event is in its content.
const SEQUENCE_OFFSET: usize = 34;

fn audit_key() -> SigningKey {
    SigningKey::from_seed(&[11; 64])
}

fn operator_key() -> SigningKey {
    SigningKey::from_seed(&[12; 64])
}

fn command(text: &str, confirmation_token_hash: Option<[u8; 32]>) -> SignedCommand {
    let tbs = AdminCommandTbs {
        relay: RELAY,
        session_id: AdminSessionId::from_bytes([3; 32]),
        counter: 0x0405,
        confirmation_token_hash,
        command: text.to_owned(),
    };
    SignedCommand {
        operator_id: OperatorId::from_bytes([6; 16]),
        operator_key_fingerprint: operator_key().public_key().fingerprint(),
        signature: tbs.sign(&operator_key()).unwrap(),
        tbs,
    }
}

fn admin_tbs(cursor: AuditChainCursor) -> AdminAuditEventTbs {
    AdminAuditEventTbs {
        audit_key_fingerprint: audit_key().public_key().fingerprint(),
        audit_sequence: cursor.next_sequence,
        created_at: 1_700_000_000,
        phase: AdminAuditPhase::Observed,
        previous_event_hash: cursor.previous_event_hash,
        command: command("STATS RUNTIME", None),
    }
}

fn admin_event(cursor: AuditChainCursor) -> AuditEvent {
    AuditEvent::Admin(AdminAuditEvent::sign(admin_tbs(cursor), &audit_key()).unwrap())
}

fn maintenance_tbs(cursor: AuditChainCursor) -> MaintenanceAuditEventTbs {
    let state = |generation, id, previous, previous_id| {
        MaintenanceKeyState::new(generation, [id; 32], previous, [previous_id; 32], 0).unwrap()
    };
    MaintenanceAuditEventTbs {
        scope: MaintenanceAuditScope {
            relay: RELAY,
            database_instance_id: DatabaseId::from_bytes([3; 16]),
            server_incarnation: ServerIncarnation::from_bytes([4; 16]),
            recovery_epoch: RecoveryEpoch::from_bytes([5; 16]),
        },
        audit_key_fingerprint: audit_key().public_key().fingerprint(),
        position: MaintenanceAuditPosition::new(
            cursor.next_sequence,
            1_700_000_001,
            10,
            11,
            cursor.previous_event_hash,
        )
        .unwrap(),
        transition: MaintenanceTransition::new(
            MaintenanceOperation::LoginIndexRotateStart,
            state(5, 11, 0, 0),
            state(6, 12, 5, 11),
        )
        .unwrap(),
    }
}

fn maintenance_event(cursor: AuditChainCursor) -> AuditEvent {
    let event = MaintenanceAuditEvent::sign(maintenance_tbs(cursor), &audit_key()).unwrap();
    AuditEvent::Maintenance(event)
}

fn checkpoint_tbs(number: u64, first: u64, last: u64) -> AdminAuditCheckpointTbs {
    AdminAuditCheckpointTbs {
        relay: RELAY,
        audit_key_fingerprint: audit_key().public_key().fingerprint(),
        checkpoint_sequence: number,
        created_at: 1_700_000_002,
        deleted_first_sequence: first,
        deleted_last_sequence: last,
        deleted_count: last - first + 1,
        deleted_last_event_hash: [8; 32],
        next_retained_sequence: last + 1,
        previous_checkpoint_hash: if number == 0 { [0; 32] } else { [9; 32] },
    }
}

fn checkpoint(number: u64, first: u64, last: u64) -> AdminAuditCheckpoint {
    AdminAuditCheckpoint::sign(checkpoint_tbs(number, first, last), &audit_key()).unwrap()
}

/// Events with the numbers from `first` on that name each other. The second one is maintenance.
fn chain(first: u64, count: usize) -> Vec<AuditEvent> {
    let mut cursor = AuditChainCursor {
        previous_event_hash: if first == 0 { [0; 32] } else { [8; 32] },
        next_sequence: first,
    };
    (0..count)
        .map(|index| {
            let event = if index == 1 {
                maintenance_event(cursor)
            } else {
                admin_event(cursor)
            };
            cursor = cursor.advance(event.link()).unwrap();
            event
        })
        .collect()
}

#[test]
fn an_administration_event_has_a_fixed_layout() -> Result<(), AdminError> {
    let tbs = AdminAuditEventTbs {
        audit_sequence: 0x0102,
        previous_event_hash: [7; 32],
        phase: AdminAuditPhase::Intent,
        command: command("DIE :now", Some([5; 32])),
        ..admin_tbs(AuditChainCursor::genesis())
    };
    let encoded = tbs.encode();
    let expected = [
        [0, 1].as_slice(),
        &audit_key().public_key().fingerprint(),
        &0x0102_u64.to_be_bytes(),
        &1_700_000_000_u64.to_be_bytes(),
        &[2],
        &[7; 32],
        &[6; 16],
        &operator_key().public_key().fingerprint(),
        tbs.command.signature.as_bytes(),
        &tbs.command.tbs.encode(),
    ]
    .concat();
    assert_eq!(encoded, expected);
    assert_eq!(
        encoded[SEQUENCE_OFFSET..SEQUENCE_OFFSET + 8],
        [0, 0, 0, 0, 0, 0, 1, 2]
    );
    assert!(AdminAuditEventTbs::decode_exact(&encoded)? == tbs);

    let commandless = encoded.len() - "DIE :now".len();
    for length in 0..=commandless {
        assert!(
            AdminAuditEventTbs::decode_exact(&encoded[..length]).is_err(),
            "{length} bytes"
        );
    }
    let mut maintenance = encoded;
    maintenance[1] = 2;
    assert!(AdminAuditEventTbs::decode_exact(&maintenance).is_err());
    Ok(())
}

#[test]
fn every_phase_has_a_number() -> Result<(), AdminError> {
    for (phase, number) in [
        (AdminAuditPhase::CommittedMutation, 1),
        (AdminAuditPhase::Intent, 2),
        (AdminAuditPhase::OutcomeSuccess, 3),
        (AdminAuditPhase::OutcomeFailure, 4),
        (AdminAuditPhase::Observed, 5),
    ] {
        let tbs = AdminAuditEventTbs {
            phase,
            ..admin_tbs(AuditChainCursor::genesis())
        };
        let mut encoded = tbs.encode();
        assert_eq!(encoded[50], number);
        assert!(AdminAuditEventTbs::decode_exact(&encoded)? == tbs);
        for unknown in [0, 6] {
            encoded[50] = unknown;
            assert_eq!(
                AdminAuditEventTbs::decode_exact(&encoded).err(),
                Some(AdminError::Audit)
            );
        }
    }
    Ok(())
}

#[test]
fn a_checkpoint_has_a_fixed_layout_and_numbers_that_fit() -> Result<(), AdminError> {
    let tbs = checkpoint_tbs(3, 10, 14);
    let encoded = tbs.encode();
    let expected = [
        [0, 1].as_slice(),
        &[1; 32],
        &[2; 16],
        &audit_key().public_key().fingerprint(),
        &3_u64.to_be_bytes(),
        &1_700_000_002_u64.to_be_bytes(),
        &10_u64.to_be_bytes(),
        &14_u64.to_be_bytes(),
        &5_u64.to_be_bytes(),
        &[8; 32],
        &15_u64.to_be_bytes(),
        &[9; 32],
    ]
    .concat();
    assert_eq!(encoded, expected);
    assert_eq!(AdminAuditCheckpointTbs::decode_exact(&encoded)?, tbs);
    for length in 0..encoded.len() {
        assert!(AdminAuditCheckpointTbs::decode_exact(&encoded[..length]).is_err());
    }
    assert!(AdminAuditCheckpointTbs::decode_exact(&[encoded.as_slice(), &[0]].concat()).is_err());
    let mut layout = encoded;
    layout[1] = 2;
    assert!(AdminAuditCheckpointTbs::decode_exact(&layout).is_err());

    let last = checkpoint_tbs(1, u64::MAX - 1, u64::MAX - 1);
    assert!(AdminAuditCheckpoint::sign(last, &audit_key()).is_ok());
    for contradiction in [
        AdminAuditCheckpointTbs {
            deleted_first_sequence: 11,
            ..tbs
        },
        AdminAuditCheckpointTbs {
            deleted_last_sequence: 13,
            ..tbs
        },
        AdminAuditCheckpointTbs {
            deleted_count: 4,
            ..tbs
        },
        AdminAuditCheckpointTbs {
            next_retained_sequence: 16,
            ..tbs
        },
        // Nothing deleted.
        AdminAuditCheckpointTbs {
            deleted_first_sequence: 15,
            deleted_count: 0,
            ..tbs
        },
        // More than there can be.
        AdminAuditCheckpointTbs {
            deleted_last_sequence: u64::MAX,
            next_retained_sequence: 0,
            ..tbs
        },
        // The first checkpoint has none before it.
        AdminAuditCheckpointTbs {
            checkpoint_sequence: 0,
            ..tbs
        },
    ] {
        assert_eq!(
            AdminAuditCheckpointTbs::decode_exact(&contradiction.encode()),
            Err(AdminError::Audit),
            "{contradiction:?}"
        );
        assert_eq!(
            AdminAuditCheckpoint::sign(contradiction, &audit_key()).err(),
            Some(AdminError::Audit)
        );
    }
    Ok(())
}

/// Checks what holds for a record of any kind.
fn check_record<T: AuditContent + Clone + PartialEq>(tbs: T) -> Result<(), AdminError> {
    let public = audit_key().public_key();
    let record = AuditRecord::sign(tbs.clone(), &audit_key())?;
    record.verify(RELAY, &public)?;

    // Another signature over the same content is just as good.
    let again = AuditRecord::sign(tbs.clone(), &audit_key())?;
    again.verify(RELAY, &public)?;
    assert!(record.tbs() == again.tbs());
    assert_eq!(record.hash(), again.hash());
    assert_ne!(record.encode(), again.encode());

    // A stored record keeps the signature that it was stored with.
    let encoded = record.encode();
    let read = AuditRecord::<T>::decode_exact(&encoded)?;
    read.verify(RELAY, &public)?;
    assert!(*read.tbs() == tbs);
    assert_eq!(read.hash(), record.hash());
    assert_eq!(read.encode(), encoded);

    for wrong_relay in [
        RelayIdentity {
            network_id: NetworkId::from_bytes([9; 32]),
            ..RELAY
        },
        RelayIdentity {
            server_id: ServerId::from_bytes([9; 16]),
            ..RELAY
        },
    ] {
        assert_eq!(
            read.verify(wrong_relay, &public),
            Err(AdminError::Audit),
            "another relay"
        );
    }
    assert_eq!(
        read.verify(RELAY, &operator_key().public_key()),
        Err(AdminError::Signature),
        "another key"
    );
    // A key that the content does not name can neither sign the record nor have signed it.
    let other_key = operator_key();
    let signed_by_other = AuditRecord {
        tbs: tbs.clone(),
        hash: record.hash(),
        signature: sign(&other_key, T::DOMAIN, &record.hash()).unwrap(),
    };
    assert_eq!(
        signed_by_other.verify(RELAY, &other_key.public_key()),
        Err(AdminError::Signature)
    );
    assert_eq!(
        AuditRecord::sign(tbs, &other_key).err(),
        Some(AdminError::Signature)
    );
    let mut forged = encoded.clone();
    *forged.last_mut().unwrap() ^= 1;
    assert_eq!(
        AuditRecord::<T>::decode_exact(&forged)?.verify(RELAY, &public),
        Err(AdminError::Signature),
        "a changed signature"
    );
    // A record that lost its end. The signature is then made of the wrong bytes.
    for length in [0, 1, SIGNATURE_BYTES, encoded.len() - 1] {
        let short = AuditRecord::<T>::decode_exact(&encoded[..length]);
        assert!(
            short
                .and_then(|record| record.verify(RELAY, &public))
                .is_err()
        );
    }
    Ok(())
}

#[test]
fn records_of_every_kind_are_signed_by_the_key_that_they_name() -> Result<(), AdminError> {
    let cursor = AuditChainCursor::genesis();
    check_record(admin_tbs(cursor))?;
    check_record(maintenance_tbs(cursor))?;
    check_record(checkpoint_tbs(0, 0, 4))
}

#[test]
fn a_changed_content_does_not_verify() -> Result<(), AdminError> {
    let public = audit_key().public_key();
    let record = AdminAuditEvent::sign(admin_tbs(AuditChainCursor::genesis()), &audit_key())?;
    let encoded = record.encode();
    // A sequence, a time, a hash, an operator, the signature of the operator, and the command.
    for offset in [
        SEQUENCE_OFFSET,
        42,
        60,
        90,
        200,
        encoded.len() - SIGNATURE_BYTES - 1,
    ] {
        let mut changed = encoded.clone();
        changed[offset] ^= 1;
        assert_eq!(
            AdminAuditEvent::decode_exact(&changed)?.verify(RELAY, &public),
            Err(AdminError::Signature),
            "offset {offset}"
        );
    }
    Ok(())
}

#[test]
fn a_signature_holds_for_one_kind_of_record() -> Result<(), AdminError> {
    let public = audit_key().public_key();
    let tbs = maintenance_tbs(AuditChainCursor::genesis());
    let hash = *maintenance_hash(&tbs.encode())?.as_bytes();
    for (domain, accepted) in [
        (SignatureDomain::MaintenanceAuditEvent, true),
        (SignatureDomain::AdminAuditEvent, false),
        (SignatureDomain::AdminAuditCheckpoint, false),
    ] {
        let signature = sign(&audit_key(), domain, &hash).map_err(|_| AdminError::Entropy)?;
        let bytes = [tbs.encode().as_slice(), signature.as_bytes()].concat();
        assert_eq!(
            MaintenanceAuditEvent::decode_exact(&bytes)?
                .verify(RELAY, &public)
                .is_ok(),
            accepted
        );
    }
    Ok(())
}

fn maintenance_hash(encoded: &[u8]) -> Result<StorageDigest, AdminError> {
    MaintenanceAuditEventTbs::hash(encoded).map_err(|_| AdminError::Audit)
}

#[test]
fn hashes_are_pinned() {
    // The hashes link the log, so a change of a label or a layout has to be deliberate.
    let hex =
        |bytes: [u8; 32]| -> String { bytes.iter().map(|byte| format!("{byte:02x}")).collect() };
    let maintenance = MaintenanceAuditEventTbs {
        audit_key_fingerprint: [7; 32],
        ..maintenance_tbs(AuditChainCursor::genesis())
    };
    assert_eq!(
        hex(*maintenance_hash(&maintenance.encode()).unwrap().as_bytes()),
        "68167a00dce345433dc708990392a6208cc879ab01941327c3c8407fcd6c6a43"
    );
    let checkpoint = AdminAuditCheckpointTbs {
        audit_key_fingerprint: [7; 32],
        ..checkpoint_tbs(0, 0, 4)
    };
    assert_eq!(
        hex(*AdminAuditCheckpointTbs::hash(&checkpoint.encode())
            .unwrap()
            .as_bytes()),
        "0959ebfb0088bf97658f998f82541a484b1193050282a7d8d6cbad7345ebfcbc"
    );
    let event = AdminAuditEventTbs {
        audit_key_fingerprint: [7; 32],
        command: SignedCommand {
            operator_key_fingerprint: [4; 32],
            signature: Signature::from_slice(&[5; SIGNATURE_BYTES]).unwrap(),
            ..command("STATS RUNTIME", None)
        },
        ..admin_tbs(AuditChainCursor::genesis())
    };
    assert_eq!(
        hex(*AdminAuditEventTbs::hash(&event.encode())
            .unwrap()
            .as_bytes()),
        "c2c105c1bbc41439344904fe696c40a71f8f5d1fb6c2b2011c9c498390055cbb"
    );
}

#[test]
fn the_longest_event_fits_and_one_byte_more_does_not() -> Result<(), AdminError> {
    let longest = AdminAuditEventTbs {
        command: command(&"A".repeat(MAX_ADMIN_COMMAND_BYTES), Some([5; 32])),
        ..admin_tbs(AuditChainCursor::genesis())
    };
    let content = longest.encode();
    assert_eq!(content.len(), MAX_EVENT_TBS_BYTES);
    assert_eq!(content.len(), 4_217);
    // The cryptography crate has the same limit.
    assert!(AdminAuditEventTbs::hash(&content).is_ok());
    assert!(AdminAuditEventTbs::hash(&[content.as_slice(), b"A"].concat()).is_err());

    let event = AuditEvent::Admin(AdminAuditEvent::sign(longest, &audit_key())?);
    let encoded = event.encode();
    assert_eq!(encoded.len(), MAX_AUDIT_EVENT_BYTES);
    assert_eq!(encoded.len(), 7_590);
    let line = AdminReply::Event(Box::new(event)).render("AUDIT");
    assert_eq!(line.len(), MAX_ADMIN_OUTPUT_LINE_BYTES);
    let read = AdminReply::parse(line.as_bytes(), Some("AUDIT"))?;
    assert!(matches!(read, AdminReply::Event(event) if event.encode() == encoded));
    let longer = line.replace("\r\n", "A\r\n");
    assert!(AdminReply::parse(longer.as_bytes(), Some("AUDIT")).is_err());

    let longer = AdminAuditEventTbs {
        command: command(&"A".repeat(MAX_ADMIN_COMMAND_BYTES + 1), Some([5; 32])),
        ..admin_tbs(AuditChainCursor::genesis())
    };
    assert_eq!(
        AdminAuditEvent::sign(longer, &audit_key()).err(),
        Some(AdminError::Audit)
    );
    Ok(())
}

#[test]
fn an_event_tells_its_kind_in_its_first_field() -> Result<(), AdminError> {
    let cursor = AuditChainCursor::genesis();
    for (event, kind, created_at) in [
        (admin_event(cursor), 1, 1_700_000_000),
        (maintenance_event(cursor), 2, 1_700_000_001),
    ] {
        let encoded = event.encode();
        let read = AuditEvent::decode_exact(&encoded)?;
        assert_eq!(read.encode(), encoded);
        assert_eq!((read.kind(), read.created_at()), (kind, created_at));
        assert_eq!(
            read.audit_key_fingerprint(),
            audit_key().public_key().fingerprint()
        );
        assert_eq!(read.link(), event.link());
        read.verify(RELAY, &audit_key().public_key())?;
        for other in [0, 3 - kind, 3] {
            let mut changed = encoded.clone();
            changed[..2].copy_from_slice(&other.to_be_bytes());
            assert_eq!(
                AuditEvent::decode_exact(&changed).err(),
                Some(AdminError::Audit),
                "{kind} read as {other}"
            );
        }
    }
    for short in [&[][..], &[0], &[0, 1], &[0, 2]] {
        assert_eq!(
            AuditEvent::decode_exact(short).err(),
            Some(AdminError::Audit)
        );
    }
    Ok(())
}

#[test]
fn a_chain_takes_events_in_order_only() -> Result<(), AdminError> {
    let events = chain(0, 4);
    let mut cursor = AuditChainCursor::genesis();
    for event in &events {
        cursor = cursor.advance(event.link())?;
    }
    assert_eq!(cursor.next_sequence, 4);
    assert_eq!(cursor.previous_event_hash, events[3].link().event_hash);

    // Twice, left out, with another past, and with another number.
    assert_eq!(cursor.advance(events[3].link()), Err(AdminError::Audit));
    let start = AuditChainCursor::genesis();
    assert_eq!(start.advance(events[1].link()), Err(AdminError::Audit));
    let other_past = AuditLink {
        previous_event_hash: [1; 32],
        ..events[0].link()
    };
    assert_eq!(start.advance(other_past), Err(AdminError::Audit));
    let other_number = AuditLink {
        audit_sequence: 1,
        ..events[0].link()
    };
    assert_eq!(start.advance(other_number), Err(AdminError::Audit));

    // A checkpoint stands for the events that it names.
    let checkpoint = AdminAuditCheckpointTbs {
        deleted_last_event_hash: events[1].link().event_hash,
        ..checkpoint_tbs(0, 0, 1)
    };
    let after = AuditChainCursor::after_checkpoint(&checkpoint);
    assert_eq!(
        after.advance(events[2].link())?.advance(events[3].link())?,
        cursor
    );

    let full = AuditChainCursor {
        previous_event_hash: [1; 32],
        next_sequence: u64::MAX,
    };
    let last = AuditLink {
        audit_sequence: u64::MAX,
        previous_event_hash: [1; 32],
        event_hash: [2; 32],
    };
    assert_eq!(full.advance(last), Err(AdminError::Audit));
    Ok(())
}

#[test]
fn an_export_shows_checkpoints_events_and_a_summary() -> Result<(), AdminError> {
    let checkpoints = [checkpoint(0, 0, 4), checkpoint(1, 5, 9)];
    let events = chain(10, 3);
    let lines = render_export(AuditRange::new(3, 20)?, 13, &checkpoints, &events)?;
    let replies: Vec<AdminReply> = lines
        .iter()
        .map(|line| AdminReply::parse(line.as_bytes(), Some("AUDIT")))
        .collect::<Result<_, _>>()?;
    assert!(matches!(
        replies.as_slice(),
        [
            AdminReply::Checkpoint(first),
            AdminReply::Checkpoint(second),
            AdminReply::Event(third),
            AdminReply::Event(fourth),
            AdminReply::Event(fifth),
            AdminReply::Done(summary),
        ] if first.encode() == checkpoints[0].encode()
            && second.encode() == checkpoints[1].encode()
            && third.encode() == events[0].encode()
            && fourth.encode() == events[1].encode()
            && fifth.encode() == events[2].encode()
            && summary == "2 checkpoints, 3 events"
    ));
    Ok(())
}

#[test]
fn an_export_covers_the_whole_range_or_fails() -> Result<(), AdminError> {
    // The log: 0 to 4 and 5 to 9 are deleted, 10 to 12 are there, 13 comes next.
    let old = checkpoint(0, 0, 4);
    let new = checkpoint(1, 5, 9);
    let both = [old.clone(), new.clone()];
    let events = chain(10, 3);
    let export = |from, to, checkpoints: &[AdminAuditCheckpoint], events: &[AuditEvent]| {
        render_export(AuditRange::new(from, to)?, 13, checkpoints, events).map(|lines| lines.len())
    };
    // Complete answers.
    assert_eq!(export(0, u64::MAX, &both, &events), Ok(6));
    assert_eq!(export(4, 5, &both, &[]), Ok(3));
    assert_eq!(export(2, 3, &both[..1], &[]), Ok(2));
    assert_eq!(export(5, 9, &both[1..], &[]), Ok(2));
    assert_eq!(export(9, 10, &both[1..], &events[..1]), Ok(3));
    assert_eq!(export(10, 12, &[], &events), Ok(4));
    assert_eq!(export(11, 11, &[], &events[1..2]), Ok(2));
    // Nothing is there yet.
    assert_eq!(export(13, 13, &[], &[]), Ok(1));
    assert_eq!(export(20, u64::MAX, &[], &[]), Ok(1));

    let swapped = [new, old.clone()];
    let overlapping = [old, checkpoint(1, 4, 9)];
    let twice = [events[0].clone(), events[0].clone()];
    let reversed = [events[1].clone(), events[0].clone()];
    let after_a_gap = [events[0].clone(), events[2].clone()];
    let no_events: &[AuditEvent] = &[];
    for (what, from, to, checkpoints, events) in [
        ("no records", 0, 12, &both[..0], no_events),
        ("a missing start", 0, 12, &both[1..], &events[..]),
        ("a missing middle", 0, 12, &both[..1], &events[..]),
        ("a missing end", 0, 12, &both[..], &events[..2]),
        ("only checkpoints", 0, 12, &both[..], no_events),
        ("only events", 9, 12, &both[..0], &events[..]),
        ("a gap", 10, 12, &both[..0], &after_a_gap[..]),
        (
            "a later event in place of a missing one",
            10,
            11,
            &both[..0],
            &after_a_gap[..],
        ),
        (
            "the wrong order of checkpoints",
            0,
            9,
            &swapped[..],
            no_events,
        ),
        (
            "checkpoints that overlap",
            0,
            9,
            &overlapping[..],
            no_events,
        ),
        (
            "the wrong order of events",
            10,
            11,
            &both[..0],
            &reversed[..],
        ),
        ("an event twice", 10, 11, &both[..0], &twice[..]),
        ("an event before the range", 11, 12, &both[..0], &events[..]),
        ("an event after the range", 10, 11, &both[..0], &events[..]),
        ("a checkpoint before the range", 5, 9, &both[..], no_events),
        ("a checkpoint after the range", 0, 4, &both[..], no_events),
        (
            "a checkpoint beside the range",
            10,
            12,
            &both[1..],
            &events[..],
        ),
        (
            "an event that is not there yet",
            13,
            13,
            &both[..0],
            &events[..1],
        ),
    ] {
        assert_eq!(
            export(from, to, checkpoints, events),
            Err(AdminError::Audit),
            "{what}"
        );
    }
    // The log ends after the last event that the caller knows of.
    assert_eq!(
        render_export(AuditRange::new(10, 12)?, 12, &[], &events).err(),
        Some(AdminError::Audit)
    );
    assert_eq!(
        render_export(AuditRange::new(10, 12)?, 14, &[], &events).map(|lines| lines.len()),
        Ok(4)
    );
    Ok(())
}

#[test]
fn an_export_has_a_limit() -> Result<(), AdminError> {
    // Only the number of an event matters here, so one signed event serves for all.
    let encoded = admin_event(AuditChainCursor::genesis()).encode();
    let events = |count: u64| -> Vec<AuditEvent> {
        (0..count)
            .map(|sequence| {
                let mut encoded = encoded.clone();
                encoded[SEQUENCE_OFFSET..SEQUENCE_OFFSET + 8]
                    .copy_from_slice(&sequence.to_be_bytes());
                AuditEvent::decode_exact(&encoded).unwrap()
            })
            .collect()
    };
    let limit = u64::try_from(MAX_AUDIT_EXPORT_RECORDS).unwrap();
    let range = AuditRange::new(0, u64::MAX)?;
    let lines = render_export(range, limit, &[], &events(limit))?;
    assert_eq!(lines.len(), MAX_AUDIT_EXPORT_RECORDS + 1);
    let bytes: usize = lines.iter().map(String::len).sum();
    assert!(u64::try_from(bytes).unwrap() <= MAX_AUDIT_EXPORT_BYTES);
    assert_eq!(
        render_export(range, limit + 1, &[], &events(limit + 1)).err(),
        Some(AdminError::Limit)
    );
    // Checkpoints count as well.
    assert_eq!(
        render_export(range, limit, &[checkpoint(0, 0, 4)], &events(limit)).err(),
        Some(AdminError::Limit)
    );
    Ok(())
}
