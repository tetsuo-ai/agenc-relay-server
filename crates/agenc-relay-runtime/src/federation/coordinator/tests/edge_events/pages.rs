#![forbid(unsafe_code)]

//! Rows of the outbox that are read back are sent only if they are the events that the
//! coordinator knows.

use agenc_relay_storage::ReadRecord;

use super::*;
use crate::bridge::{StorageReadCompletionMessage, StorageReadId};

/// An edge that waits for the page with its first two events.
async fn awaiting_page() -> TestResult<(Outbox, StorageReadCompletionMessage)> {
    let mut outbox = Outbox::with_rows(2)?;
    outbox.deliver(0..2)?;
    outbox.connect()?;
    outbox.resume(1, DeliveryCursor::Empty)?;
    let resumed = outbox.next_frame().await?;
    assert!(matches!(resumed, FederationFrame::ResumeOk { .. }));
    let page = outbox.core.next_storage_read().await?;
    assert!(outbox.coordinator.owns_storage_read(page.read_id));
    Ok((outbox, page))
}

impl Outbox {
    fn complete(&mut self, page: StorageReadCompletionMessage) -> TestResult {
        let context = self.core.context_mut()?;
        self.coordinator.storage_read_completed(context, page);
        Ok(())
    }

    fn sealed(&self, key: StoredKey, row: &OutboxEventRecord) -> TestResult<ReadRecord> {
        let table = TableId::EdgeOutbox;
        let row = value(row)?.encode()?;
        let sealed_record = self.core.seal_row_for_test(table, &key, &row)?;
        Ok(ReadRecord {
            table,
            key,
            sealed_record,
        })
    }
}

/// Changes the page with the first two events.
type Fault = fn(&mut Outbox, &mut Vec<ReadRecord>) -> TestResult;

#[tokio::test]
async fn a_page_that_is_not_what_the_edge_has_missed_ends_the_link() -> TestResult {
    let faults: [(&str, Fault); 7] = [
        ("no rows", |_, rows| {
            rows.clear();
            Ok(())
        }),
        ("a missing row", |_, rows| {
            rows.remove(0);
            Ok(())
        }),
        ("a row that does not open", |_, rows| {
            rows.first_mut().ok_or("row")?.sealed_record = vec![0xAB; 64];
            Ok(())
        }),
        ("a row under the key of another edge", |outbox, rows| {
            let key = outbox_key(STRANGER, 1, 0)?;
            *rows.first_mut().ok_or("row")? = outbox.sealed(key, &row(0)?)?;
            Ok(())
        }),
        ("a row of another generation", |outbox, _| {
            outbox.state()?.projection_generation = 5;
            Ok(())
        }),
        ("an event with another name", |outbox, _| {
            let known = outbox.state()?.outbox.unacked.front_mut();
            known.ok_or("event")?.1 = event_id(9);
            Ok(())
        }),
        ("an event of another size", |outbox, _| {
            let known = outbox.state()?.outbox.unacked.front_mut();
            known.ok_or("event")?.2 += 1;
            Ok(())
        }),
    ];
    for (name, fault) in faults {
        let (mut outbox, mut page) = awaiting_page().await?;
        let rows = page.result.as_mut().map_err(|error| format!("{error:?}"))?;
        assert_eq!(rows.records.len(), 2);
        fault(&mut outbox, &mut rows.records)?;
        outbox.complete(page)?;
        assert!(outbox.state()?.live.is_none(), "{name}");
        assert_eq!(outbox.coordinator.counters().violations, 1, "{name}");
        assert_eq!(outbox.coordinator.counters().events_sent, 0, "{name}");
    }
    Ok(())
}

#[tokio::test]
async fn a_page_that_cannot_be_read_ends_the_link() -> TestResult {
    let (mut outbox, mut page) = awaiting_page().await?;
    page.result = Err(StorageError::Unavailable);
    outbox.complete(page)?;
    assert!(outbox.state()?.live.is_none());
    assert_eq!(outbox.state()?.outbox.unacked.len(), 2);
    Ok(())
}

#[tokio::test]
async fn a_page_for_a_link_that_has_ended_is_dropped() -> TestResult {
    let (mut outbox, page) = awaiting_page().await?;
    let closed = closed(outbox.link.get(), PEER);
    outbox
        .coordinator
        .inbound(outbox.core.context_mut()?, closed);
    outbox.connect()?;
    outbox.resume(1, DeliveryCursor::Empty)?;
    outbox.complete(page)?;
    assert_eq!(outbox.coordinator.counters().events_sent, 0);
    assert_eq!(outbox.next_events(2).await?, [0, 1]);
    Ok(())
}

#[tokio::test]
async fn the_events_wait_until_storage_has_room() -> TestResult {
    let mut outbox = Outbox::with_rows(2)?;
    outbox.deliver(0..2)?;
    outbox.connect()?;
    outbox.core.occupy_storage()?;
    outbox.resume(1, DeliveryCursor::Empty)?;
    assert_eq!(outbox.next_events(2).await?, [0, 1]);
    assert_eq!(outbox.coordinator.counters().violations, 0);
    Ok(())
}

#[tokio::test]
async fn nothing_is_read_twice() -> TestResult {
    let (mut outbox, page) = awaiting_page().await?;
    outbox.coordinator.continue_work(outbox.core.context_mut()?);
    assert!(outbox.coordinator.owns_storage_read(page.read_id));
    let foreign = StorageReadCompletionMessage {
        read_id: StorageReadId::new(u64::MAX),
        result: Err(StorageError::Unavailable),
    };
    assert!(!outbox.coordinator.owns_storage_read(foreign.read_id));
    outbox.complete(page)?;
    assert_eq!(outbox.next_events(2).await?, [0, 1]);
    assert_eq!(outbox.coordinator.counters().events_sent, 2);
    Ok(())
}

fn decoded(row: &OutboxEventRecord, key: &StoredKey) -> TestResult<Result<(), RuntimeError>> {
    Ok(outbox::decode_row(key, &value(row)?).map(|_| ()))
}

#[test]
fn a_row_under_another_key_is_refused() -> TestResult {
    let row = row(0)?;
    assert_eq!(decoded(&row, &outbox_key(PEER, 1, 0)?)?, Ok(()));
    for foreign in [
        outbox_key(STRANGER, 1, 0)?,
        outbox_key(PEER, 2, 0)?,
        outbox_key(PEER, 1, 1)?,
    ] {
        assert_eq!(decoded(&row, &foreign)?, Err(stale_state()));
    }
    Ok(())
}

#[test]
fn a_row_that_contradicts_its_event_is_refused() -> TestResult {
    let (good, key) = (row(0)?, outbox_key(PEER, 1, 0)?);
    let (mut other_name, mut other_object) = (good.clone(), good.clone());
    other_name.event_id = [9; 16];
    other_object.event_object_id = [9; 32];
    for forged in [other_name, other_object] {
        assert_eq!(decoded(&forged, &key)?, Err(stale_state()));
    }
    let undecodable = OutboxEventRecord {
        event_object: vec![1, 2, 3],
        ..good
    };
    assert_eq!(decoded(&undecodable, &key)?, Err(invalid_encoding()));
    Ok(())
}
