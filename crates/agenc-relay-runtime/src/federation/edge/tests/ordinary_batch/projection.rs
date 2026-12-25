#![forbid(unsafe_code)]

use super::*;

/// Tells the edge of the person that this is the session now.
fn display_name_changed(session: SessionRecord) -> ProjectedEvent {
    ProjectedEvent::DisplayNameChanged {
        display_name: session.display_name.clone(),
        view: SessionEventView {
            source: session.source_view(),
            channels: Vec::new(),
            home_projection: Some(session),
        },
    }
}

#[tokio::test]
async fn an_ordinary_prefix_coalesces_repeated_projection_keys_at_one_revision() -> TestResult {
    let mut fixture = PrefixFixture::new()?;
    for sequence in 0_u64..=1 {
        let mut record = fixture
            .edge
            .replica
            .session(fixture.recipient)
            .ok_or("session")?
            .clone();
        record.session_revision = Revision::new(sequence.checked_add(10).ok_or("revision")?)?;
        record.display_name = DisplayNameValue::prepare(&format!("Name {sequence}"))?;
        let event = display_name_changed(record);
        fixture.receive_event(sequence, sequence + 10, &event)?;
    }
    fixture.store().await?;
    assert_next_ack(&mut fixture.queue, 1).await?;
    let record = fixture
        .edge
        .replica
        .session(fixture.recipient)
        .ok_or("session")?;
    assert_eq!(record.session_revision, Revision::new(11)?);
    assert_eq!(record.display_name.as_str(), "Name 1");
    Ok(())
}

#[tokio::test]
async fn a_created_then_removed_projection_never_deletes_an_absent_durable_row() -> TestResult {
    let mut fixture = PrefixFixture::new()?;
    let channel_id = ChannelInstanceId::from_bytes([73; 16]);
    fixture.receive_event(
        0,
        10,
        &ProjectedEvent::ChannelVisible(ChannelDetailRecord {
            channel_id,
            name: ChannelNameValue::parse("#temporary")?,
            channel_revision: Revision::new(10)?,
            visibility: Visibility::Listed,
            persistence: PersistencePolicy::Ephemeral,
            simple_mode_bits: 4,
            history: HistoryPolicy::Off,
        }),
    )?;
    fixture.receive_event(
        1,
        11,
        &ProjectedEvent::ChannelHidden {
            channel_id,
            last_revision: Revision::new(10)?,
        },
    )?;
    fixture.store().await?;
    assert_next_ack(&mut fixture.queue, 1).await?;
    assert!(fixture.edge.replica.channel(channel_id).is_none());
    let key = agenc_relay_storage::federation_records::projection_entry_key(
        EDGE,
        1,
        agenc_relay_domain::federation::ProjectionKey::CHANNEL_DETAIL,
        channel_id.as_bytes(),
    )?;
    assert!(
        !fixture
            .core
            .context_mut()?
            .index()
            .holds(agenc_relay_storage::TableId::EdgeProjection, &key)
    );
    Ok(())
}

#[tokio::test]
async fn a_malformed_later_ordinary_event_rolls_back_the_whole_tentative_prefix() -> TestResult {
    let mut fixture = PrefixFixture::new()?;
    fixture.receive(0)?;
    fixture.store().await?;
    let before = fixture.edge.replica.clone();
    let mut record = fixture
        .edge
        .replica
        .session(fixture.recipient)
        .ok_or("session")?
        .clone();
    record.session_revision = Revision::new(11)?;
    record.display_name = DisplayNameValue::prepare("Another name")?;
    fixture.receive_event(1, 11, &display_name_changed(record))?;
    fixture.receive_event(
        2,
        12,
        &ProjectedEvent::ChannelHidden {
            channel_id: ChannelInstanceId::from_bytes([74; 16]),
            last_revision: Revision::new(11)?,
        },
    )?;
    fixture.take_up()?;
    fixture.assert_link_failed()?;
    assert_outputs(&fixture.sink, 1);
    assert!(fixture.edge.replica == before);
    assert_eq!(fixture.edge.cursor, Some((0, event_identity(0)?)));
    Ok(())
}

#[tokio::test]
async fn exhausted_aggregate_backing_falls_back_to_single_event_admission_and_refunds() -> TestResult
{
    let mut fixture = PrefixFixture::new()?;
    let baseline = fixture_backing_available(fixture.core.context_mut()?);
    fixture.receive(0)?;
    fixture.receive(1)?;
    let mut held = exhaust_fixture_backing(fixture.core.context_mut()?);
    let largest = held.first().ok_or("fixture permit")?.bytes();
    let remainder = largest
        .checked_sub(16_384 + 256)
        .ok_or("fixture allowance")?;
    drop(held.remove(0));
    held.push(
        fixture
            .core
            .context_mut()?
            .reserve_output_backing(usize::try_from(remainder)?)?,
    );
    for sequence in 0..=1 {
        fixture.take_up()?;
        assert!(matches!(
            fixture.edge.commit,
            Some(PendingCommit::Event { .. })
        ));
        assert_eq!(fixture.edge.phase, Phase::Active);
        fixture.core.commit_staged_batch().await?;
        fixture.settle_edge()?;
        assert_next_ack(&mut fixture.queue, sequence).await?;
    }
    assert_outputs(&fixture.sink, 2);
    drop(held);
    assert_eq!(
        fixture_backing_available(fixture.core.context_mut()?),
        baseline
    );
    Ok(())
}
