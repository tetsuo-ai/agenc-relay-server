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

/// The recipient has another name from now on.
fn receive_name(fixture: &mut PrefixFixture, sequence: u64) -> TestResult {
    let mut record = recipient(fixture)?.clone();
    record.session_revision = Revision::new(sequence + 10);
    record.display_name = DisplayName::prepare(&format!("Name {sequence}"))?;
    fixture.receive_event(sequence, sequence + 10, &display_name_changed(record))
}

fn recipient(fixture: &PrefixFixture) -> TestResult<&SessionRecord> {
    let session = fixture.edge.replica.session(fixture.recipient);
    session.ok_or_else(|| "session".into())
}

#[tokio::test]
async fn an_entry_that_changes_twice_in_a_batch_is_stored_as_it_is_at_the_end() -> TestResult {
    let mut fixture = PrefixFixture::new()?;
    fixture.edge.installed = Some(COORDINATOR_DATABASE);
    receive_name(&mut fixture, 0)?;
    receive_name(&mut fixture, 1)?;
    fixture.store().await?;
    assert_next_ack(&mut fixture.queue, 1).await?;
    let mut restarted = resync_edge();
    fixture.core.restore_edge_state(&mut restarted)?;
    for edge in [&fixture.edge, &restarted] {
        let record = edge.replica.session(fixture.recipient).ok_or("session")?;
        assert_eq!(record.session_revision, Revision::new(11));
        assert_eq!(record.display_name.as_str(), "Name 1");
    }
    Ok(())
}

#[tokio::test]
async fn a_refused_batch_takes_nothing_back_that_is_stored() -> TestResult {
    let mut fixture = PrefixFixture::new()?;
    receive_name(&mut fixture, 0)?;
    receive_name(&mut fixture, 1)?;
    fixture.store().await?;
    receive_name(&mut fixture, 2)?;
    receive_name(&mut fixture, 3)?;
    fixture.take_up()?;
    assert_eq!(recipient(&fixture)?.display_name.as_str(), "Name 3");

    let full = agenc_relay_storage::StorageError::LimitExceeded;
    let state = fixture.core.state_mut()?;
    state.reject_fixture_batch_before_submission(full)?;
    fixture.edge.batch_rejected();
    assert_eq!(recipient(&fixture)?.display_name.as_str(), "Name 1");
    Ok(())
}

#[tokio::test]
async fn an_entry_that_comes_and_goes_in_one_batch_leaves_no_row() -> TestResult {
    let mut fixture = PrefixFixture::new()?;
    let channel_id = ChannelInstanceId::from_bytes([73; 16]);
    fixture.receive_event(
        0,
        10,
        &ProjectedEvent::ChannelVisible(ChannelDetailRecord {
            channel_id,
            name: ChannelName::parse("#temporary")?,
            channel_revision: Revision::new(10),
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
            last_revision: Revision::new(10),
        },
    )?;
    fixture.store().await?;
    assert_next_ack(&mut fixture.queue, 1).await?;
    assert!(fixture.edge.replica.channel(channel_id).is_none());
    let key = agenc_relay_domain::federation::ProjectionKey::ChannelDetail(channel_id);
    let key = agenc_relay_storage::federation_records::projection_entry_key(
        EDGE,
        1,
        key.kind(),
        &key.primary(),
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
async fn nothing_of_a_batch_is_kept_if_one_of_its_events_does_not_fit() -> TestResult {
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
    record.session_revision = Revision::new(11);
    record.display_name = DisplayName::prepare("Another name")?;
    fixture.receive_event(1, 11, &display_name_changed(record))?;
    fixture.receive_event(
        2,
        12,
        &ProjectedEvent::ChannelHidden {
            channel_id: ChannelInstanceId::from_bytes([74; 16]),
            last_revision: Revision::new(11),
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
async fn events_are_stored_one_by_one_without_the_memory_for_all_of_them() -> TestResult {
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
