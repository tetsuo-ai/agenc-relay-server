//! A page that does not belong to a read fails the link. A page that its reader may no longer see
//! ends the read.
#![forbid(unsafe_code)]

use super::*;

type PageEdit = fn(&mut HistoryPageMetadata, &mut Vec<HistoryMessageRecord>);
type EdgeEdit = fn(&mut StateCoreFixture, &mut EdgeFederation) -> TestResult;

/// Re-encodes the fixture page after one edit, keeping selection and messages consistent.
pub(super) fn rebuilt(page: &HistoryPage, edit: PageEdit) -> TestResult<HistoryPage> {
    let channel = ChannelNameValue::parse("#room")?;
    let mut messages = codec::messages_of(page, &channel)?;
    let mut metadata = HistoryPageMetadata {
        authorization: codec::authorization_of(page.authorization()?)?,
        channel_id: *CHANNEL.as_bytes(),
        channel_name: "#room".into(),
        snapshot_token: page.snapshot_token()?,
        state_cut: 30,
        page_sequence: 0,
        next_cursor: None,
        selected: Vec::new(),
        created_unix_milliseconds: 1_000_000,
        deadline_unix_milliseconds: 1_600_000,
    };
    edit(&mut metadata, &mut messages);
    metadata.selected = messages
        .iter()
        .map(|message| HistoryRowReference {
            channel_sequence: message.channel_sequence,
            message_id: *message.message_id.as_bytes(),
            received_unix_milliseconds: message.received_unix_milliseconds,
            expires_unix_milliseconds: message.expires_unix_milliseconds,
        })
        .collect();
    Ok(codec::page_object(&metadata, &messages)?)
}

/// Hands the edge a page for the request that waits.
pub(super) fn receive_page(
    fixture: &mut StateCoreFixture,
    edge: &mut EdgeFederation,
    page: HistoryPage,
) -> TestResult<Result<Vec<EdgeCompletion>, Violation>> {
    let id = *edge.pending.keys().next().ok_or("request")?;
    let result = result_of(edge, id, &ResultArm::HistoryPage(page))?;
    Ok(arrivals::receive_result(
        edge,
        fixture.context_mut()?,
        result,
    ))
}

fn assert_untouched(edge: &EdgeFederation) {
    assert!(edge.pending.contains_key(&ID));
    assert_eq!(edge.history.reads.len(), 1);
    assert_eq!(edge.phase, Phase::Active);
}

#[tokio::test]
async fn a_page_bound_to_another_query_is_a_consistency_violation() -> TestResult {
    let edge_edits: [EdgeEdit; 4] = [
        |_, edge| {
            let read = edge.history.reads.get_mut(&GENERATION).ok_or("read")?;
            read.channel = Some(ChannelInstanceId::from_bytes([99; 16]));
            Ok(())
        },
        |_, edge| {
            let read = edge.history.reads.get_mut(&GENERATION).ok_or("read")?;
            read.page = 1;
            Ok(())
        },
        |_, edge| {
            let read = edge.history.reads.get_mut(&GENERATION).ok_or("read")?;
            read.token = Some([9; 32]);
            Ok(())
        },
        |_, edge| {
            let read = edge.history.reads.get_mut(&GENERATION).ok_or("read")?;
            read.authorization = Some(HistoryAuthorizationBinding {
                session_id: [1; 16],
                user_id: [2; 16],
                account_id: None,
                account_session_generation: 0,
                membership_revision: 1,
                history_authorization_generation: 1,
            });
            Ok(())
        },
    ];
    for edit in edge_edits {
        let (mut fixture, mut edge, page) = fixture()?;
        edit(&mut fixture, &mut edge)?;
        let outcome = receive_page(&mut fixture, &mut edge, page)?;
        assert_eq!(outcome.err(), Some(Violation::Consistency));
        assert_untouched(&edge);
    }
    Ok(())
}

#[tokio::test]
async fn a_result_outside_the_history_contract_is_refused() -> TestResult {
    let page_of_lines = ResultArm::ReplyPage {
        snapshot_token: [1; 32],
        page_sequence: 0,
        next_cursor: None,
    };
    let unknown = RequestId::from_bytes([77; 16]);
    let (mut fixture, mut edge, _) = fixture()?;
    let context = fixture.context_mut()?;
    for (id, arm) in [(ID, page_of_lines), (unknown, ResultArm::Answered)] {
        let outcome = receive(&mut edge, context, id, (arm, Vec::new()));
        assert_eq!(outcome.err(), Some(Violation::Consistency));
        assert_untouched(&edge);
    }
    Ok(())
}

fn reinstall(
    edge: &mut EdgeFederation,
    edit: fn(&mut ChannelDetailRecord, &mut MembershipRecord),
) -> TestResult {
    let mut entries: Vec<_> = edge.replica.entries().collect();
    let mut detail = None;
    let mut membership = None;
    for record in &entries {
        match record {
            ProjectionRecord::ChannelDetail(value) => detail = Some(value.clone()),
            ProjectionRecord::Membership(value) => membership = Some(*value),
            _ => {}
        }
    }
    let mut detail = detail.ok_or("detail")?;
    let mut membership = membership.ok_or("membership")?;
    edit(&mut detail, &mut membership);
    entries.retain(|record| matches!(record, ProjectionRecord::Session(_)));
    entries.push(ProjectionRecord::ChannelDetail(detail));
    entries.push(ProjectionRecord::Membership(membership));
    edge.replica.install(2, entries)?;
    Ok(())
}

fn revocations() -> [EdgeEdit; 7] {
    [
        |fixture, _| {
            let sessions = fixture.context_mut()?.sessions_mut();
            sessions.close(GENERATION).ok_or("the reader has gone")?;
            Ok(())
        },
        |_, edge| {
            edge.phase = Phase::Down;
            Ok(())
        },
        |_, edge| Ok(edge.replica.install(2, Vec::new())?),
        |_, edge| bump_membership(edge),
        |_, edge| {
            reinstall(edge, |detail, _| {
                detail.visibility = Visibility::Secret;
                detail.simple_mode_bits |= 1 << 4;
            })
        },
        |_, edge| {
            reinstall(edge, |detail, _| {
                detail.persistence = PersistencePolicy::Ephemeral
            })
        },
        |_, edge| reinstall(edge, |detail, _| detail.history = HistoryPolicy::Off),
    ]
}

fn bump_membership(edge: &mut EdgeFederation) -> TestResult {
    reinstall(edge, |_, membership| {
        if let Ok(revision) = Revision::new(2) {
            membership.membership_revision = revision;
        }
    })
}

/// The reader hears that its read has ended, and the link goes on.
fn ends_the_read(
    fixture: &mut StateCoreFixture,
    edge: &mut EdgeFederation,
    page: HistoryPage,
) -> TestResult {
    let completions = receive_page(fixture, edge, page)?.map_err(|error| format!("{error:?}"))?;
    assert_eq!(unanswered(&completions)?, Unanswered::QueryExpired);
    assert_eq!(edge.pending.len(), 0);
    assert!(edge.history.reads.is_empty());
    Ok(())
}

#[tokio::test]
async fn a_page_whose_authorization_lapsed_expires_only_its_own_query() -> TestResult {
    for revoke in revocations() {
        let (mut fixture, mut edge, page) = fixture()?;
        revoke(&mut fixture, &mut edge)?;
        ends_the_read(&mut fixture, &mut edge, page)?;
    }
    Ok(())
}

#[tokio::test]
async fn a_page_authorized_for_an_account_the_session_lacks_expires() -> TestResult {
    let (mut fixture, mut edge, page) = fixture()?;
    let page = rebuilt(&page, |metadata, _| {
        let text = agenc_relay_types::AccountRandomId::from_bytes([5; 16]).to_text();
        metadata.authorization.account_id = text.as_bytes().try_into().ok();
        metadata.authorization.account_session_generation = 1;
    })?;
    ends_the_read(&mut fixture, &mut edge, page)
}

#[tokio::test]
async fn a_page_authorized_for_another_principal_is_a_consistency_violation() -> TestResult {
    let edits: [PageEdit; 2] = [
        |metadata, _| metadata.authorization.session_id = [88; 16],
        |metadata, _| metadata.authorization.user_id = [88; 16],
    ];
    for edit in edits {
        let (mut fixture, mut edge, page) = fixture()?;
        let outcome = receive_page(&mut fixture, &mut edge, rebuilt(&page, edit)?)?;
        assert_eq!(outcome.err(), Some(Violation::Consistency));
        assert_untouched(&edge);
    }
    Ok(())
}
