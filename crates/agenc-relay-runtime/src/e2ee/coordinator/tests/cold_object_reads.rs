//! An authorized fetch must distinguish an evicted body from a confirmed absent object.
#![forbid(unsafe_code)]

use super::*;
use crate::e2ee::coordinator::CompanionCoordinator;
use crate::test_support::StateCoreFixture;
use agenc_relay_storage::e2ee_records::ObjectRow;

#[tokio::test]
async fn an_authorized_fetch_finds_a_retained_commit_after_memory_eviction() -> TestResult {
    let (mut fixture, conversation, _) = finalization_fixture()?;
    let object_id = fixture
        .coordinator
        .state
        .logs
        .get(&conversation)
        .and_then(|log| log.candidate())
        .ok_or("candidate")?
        .commit_object_id;
    let bytes = fixture
        .coordinator
        .state
        .objects
        .get(&object_id)
        .ok_or("Commit body")?
        .clone();
    let mut parameters = conversation.to_vec();
    parameters.extend_from_slice(&object_id);
    let hot = ok(evaluate_request(
        &mut fixture,
        Op::FetchObject,
        &parameters,
        None,
    )?)?;
    assert_eq!(
        hot.responses.first().map(|response| &response.bytes),
        Some(&bytes)
    );
    let mut storage = StateCoreFixture::new(vec![44; 65_536])?;
    let records = persist_and_read_back(&mut storage, &bytes).await?;
    assert_eq!(
        fixture.coordinator.state.objects.remove(&object_id),
        Some(bytes.clone())
    );
    fixture.coordinator.state.object_bytes = fixture
        .coordinator
        .state
        .object_bytes
        .checked_sub(bytes.len())
        .ok_or("resident byte accounting")?;
    use crate::e2ee::coordinator::object_read::{Resolved, Source};
    let complete = fixture.request(Op::FetchObject, &parameters, None)?;
    let ops::Prepared::Read(request) = evaluate_lookup(&fixture, &complete, Source::Unread)? else {
        return Err("an uncached object must suspend for storage".into());
    };
    let resolved = Resolved::admit(request, records, &fixture.backing)
        .map_err(|e| format!("resolve: {e:?}"))?;
    let cold = ok(evaluate_lookup(&fixture, &complete, Source::Resolved(&resolved))?.complete())?;
    assert_eq!(
        cold.responses.first().map(|response| &response.bytes),
        Some(&bytes),
        "a retained sealed Commit was treated as an absent object after memory eviction"
    );
    Ok(())
}

async fn persist_and_read_back(
    storage: &mut StateCoreFixture,
    bytes: &[u8],
) -> TestResult<Vec<(agenc_relay_storage::StoredKey, PersistentRecordValue)>> {
    let context = storage.context_mut()?;
    let plan = context.domain().plan_account_service_checkpoint()?;
    let write = CompanionCoordinator::object_write(bytes)
        .map_err(|e| format!("object write: {e:?}"))?
        .at_revision(plan.resulting_revision().get())?;
    context
        .stage_durable_with_account_service(
            plan,
            crate::state_core::fanout::FanoutRequest::new(Vec::new(), Vec::new())?,
            None,
            0,
            vec![write],
        )
        .map_err(|e| format!("stage Commit: {e:?}"))?;
    storage.commit_staged_batch().await?;
    let key = agenc_relay_storage::e2ee_records::object_key(&object_id(bytes))?;
    let _raw = storage
        .context_mut()?
        .reserve_output_backing(agenc_relay_storage::MAX_SEALED_RECORD_BYTES + 8192)?;
    let _decode = storage
        .context_mut()?
        .reserve_output_backing(3 * agenc_relay_storage::MAX_SEALED_RECORD_BYTES + 8192)?;
    let id = storage
        .context_mut()?
        .submit_storage_read(agenc_relay_storage::ReadPlan::exact(
            TableId::E2eeObject,
            key.clone(),
        ))?;
    let message = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        storage.next_storage_read(),
    )
    .await??;
    assert_eq!(message.read_id, id);
    let result = message.result?;
    assert!(!result.truncated);
    assert_eq!(result.records.len(), 1);
    let record = result.records.first().ok_or("sealed record")?;
    assert_eq!(record.key.as_bytes(), key.as_bytes());
    let plain = storage.context_mut()?.open_storage_plaintext(
        record.table,
        &record.key,
        &record.sealed_record,
    )?;
    let value = PersistentRecordValue::decode(record.table, plain.expose_for_storage_codec())?;
    assert_eq!(ObjectRow::decode(value.body())?.bytes, bytes);
    Ok(vec![(key, value)])
}

fn evaluate_lookup(
    harness: &Harness,
    complete: &crate::e2ee::coordinator::CompleteRequest,
    source: crate::e2ee::coordinator::object_read::Source<'_>,
) -> TestResult<ops::Prepared> {
    evaluate_lookup_for_member(harness, complete, source, false)
}

fn evaluate_lookup_for_member(
    harness: &Harness,
    complete: &crate::e2ee::coordinator::CompleteRequest,
    source: crate::e2ee::coordinator::object_read::Source<'_>,
    member: bool,
) -> TestResult<ops::Prepared> {
    let decoded =
        request::decode(&harness.coordinator, complete).map_err(|e| format!("decode: {e:?}"))?;
    let origin = harness
        .coordinator
        .state
        .origins
        .values()
        .next()
        .ok_or("origin")?;
    let home = ServerId::from_bytes(origin.home_server_id);
    let mut entropy = crate::e2ee::coordinator::tests::Counter(99);
    let mut exec = Exec {
        object_source: source,
        queries: None,
        backing: harness.backing.clone(),
        monotonic_millis: harness.monotonic_millis,
        coordinator: &harness.coordinator,
        home,
        origin,
        decoded: &decoded,
        now: NOW,
        entropy: &mut entropy,
        peers: &[],
        holds_channel: &|_, _| false,
        hosting: &|_| Vec::new(),
        attached_edges: &|_| Vec::new(),
        channel_member: &|_| member,
        binding_channel: &|_| None,
        plan_binding: &|_, _| Ok(None),
        terminal_login: None,
        plan_root: &|_, _| Ok(None),
        state_generation: 7,
        source_view: Vec::new(),
    };
    ops::execute(&mut exec).map_err(|e| format!("lookup: {:?}", e.code).into())
}

#[tokio::test]
async fn bound_reservation_returns_only_the_winning_signed_grant_after_a_restart() -> TestResult {
    use crate::e2ee::coordinator::object_read::{Resolved, Source};
    let mut h = Harness::new()?;
    h.publish_identity_and_roster()?;
    h.attach()?;
    let mut operands = INSTANCE.to_vec();
    operands.push(5);
    operands.extend_from_slice(b"#room");
    let old = ok(h.run(Op::ReserveChannel, &operands, None)?)?;
    let ResultBody::Reserved(previous, _) = old.result else {
        return Err("missing first reservation".into());
    };
    let expires = h
        .coordinator
        .state
        .routes
        .reservations()
        .find(|r| r.reservation_id.0 == previous)
        .ok_or("original grant")?
        .expires_at;
    h.now = expires;
    let renewed = ok(h.run(Op::ReserveChannel, &operands, None)?)?;
    let ResultBody::Reserved(grant, address) = renewed.result else {
        return Err("missing replacement reservation".into());
    };
    let bytes = &renewed.responses.first().ok_or("signed replacement")?.bytes;
    assert_ne!(previous, grant);
    assert_eq!(
        agenc_relay_e2ee::ObjectId::compute(bytes).as_bytes(),
        &address
    );
    let conversation = agenc_relay_e2ee::ids::conversation_id(&NETWORK, &GROUP)?;
    let mut bind = grant.to_vec();
    bind.extend_from_slice(&conversation);
    bind.extend_from_slice(&[44; 32]);
    let binding = h.binding_bytes()?;
    let bound = h
        .run(Op::BindGroup, &bind, Some(&binding))?
        .map_err(|e| format!("bind original: {:?}", e.code))?;
    let ResultBody::Bound { binding_id, .. } = bound.result else {
        return Err("missing BOUND".into());
    };
    let operands = [conversation, binding_id].concat();
    let original = h.request(Op::FetchReservation, &operands, None)?;
    let ops::Prepared::Read(selected) =
        evaluate_lookup_for_member(&h, &original, Source::Unread, true)?
    else {
        return Err("original BIND did not select its winning grant".into());
    };
    assert_eq!(selected.object_id, address);
    assert_eq!(
        code(h.run(
            Op::FetchReservation,
            &[conversation, [42; 32]].concat(),
            None
        )?),
        Some(E2eeReplyCode::RouteInvalid)
    );
    h.channel_member = false;
    assert_eq!(
        code(h.run(Op::FetchReservation, &operands, None)?),
        Some(E2eeReplyCode::RouteInvalid)
    );
    h.channel_member = true;
    h.coordinator
        .state
        .conversations
        .get_mut(&conversation)
        .ok_or("bound conversation")?
        .principal_accounts
        .clear();
    assert_eq!(
        code(h.run(Op::FetchReservation, &operands, None)?),
        Some(E2eeReplyCode::RouteInvalid)
    );
    let mut fresh = h.reloaded()?;
    let complete = fresh.request(Op::FetchReservation, &operands, None)?;
    let ops::Prepared::Read(selected) =
        evaluate_lookup_for_member(&fresh, &complete, Source::Unread, true)?
    else {
        return Err("cold address was unavailable".into());
    };
    assert_eq!(selected.object_id, address);
    let mut storage = StateCoreFixture::new(vec![24; 65536])?;
    let records = persist_and_read_back(&mut storage, bytes).await?;
    let loaded =
        Resolved::admit(selected, records, &fresh.backing).map_err(|e| format!("read: {e:?}"))?;
    let cold = ok(
        evaluate_lookup_for_member(&fresh, &complete, Source::Resolved(&loaded), true)?.complete(),
    )?;
    let [response] = cold.responses.as_slice() else {
        return Err("expected only the original grant".into());
    };
    assert_eq!(response.bytes, *bytes);
    fresh.coordinator.state.bound_reservations = Default::default();
    assert!(matches!(
        ok(evaluate_lookup_for_member(&fresh, &complete, Source::Unread, true)?.complete())?.result,
        ResultBody::Empty(_)
    ));
    Ok(())
}
