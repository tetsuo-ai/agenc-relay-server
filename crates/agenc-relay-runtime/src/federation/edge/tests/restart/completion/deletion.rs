#![forbid(unsafe_code)]

//! A deletion closes only after its exact result is durably covered.

use super::*;

fn deletion_request() -> TestResult<(RequestHeader, Vec<u8>)> {
    let (mut header, _) = request_fixture()?;
    let operation = FederatedOperation::AccountSettings {
        session_id: SessionId::from_bytes([21; 16]),
        expected_account_revision: 1,
        setting_kind: 12,
        value: vec![28; 16],
    };
    header.opcode = operation.opcode();
    let bytes = header
        .build(&operation.to_object()?)?
        .encode_canonical()?
        .as_slice()
        .to_vec();
    Ok((header, bytes))
}

fn final_reply(accepted: bool) -> TestResult<WireMessage> {
    Ok(if accepted {
        WireMessage::new(
            EDGE_NAME,
            "NOTE",
            &["ACCT", "UPDATED"],
            Some("Account setting updated"),
        )?
    } else {
        WireMessage::new(
            EDGE_NAME,
            "FAIL",
            &["ACCT", "BAD_STATE"],
            Some("Command is not valid in the current state"),
        )?
    })
}

async fn prepared_deletion(
    accepted: bool,
) -> TestResult<(StateCoreFixture, EdgeFederation, RequestHeader)> {
    let (header, bytes) = deletion_request()?;
    let mut fixture = StateCoreFixture::with_registration_router_and_records(
        entropy_script(),
        restart_rows(&header)?,
    )?;
    let mut base = resync_edge();
    fixture.restore_edge_state(&mut base)?;
    base.phase = Phase::Active;
    install_request(&mut base, header, bytes.clone())?;
    let token = agenc_relay_admin::encode_base64url(&[28; 16]);
    let message = parse_message(FramedLine::new(&format!("ACCT DELETE CONFIRM {token}"))?)?
        .ok_or("deletion command")?;
    base.pending
        .get_mut(&header.request_id)
        .ok_or("pending request")?
        .kind = PendingKind::Command {
        echo_channels: None,
        message: Box::new(message),
    };
    let (descriptor, result) = result_object(&header, &bytes, vec![final_reply(accepted)?])?;
    assert!(
        request::receive_result(&mut base, fixture.context_mut()?, descriptor, &result)
            .is_ok_and(|outputs| outputs.is_empty())
    );
    assert!(
        commit_edge_batches(&mut base, &mut fixture)
            .await?
            .is_empty()
    );
    assert!(base.pending.contains_key(&header.request_id));
    Ok((fixture, base, header))
}

fn assert_deleted(outputs: Vec<EdgeCompletion>) -> TestResult {
    let [
        EdgeCompletion::AccountDeleted {
            generation,
            frames,
            message,
        },
    ] = outputs.as_slice()
    else {
        return Err("covered deletion did not close its requester".into());
    };
    assert_eq!(*generation, ConnectionGeneration::new(1));
    assert_eq!(frames, &[final_reply(true)?]);
    assert_eq!(message.command(), "ACCT");
    Ok(())
}

#[tokio::test]
async fn ordinary_deletion_closes_only_after_its_completion_commits() -> TestResult {
    let (mut fixture, mut base, header) = prepared_deletion(true).await?;
    deliver_completion(&mut base, &mut fixture, header)?;
    assert!(base.pending.contains_key(&header.request_id));
    assert_deleted(commit_edge_batches(&mut base, &mut fixture).await?)?;
    assert!(!base.pending.contains_key(&header.request_id));
    assert!(base.batch_applied(fixture.context_mut()?).is_empty());
    Ok(())
}

#[tokio::test]
async fn rejected_deletion_confirmation_keeps_its_client_open() -> TestResult {
    let (mut fixture, mut base, header) = prepared_deletion(false).await?;
    deliver_completion(&mut base, &mut fixture, header)?;
    let outputs = commit_edge_batches(&mut base, &mut fixture).await?;
    assert!(
        matches!(outputs.as_slice(), [EdgeCompletion::Replies { frames, .. }]
        if frames == &[final_reply(false)?])
    );
    Ok(())
}
