//! Opaque credential responses wait for durable ordered completion coverage.
#![forbid(unsafe_code)]

use super::*;

fn credential_request() -> TestResult<(RequestHeader, Vec<u8>)> {
    let (mut header, _) = request_fixture()?;
    // The edge treats this sealed envelope as opaque. This test exercises
    // forwarding and receipt ownership, not account-service decryption.
    let private = agenc_relay_crypto::AccountHpkePrivateKey::from_bytes([40; 32])?;
    let public = private.public_key()?;
    let binding = agenc_relay_crypto::AccountRequestBinding::new(
        NETWORK,
        COORDINATOR_EPOCH,
        public.key_id(),
        header.request_id,
        agenc_relay_types::AccountServiceMessageKind::CredentialChangeFinish,
    );
    let (sealed, _) = agenc_relay_crypto::seal_account_request(
        public,
        binding,
        &[0; agenc_relay_crypto::ACCOUNT_HPKE_REQUEST_PLAINTEXT_BYTES],
    )?;
    let envelope = agenc_relay_auth::AccountServiceEnvelope::from_sealed(sealed)?;
    let mut budget = DecodeBudget::new(8192, 64);
    let operation = FederatedOperation::AccountService {
        opcode: agenc_relay_types::FederationOpcode::CredentialChangeFinish,
        session_id: Some(SessionId::from_bytes([21; 16])),
        envelope: SchemaObject::decode_exact(
            "AccountServiceEnvelope",
            envelope.as_bytes(),
            &mut budget,
        )?,
    };
    header.opcode = operation.opcode();
    let bytes = header
        .build(&operation.to_object()?)?
        .encode_canonical()?
        .as_slice()
        .to_vec();
    Ok((header, bytes))
}

async fn prepared() -> TestResult<(StateCoreFixture, EdgeFederation, RequestHeader)> {
    let (header, bytes) = credential_request()?;
    let mut fixture = StateCoreFixture::with_registration_router_and_records(
        entropy_script(),
        restart_rows(&header)?,
    )?;
    let mut base = resync_edge();
    fixture.restore_edge_state(&mut base)?;
    base.phase = Phase::Active;
    install_request(&mut base, header, bytes.clone())?;
    base.pending
        .get_mut(&header.request_id)
        .ok_or("pending")?
        .kind = PendingKind::AccountCarrier {
        sasl: false,
        finish: true,
        carrier_generation: 7,
    };
    let reply = WireMessage::new(EDGE_NAME, "ACCTCRED", &["DATA", "AA"], None)?;
    let (descriptor, result) = result_object(&header, &bytes, vec![reply])?;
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

fn assert_changed(outputs: Vec<EdgeCompletion>) -> TestResult {
    let [
        EdgeCompletion::CredentialCarrier {
            generation,
            carrier_generation,
            finish,
            outcome: RemoteCarrierOutcome::CredentialChanged { chunks },
        },
    ] = outputs.as_slice()
    else {
        return Err("covered credential result must finish exactly one transfer".into());
    };
    assert_eq!(*generation, ConnectionGeneration::new(1));
    assert_eq!(*carrier_generation, 7);
    assert!(*finish);
    assert_eq!(chunks, &["AA"]);
    Ok(())
}

#[tokio::test]
async fn credential_result_waits_for_ordinary_completion_receipt() -> TestResult {
    let (mut fixture, mut base, header) = prepared().await?;
    deliver_completion(&mut base, &mut fixture, header)?;
    assert!(base.pending.contains_key(&header.request_id));
    assert_changed(commit_edge_batches(&mut base, &mut fixture).await?)?;
    assert!(!base.pending.contains_key(&header.request_id));
    assert!(base.batch_applied(fixture.context_mut()?).is_empty());
    Ok(())
}
