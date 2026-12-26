//! What a row may name, and that it has to be there.
#![forbid(unsafe_code)]

use super::*;

#[test]
fn recovered_domain_validation_rejects_wrong_references() -> Result<(), StorageError> {
    let account_key = StoredKey::new(AccountRandomId::from_bytes([16; 16]).to_text().into_bytes())?;
    let channel_key = StoredKey::new(vec![1; 16])?;
    let account_reference = RecordReference::new(
        TableId::Account,
        StoredKey::new(account_key.as_bytes().to_vec())?,
    )?;
    let channel_reference = RecordReference::new(
        TableId::Channel,
        StoredKey::new(channel_key.as_bytes().to_vec())?,
    )?;

    let account = PersistentRecordValue::new(
        TableId::Account,
        1,
        1,
        1,
        None,
        Vec::new(),
        crate::domain_records::fixtures::live_body(TableId::Account, 1)?,
    )?;
    assert_eq!(
        validate_recovered_domain_record(TableId::Channel, &account),
        Err(StorageError::StaleState)
    );

    let illegal = PersistentRecordValue::new(
        TableId::Account,
        1,
        1,
        1,
        None,
        vec![channel_reference],
        crate::domain_records::fixtures::live_body(TableId::Account, 1)?,
    )?;
    assert_eq!(
        validate_recovered_domain_record(TableId::Account, &illegal),
        Err(StorageError::StaleState)
    );

    let missing_required = PersistentRecordValue::new(
        TableId::NicknameReservation,
        1,
        1,
        1,
        None,
        Vec::new(),
        b"nickname".to_vec(),
    )?;
    assert_eq!(
        validate_recovered_domain_record(TableId::NicknameReservation, &missing_required),
        Err(StorageError::StaleState)
    );

    let duplicate_required = PersistentRecordValue::new(
        TableId::NicknameReservation,
        1,
        1,
        1,
        None,
        vec![
            account_reference,
            RecordReference::new(
                TableId::Account,
                StoredKey::new(AccountRandomId::from_bytes([17; 16]).to_text().into_bytes())?,
            )?,
        ],
        b"nickname".to_vec(),
    )?;
    assert_eq!(
        validate_recovered_domain_record(TableId::NicknameReservation, &duplicate_required),
        Err(StorageError::StaleState)
    );
    Ok(())
}

#[test]
fn reference_authority_matrix_is_closed_for_every_table_pair() {
    let legal = [
        (TableId::Account, TableId::OpaqueRecord),
        (TableId::OpaqueRecord, TableId::Account),
        (TableId::NicknameReservation, TableId::Account),
        (TableId::Session, TableId::Account),
        (TableId::Session, TableId::Channel),
        (TableId::Channel, TableId::Account),
        (TableId::Channel, TableId::Session),
        (TableId::ChannelName, TableId::Channel),
        (TableId::FederationOrigin, TableId::FederationPeer),
        (TableId::RequestResult, TableId::FederationPeer),
        (TableId::RequestResult, TableId::FederationOrigin),
        (TableId::RequestResult, TableId::EdgeOutbox),
        (TableId::EdgeOutbox, TableId::FederationPeer),
        (TableId::EdgeOutbox, TableId::RequestResult),
        (TableId::EdgeProjection, TableId::FederationPeer),
        (TableId::EdgeProjection, TableId::Account),
        (TableId::EdgeProjection, TableId::Session),
        (TableId::EdgeProjection, TableId::Channel),
        (TableId::Audit, TableId::Account),
        (TableId::Audit, TableId::Session),
        (TableId::Audit, TableId::Channel),
        (TableId::Audit, TableId::FederationPeer),
        (TableId::AuditCheckpoint, TableId::Audit),
    ];
    for source in TableId::ALL {
        for target in TableId::ALL {
            assert_eq!(
                std::hint::black_box(reference_is_legal(source, target)),
                legal.contains(&(source, target)),
                "unexpected reference authority: {source:?} -> {target:?}"
            );
        }
    }
}

#[test]
fn record_reference_decoder_covers_every_login_arm_and_non_domain_table() -> Result<(), StorageError>
{
    let network = NetworkId::from_bytes([61; 32]);
    let login_key = LoginIndexKey::from_bytes([62; 32]);
    let normalized =
        NormalizedLogin::prepare("reference-matrix").map_err(|_| StorageError::InvalidEncoding)?;
    let stored = LoginIndexStoredKey::new(
        1,
        derive_login_index(&login_key, network, &normalized).map_err(StorageError::from)?,
    )?;
    let stored_key = stored.encode()?;
    let account = AccountRandomId::from_bytes([63; 16]).to_account_id();
    let values = [
        LoginIndexValue::new(
            &stored,
            LoginIndexValueKind::Live {
                account_id: account,
                opaque_credential_id: OpaqueCredentialId::from_bytes([64; 32]),
            },
        )?,
        LoginIndexValue::new(&stored, LoginIndexValueKind::Deleted { expires_at: 2 })?,
    ];
    assert_eq!(
        record_references(TableId::LoginIndex, &stored_key, &values[0].encode()?)?.len(),
        2
    );
    assert_eq!(
        record_references(TableId::LoginIndex, &stored_key, &values[1].encode()?)?.len(),
        0
    );
    assert!(
        record_references(
            TableId::KeyCheck,
            &StoredKey::new(KEY_CHECK_KEY.to_vec())?,
            &[0; 32]
        )?
        .is_empty()
    );
    Ok(())
}
