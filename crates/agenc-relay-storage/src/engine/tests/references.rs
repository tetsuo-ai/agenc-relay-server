//! What a row names.
#![forbid(unsafe_code)]

use super::*;
use crate::construction::STORAGE_CONSTRUCTION_KEY;
use crate::{RecordCodecKind, federation_body, table_schema};

/// Names a row of any tracked table.
fn reference(target: TableId, number: u8) -> Result<RecordReference, StorageError> {
    let key = match target {
        TableId::Account | TableId::OpaqueRecord => account_key_for_test(number)?,
        TableId::LoginIndexKeyState => StoredKey::new(crate::LOGIN_INDEX_KEY_STATE_KEY.to_vec())?,
        TableId::StorageConstruction => StoredKey::new(STORAGE_CONSTRUCTION_KEY.to_vec())?,
        _ => {
            let mut keys = (1..=crate::MAX_STORED_KEY_BYTES).map(|length| vec![number; length]);
            let key = keys.find(|key| table_schema(target).validate_key(key).is_ok());
            StoredKey::new(key.ok_or(StorageError::InvalidEncoding)?)?
        }
    };
    RecordReference::new(target, key)
}

/// Asks for the references of a row that names rows of these tables, under its right key.
fn references_of(table: TableId, targets: &[TableId]) -> Result<usize, StorageError> {
    let body = match table {
        TableId::NicknameReservation => b"Nickname".to_vec(),
        _ => federation_body(table, 1, &[1])
            .or_else(|_| crate::domain_records::fixtures::live_body(table, 1))?,
    };
    let references = (1..)
        .zip(targets)
        .map(|(number, target)| reference(*target, number));
    let references = references.collect::<Result<_, _>>()?;
    let value = PersistentRecordValue::new(table, 1, 1, 1, None, references, body)?;
    let master_key = agenc_relay_crypto::StorageMasterKey::from_bytes([1; 32]);
    let binding = agenc_relay_crypto::DatabaseBinding::new(
        NetworkId::from_bytes([2; 32]),
        ServerId::from_bytes([3; 16]),
        ServerIncarnation::from_bytes([4; 16]),
        DatabaseId::from_bytes([5; 16]),
    );
    let context = StorageSealContext::new(&master_key, binding, 1)?;
    let key = match hashed_row_key(&value, &context)? {
        Some(key) => key,
        None => StoredKey::new(vec![1])?,
    };
    row_references(table, &key, &value.encode()?, &context).map(|references| references.len())
}

#[test]
fn a_row_names_only_what_its_table_needs() -> Result<(), StorageError> {
    let refused = Err(StorageError::StaleState);
    for table in TableId::ALL {
        // The rows of the history name nothing, like those of most tables. They have longer bodies.
        if table_schema(table).codec() != RecordCodecKind::Domain || table == TableId::History {
            continue;
        }
        let may_name: &[TableId] = match table {
            TableId::OpaqueRecord | TableId::NicknameReservation => &[TableId::Account],
            TableId::Session => &[TableId::Account, TableId::Channel],
            TableId::ChannelName => &[TableId::Channel],
            _ => &[],
        };
        for target in TableId::ALL {
            if target.is_integrity_tracked() {
                let expected = may_name.contains(&target).then_some(1);
                let found = references_of(table, &[target]);
                let expected = expected.ok_or(StorageError::StaleState);
                assert_eq!(found, expected, "{table:?} {target:?}");
            }
        }
    }
    let (account, channel) = (TableId::Account, TableId::Channel);
    assert_eq!(
        references_of(TableId::Session, &[account, channel, channel]),
        Ok(3)
    );
    assert_eq!(references_of(TableId::Session, &[]), Ok(0));
    // A name belongs to exactly one account or channel.
    for (table, target) in [
        (TableId::NicknameReservation, account),
        (TableId::ChannelName, channel),
    ] {
        assert_eq!(references_of(table, &[]), refused);
        assert_eq!(references_of(table, &[target, target]), refused);
    }
    Ok(())
}

#[test]
fn a_login_names_its_account_and_password_record_until_it_is_deleted() -> Result<(), StorageError> {
    let fixture = EngineFixture::create()?;
    let context = fixture.engine()?.seal_context()?;
    let network = NetworkId::from_bytes([61; 32]);
    let login_key = LoginIndexKey::from_bytes([62; 32]);
    let normalized =
        NormalizedLogin::prepare("reference-matrix").map_err(|_| StorageError::InvalidEncoding)?;
    let stored =
        LoginIndexStoredKey::new(1, derive_login_index(&login_key, network, &normalized)?)?;
    let live = LoginIndexValueKind::Live {
        account_id: AccountRandomId::from_bytes([63; 16]).to_account_id(),
        opaque_credential_id: OpaqueCredentialId::from_bytes([64; 32]),
    };
    let deleted = LoginIndexValueKind::Deleted { expires_at: 2 };
    let account_key = account_key_for_test(63)?;
    for (kind, expected) in [
        (live, &[TableId::Account, TableId::OpaqueRecord][..]),
        (deleted, &[]),
    ] {
        let content = LoginIndexValue::new(&stored, kind)?.encode()?;
        let named = row_references(TableId::LoginIndex, &stored.encode()?, &content, &context)?;
        assert!(
            named
                .iter()
                .map(RecordReference::table)
                .eq(expected.iter().copied())
        );
        assert!(
            named
                .iter()
                .all(|reference| *reference.key() == account_key)
        );
    }
    Ok(())
}
