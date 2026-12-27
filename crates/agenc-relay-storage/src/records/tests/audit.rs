#![forbid(unsafe_code)]

use super::*;

#[test]
fn an_audit_record_keeps_its_signed_body_exactly() -> Result<(), StorageError> {
    let body = vec![0xA5; 512];
    let value =
        PersistentRecordValue::new(TableId::Audit, 2, 8, 0, None, Vec::new(), body.clone())?;
    let plaintext = value.encode()?;
    assert_eq!(
        PersistentRecordValue::decode(TableId::Audit, &plaintext)?.body(),
        body
    );
    let key = StoredKey::new(7_u64.to_be_bytes().to_vec())?;
    validate_record_plaintext(TableId::Audit, &key, 1, &plaintext)?;
    assert_eq!(
        validate_record_plaintext(TableId::Audit, &key, 2, &plaintext),
        Err(StorageError::UnsupportedVersion)
    );
    Ok(())
}

#[test]
fn the_audit_log_has_two_kinds_of_events_and_one_of_summaries() {
    assert!(record_kind_is_valid(TableId::Audit, 1));
    assert!(!record_kind_is_valid(TableId::Audit, 0));
    assert!(!record_kind_is_valid(TableId::Audit, 3));
    assert!(record_kind_is_valid(TableId::AuditCheckpoint, 1));
    assert!(!record_kind_is_valid(TableId::AuditCheckpoint, 2));
}
