//! Rows that name others.
#![forbid(unsafe_code)]

use super::*;

#[test]
fn reference_scratch_detects_duplicates_and_missing_targets() -> Result<(), StorageError> {
    let directory = TestDirectory::create("references")?;
    let mut scratch =
        ReferenceScratch::create(scratch(&directory, "references.redb")?, &AlwaysAdmit)?;
    let source_key = StoredKey::new(vec![1_u8; 32])?;
    let target_key = StoredKey::new(vec![2_u8; 32])?;
    let target = RecordReference::new(TableId::RequestResult, target_key.clone())?;

    let mut writer = scratch.begin();
    writer.insert(
        TableId::RequestResult,
        &source_key,
        std::slice::from_ref(&target),
    )?;
    writer.finish()?;
    assert_eq!(scratch.validate(), Err(StorageError::StaleState));

    // A duplicate record is refused when its slice is published, whether the first copy
    // is in an earlier slice or in the same buffer.
    let mut writer = scratch.begin();
    writer.insert(TableId::RequestResult, &source_key, &[])?;
    assert_eq!(writer.finish(), Err(StorageError::StaleState));
    let mut writer = scratch.begin();
    writer.insert(TableId::RequestResult, &target_key, &[])?;
    writer.insert(TableId::RequestResult, &target_key, &[])?;
    assert_eq!(writer.finish(), Err(StorageError::StaleState));

    let mut writer = scratch.begin();
    writer.insert(TableId::RequestResult, &target_key, &[])?;
    writer.finish()?;
    scratch.validate()?;
    let usage = scratch.close();
    assert_eq!(usage.transactions, 3);
    assert!(usage.charged_bytes > 0);
    assert!(usage.peak_file_bytes >= usage.creation_bytes);
    assert!(!directory.path().join("references.redb").exists());
    Ok(())
}
