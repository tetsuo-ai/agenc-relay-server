//! Rows that name others.
#![forbid(unsafe_code)]

use super::*;

const TABLE: TableId = TableId::RequestResult;

fn key(number: u32) -> Result<StoredKey, StorageError> {
    StoredKey::new(number.to_be_bytes().repeat(8))
}

/// Stores rows with these numbers. Each names the next one.
fn insert_chain(
    scratch: &mut ReferenceScratch<'_>,
    rows: std::ops::Range<u32>,
) -> Result<(), StorageError> {
    let mut writer = scratch.begin();
    for row in rows {
        let next = RecordReference::new(TABLE, key(row + 1)?)?;
        writer.insert(TABLE, &key(row)?, &[next])?;
    }
    writer.finish()
}

#[test]
fn everything_that_a_row_names_has_to_be_there() -> Result<(), StorageError> {
    let directory = TestDirectory::create("references")?;
    let mut scratch = ReferenceScratch::create(scratch(&directory, "references.redb")?, ALWAYS)?;
    scratch.validate()?;
    let rows = SCRATCH_SLICE_ROWS as u32;
    insert_chain(&mut scratch, 0..rows)?;
    // One transaction made the tables, and each row counts twice.
    assert_eq!(scratch.inner.charges.len(), 3);
    assert_eq!(scratch.validate(), Err(StorageError::StaleState));

    // The same key in another table is another row.
    let mut writer = scratch.begin();
    writer.insert(TableId::SpentInvite, &key(rows)?, &[])?;
    writer.finish()?;
    assert_eq!(scratch.validate(), Err(StorageError::StaleState));

    let mut writer = scratch.begin();
    writer.insert(TABLE, &key(rows)?, &[])?;
    writer.finish()?;
    scratch.validate()
}

#[test]
fn the_references_of_one_row_may_need_several_slices() -> Result<(), StorageError> {
    let directory = TestDirectory::create("many-references")?;
    let mut scratch = ReferenceScratch::create(scratch(&directory, "references.redb")?, ALWAYS)?;
    let mut targets = (0..crate::MAX_RECORD_REFERENCES as u32)
        .map(|number| RecordReference::new(TABLE, key(number)?))
        .collect::<Result<Vec<_>, _>>()?;
    let missing = RecordReference::new(TABLE, key(u32::MAX)?)?;
    targets.push(missing);
    let mut writer = scratch.begin();
    writer.insert(TableId::SpentInvite, &key(0)?, &targets)?;
    writer.finish()?;
    assert_eq!(scratch.inner.charges.len(), 3);
    let mut writer = scratch.begin();
    for target in &targets[..targets.len() - 1] {
        writer.insert(TABLE, target.key(), &[])?;
    }
    writer.finish()?;
    // Only the last one is missing.
    let present = crate::MAX_RECORD_REFERENCES;
    assert_eq!(scratch.validate_slice(0, present)?, Some(present as u64));
    assert_eq!(
        scratch.validate_slice(present as u64, 1),
        Err(StorageError::StaleState)
    );
    Ok(())
}

#[test]
fn references_are_checked_slice_by_slice() -> Result<(), StorageError> {
    let directory = TestDirectory::create("sliced-references")?;
    let mut scratch = ReferenceScratch::create(scratch(&directory, "references.redb")?, ALWAYS)?;
    insert_chain(&mut scratch, 0..7)?;
    insert_chain(&mut scratch, 7..10)?;
    assert_eq!(scratch.validate_slice(0, 4)?, Some(4));
    assert_eq!(scratch.validate_slice(4, 4)?, Some(8));
    assert_eq!(scratch.validate_slice(8, 1)?, Some(9));
    // The last row names one that is not there.
    assert_eq!(scratch.validate_slice(8, 4), Err(StorageError::StaleState));
    let mut writer = scratch.begin();
    writer.insert(TABLE, &key(10)?, &[])?;
    writer.finish()?;
    assert_eq!(scratch.validate_slice(8, 2)?, None);
    Ok(())
}
