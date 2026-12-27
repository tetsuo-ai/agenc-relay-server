#![forbid(unsafe_code)]

//! How large the copies may be that an edge reads when it starts. A running edge can store a copy in
//! use and a new one, each as large as a copy may be, so each has a limit of its own.

use super::{EdgeRestoreCause, MAX_COPY_BYTES, MAX_EDGE_ENTRIES, Restore};
use crate::RuntimeError;

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[test]
fn the_copy_in_use_and_the_new_one_can_both_be_as_large_as_a_copy_may_be() -> TestResult {
    let mut restore = Restore::default();
    let mut cause = EdgeRestoreCause::Unclassified;
    restore.charge_generation(false, MAX_COPY_BYTES, &mut cause)?;
    restore.charge_generation(true, MAX_COPY_BYTES, &mut cause)?;
    assert_eq!(cause, EdgeRestoreCause::Unclassified);
    Ok(())
}

#[test]
fn a_copy_with_too_many_bytes_is_refused_by_its_name() -> TestResult {
    let mut restore = Restore::default();
    let mut cause = EdgeRestoreCause::Unclassified;
    restore.charge_generation(false, MAX_COPY_BYTES, &mut cause)?;
    assert_eq!(
        restore.charge_generation(false, 1, &mut cause),
        Err(RuntimeError::LimitExceeded)
    );
    assert_eq!(cause, EdgeRestoreCause::ActiveProjectionCeiling);

    let mut restore = Restore::default();
    let mut cause = EdgeRestoreCause::Unclassified;
    restore.charge_generation(true, MAX_COPY_BYTES, &mut cause)?;
    assert_eq!(
        restore.charge_generation(true, 1, &mut cause),
        Err(RuntimeError::LimitExceeded)
    );
    assert_eq!(cause, EdgeRestoreCause::PendingProjectionCeiling);
    Ok(())
}

#[test]
fn a_copy_with_too_many_entries_is_refused_by_its_name() -> TestResult {
    let mut restore = Restore::default();
    let mut cause = EdgeRestoreCause::Unclassified;
    for _ in 0..MAX_EDGE_ENTRIES {
        restore.charge_generation(false, 0, &mut cause)?;
        restore.charge_generation(true, 0, &mut cause)?;
    }
    assert_eq!(cause, EdgeRestoreCause::Unclassified);
    assert_eq!(
        restore.charge_generation(false, 0, &mut cause),
        Err(RuntimeError::LimitExceeded)
    );
    assert_eq!(cause, EdgeRestoreCause::ActiveProjectionCeiling);
    assert_eq!(
        restore.charge_generation(true, 0, &mut cause),
        Err(RuntimeError::LimitExceeded)
    );
    assert_eq!(cause, EdgeRestoreCause::PendingProjectionCeiling);
    Ok(())
}
