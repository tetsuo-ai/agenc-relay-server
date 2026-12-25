//! An audited reload accepts only a success and a failure that tell how the same `REHASH` ends.
#![forbid(unsafe_code)]

use agenc_relay_admin::AdminAuditPhase::{Observed, OutcomeFailure, OutcomeSuccess};

use super::*;
use crate::state_core::are_outcomes_of_one_rehash;
use crate::test_support::audit::{audit_event_of, rehash_outcomes, signed_command};

#[test]
fn both_ends_of_one_rehash_belong_together() -> TestResult {
    let (success, failure) = rehash_outcomes()?;
    assert!(are_outcomes_of_one_rehash(&success, &failure));
    Ok(())
}

#[test]
fn a_pair_with_either_phase_wrong_is_refused() -> TestResult {
    let (success, failure) = rehash_outcomes()?;
    let observed = audit_event_of(Observed, &success.tbs().command, 50)?;
    assert!(!are_outcomes_of_one_rehash(&observed, &failure));
    assert!(!are_outcomes_of_one_rehash(&success, &observed));
    assert!(!are_outcomes_of_one_rehash(&failure, &success));
    Ok(())
}

#[test]
fn a_pair_of_another_command_is_refused() -> TestResult {
    for command in ["MOTD", "rehash :reload now", "REHASH"] {
        let command = signed_command(command)?;
        let success = audit_event_of(OutcomeSuccess, &command, 50)?;
        let failure = audit_event_of(OutcomeFailure, &command, 50)?;
        assert!(
            !are_outcomes_of_one_rehash(&success, &failure),
            "{}",
            command.tbs.command
        );
    }
    Ok(())
}

#[test]
fn outcomes_that_differ_in_more_than_their_phase_are_refused() -> TestResult {
    let (success, failure) = rehash_outcomes()?;
    let later = audit_event_of(OutcomeFailure, &success.tbs().command, 51)?;
    let (_, of_another_command) = rehash_outcomes()?;
    assert!(!are_outcomes_of_one_rehash(&success, &later));
    assert!(
        !are_outcomes_of_one_rehash(&success, &of_another_command),
        "the operator signed that command a second time"
    );
    assert!(are_outcomes_of_one_rehash(&success, &failure));
    Ok(())
}
