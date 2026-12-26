//! What a plan asks for from outside, and what it does not take.
#![forbid(unsafe_code)]

use super::*;

#[test]
fn external_input_validation_covers_every_shape_and_clock_combination() {
    let requests = vec![
        ExternalInputRequest::UtcNow {
            request_sequence: 0,
        },
        ExternalInputRequest::MonotonicNow {
            request_sequence: 1,
        },
        ExternalInputRequest::Entropy {
            request_sequence: 2,
            purpose: EntropyPurpose::ChannelInstance(0),
            bytes: 16,
        },
        ExternalInputRequest::Entropy {
            request_sequence: 3,
            purpose: EntropyPurpose::Message(0),
            bytes: 16,
        },
        ExternalInputRequest::Entropy {
            request_sequence: 4,
            purpose: EntropyPurpose::Invite,
            bytes: 16,
        },
        ExternalInputRequest::Entropy {
            request_sequence: 5,
            purpose: EntropyPurpose::MaskEntry(0),
            bytes: 16,
        },
        ExternalInputRequest::ChannelKeyVerification {
            request_sequence: 6,
            target_index: 0,
        },
        ExternalInputRequest::ChannelKeyConstruction {
            request_sequence: 7,
            change_index: 0,
        },
    ];
    let valid = complete_external_inputs();
    assert_eq!(validate_external_inputs(&requests, &valid), Ok(()));
    let mut invalid = complete_external_inputs();
    invalid.channel_ids.clear();
    assert_eq!(
        validate_external_inputs(&requests, &invalid),
        Err(DomainError::ExternalInputMismatch)
    );
    let mut invalid = complete_external_inputs();
    invalid.key_verifiers.clear();
    assert_eq!(
        validate_external_inputs(&requests, &invalid),
        Err(DomainError::ExternalInputMismatch)
    );
    let mut invalid = complete_external_inputs();
    invalid.message_ids.clear();
    assert_eq!(
        validate_external_inputs(&requests, &invalid),
        Err(DomainError::ExternalInputMismatch)
    );
    let mut invalid = complete_external_inputs();
    invalid.invite_ids.clear();
    assert_eq!(
        validate_external_inputs(&requests, &invalid),
        Err(DomainError::ExternalInputMismatch)
    );
    let mut invalid = complete_external_inputs();
    invalid.entry_ids.clear();
    assert_eq!(
        validate_external_inputs(&requests, &invalid),
        Err(DomainError::ExternalInputMismatch)
    );
    // A key without a verdict was not tried, but none can be tried that nobody asked for.
    let mut untried = complete_external_inputs();
    untried.key_verdicts.clear();
    assert_eq!(validate_external_inputs(&requests, &untried), Ok(()));
    let mut invalid = complete_external_inputs();
    invalid.key_verdicts.insert(1, true);
    assert_eq!(
        validate_external_inputs(&requests, &invalid),
        Err(DomainError::ExternalInputMismatch)
    );
    assert_eq!(
        validate_requested_clocks(false, false, &ExternalInputs::default()),
        Ok(())
    );
    assert_eq!(
        validate_requested_clocks(
            true,
            false,
            &ExternalInputs {
                wall_clock_unavailable: true,
                ..ExternalInputs::default()
            },
        ),
        Err(DomainError::WallClockUnavailable)
    );
    assert_eq!(
        validate_requested_clocks(
            false,
            false,
            &ExternalInputs {
                wall_clock_unavailable: true,
                ..ExternalInputs::default()
            },
        ),
        Err(DomainError::ExternalInputMismatch)
    );
    assert_eq!(
        validate_requested_clocks(
            true,
            false,
            &ExternalInputs {
                wall_clock_unavailable: true,
                utc_now: Some(UtcMillisecond::from_unix_milliseconds(1_000)),
                ..ExternalInputs::default()
            },
        ),
        Err(DomainError::ExternalInputMismatch)
    );
    assert_eq!(
        validate_requested_clocks(true, false, &ExternalInputs::default()),
        Err(DomainError::ExternalInputMismatch)
    );
    assert_eq!(
        validate_requested_clocks(false, true, &ExternalInputs::default()),
        Err(DomainError::ExternalInputMismatch)
    );
    assert_eq!(
        validate_requested_clocks(
            true,
            true,
            &ExternalInputs {
                utc_now: Some(UtcMillisecond::from_unix_milliseconds(1_000)),
                ..ExternalInputs::default()
            },
        ),
        Err(DomainError::ExternalInputMismatch)
    );
    assert_eq!(
        take_one::<u8>(&mut Vec::new()),
        Err(DomainError::ExternalInputMismatch)
    );
    assert_eq!(
        take_one(&mut vec![1_u8, 2]),
        Err(DomainError::ExternalInputMismatch)
    );
    assert_eq!(take_one(&mut vec![7_u8]), Ok(7));
}
