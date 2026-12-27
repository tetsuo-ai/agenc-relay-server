//! What a plan asks for from outside, and what it does not take.
#![forbid(unsafe_code)]

use super::super::requests::{contains_duplicate, validate_external_inputs};
use super::*;

/// One request of each kind, with what fits them.
fn everything() -> (Vec<ExternalInputRequest>, ExternalInputs) {
    let requests = vec![
        ExternalInputRequest::UtcNow,
        ExternalInputRequest::MonotonicNow,
        ExternalInputRequest::Entropy(EntropyPurpose::ChannelInstance),
        ExternalInputRequest::Entropy(EntropyPurpose::Message),
        ExternalInputRequest::Entropy(EntropyPurpose::Invite),
        ExternalInputRequest::Entropy(EntropyPurpose::MaskEntry),
        ExternalInputRequest::ChannelKeyVerification(0),
        ExternalInputRequest::ChannelKeyConstruction(0),
    ];
    let inputs = ExternalInputs {
        utc_now: Some(UtcMillisecond::from_unix_milliseconds(1_000)),
        monotonic_now: Some(MonotonicTick::from_ticks(1)),
        channel_ids: vec![ChannelInstanceId::from_bytes(bytes(1))],
        message_ids: vec![MessageId::from_bytes(bytes(2))],
        invite_ids: vec![InviteId::from_bytes(bytes(3))],
        entry_ids: vec![EntryId::from_bytes(bytes(4))],
        key_verdicts: BTreeMap::from([(0, true)]),
        key_verifiers: vec![crate::ChannelKeyVerifier::new(bytes(6), [7; 32])],
        ..ExternalInputs::default()
    };
    (requests, inputs)
}

#[test]
fn a_plan_takes_what_it_asked_for() {
    let (requests, mut inputs) = everything();
    assert_eq!(validate_external_inputs(&requests, &inputs), Ok(()));
    // A key without a verdict was not tried.
    inputs.key_verdicts.clear();
    assert_eq!(validate_external_inputs(&requests, &inputs), Ok(()));
    assert_eq!(
        validate_external_inputs(&[], &ExternalInputs::default()),
        Ok(())
    );
}

#[test]
fn a_plan_does_not_go_on_without_something_that_it_asked_for() {
    let without: [fn(&mut ExternalInputs); 7] = [
        |inputs| inputs.utc_now = None,
        |inputs| inputs.monotonic_now = None,
        |inputs| inputs.channel_ids.clear(),
        |inputs| inputs.message_ids.clear(),
        |inputs| inputs.invite_ids.clear(),
        |inputs| inputs.entry_ids.clear(),
        |inputs| inputs.key_verifiers.clear(),
    ];
    for (index, take_away) in without.into_iter().enumerate() {
        let (requests, mut inputs) = everything();
        take_away(&mut inputs);
        let refused = validate_external_inputs(&requests, &inputs);
        assert_eq!(refused, Err(DomainError::ExternalInputMismatch), "{index}");
    }
}

#[test]
fn a_plan_does_not_take_what_nobody_asked_for() {
    let kinds = everything().0.len();
    for index in 0..kinds {
        let (mut requests, inputs) = everything();
        requests.remove(index);
        let refused = validate_external_inputs(&requests, &inputs);
        assert_eq!(refused, Err(DomainError::ExternalInputMismatch), "{index}");
    }
    let (requests, mut inputs) = everything();
    inputs.key_verdicts.insert(1, true);
    assert_eq!(
        validate_external_inputs(&requests, &inputs),
        Err(DomainError::ExternalInputMismatch)
    );
}

#[test]
fn an_identifier_that_comes_twice_is_found_at_every_place() {
    assert!(!contains_duplicate::<u8>(&[]));
    assert!(!contains_duplicate(&[1, 2, 3]));
    for values in [[1, 1, 2], [1, 2, 1], [2, 1, 1]] {
        assert!(contains_duplicate(&values), "{values:?}");
    }
}
