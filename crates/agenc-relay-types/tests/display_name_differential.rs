#![forbid(unsafe_code)]

//! Differential check of display-name preparation against an RFC 8266 model
//! over the generated inputs.

#[path = "support/name_inputs.rs"]
mod name_inputs;

use std::error::Error;

use agenc_relay_types::{
    DisplayName, MAX_DISPLAY_NAME_BYTES, MAX_PRECIS_INPUT_BYTES, ValidationError,
};
use name_inputs::{SPACE_SEPARATORS, for_each_input, nfkc};
use precis_profiles::Nickname;
use precis_profiles::precis_core::profile::PrecisFastInvocation as _;

type TestResult = Result<(), Box<dyn Error>>;
type Prepared = Result<String, ValidationError>;

const RANDOM_INPUTS: usize = 500_000;

/// The RFC 8266 additional mapping rule (Section 2.1, rule 2).
fn model_map_spaces(text: &str) -> String {
    text.split(|character| SPACE_SEPARATORS.contains(&character))
        .filter(|word| !word.is_empty())
        .collect::<Vec<_>>()
        .join(" ")
}

/// RFC 8266 enforcement (Section 2.3): the FreeformClass check of Section
/// 2.2, the additional mapping rule, NFKC and the non-empty check, repeated
/// until stable for at most four applications (Section 2.1 and RFC 8264
/// Section 7), with the adapter's input and result bounds. Spaces alone give
/// the empty name before RFC 8266 applies.
fn model_prepare(input: &str) -> Prepared {
    if input.len() > MAX_PRECIS_INPUT_BYTES {
        return Err(ValidationError::TooLong);
    }
    if model_map_spaces(input).is_empty() {
        return Ok(String::new());
    }
    let mut current = input.to_owned();
    for _application in 0..4 {
        Nickname::prepare(current.as_str()).map_err(|_| ValidationError::PrecisRejected)?;
        let next = nfkc(&model_map_spaces(&current));
        if next.is_empty() {
            return Err(ValidationError::PrecisRejected);
        }
        if next == current {
            if current.len() > MAX_DISPLAY_NAME_BYTES {
                return Err(ValidationError::TooLong);
            }
            return Ok(current);
        }
        current = next;
    }
    Err(ValidationError::PrecisRejected)
}

#[test]
fn preparation_equals_the_model_and_is_stable() -> TestResult {
    let mut inputs = 0_usize;
    let mut differences = Vec::new();
    for_each_input(RANDOM_INPUTS, |input| {
        inputs += 1;
        let prepared = DisplayName::prepare(input).map(|name| name.as_str().to_owned());
        let model = model_prepare(input);
        if prepared != model {
            differences.push(format!("model {input:?}: {prepared:?} != {model:?}"));
        }
        // A stored name must restore to itself.
        if let Ok(name) = &prepared
            && DisplayName::prepare(name).map(|again| again.as_str() == name) != Ok(true)
        {
            differences.push(format!("prepared name {name:?} not kept"));
        }
    });
    differences.truncate(20);
    assert!(differences.is_empty(), "{differences:#?}");
    assert!(inputs > 3_000_000);
    Ok(())
}
