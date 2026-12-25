#![forbid(unsafe_code)]

//! The name with which a user logs in. The client prepares it, and the relay takes only what is its
//! own prepared form.

#[path = "support/name_inputs.rs"]
mod name_inputs;

use agenc_relay_types::{NormalizedLogin, ValidationError};
use name_inputs::for_each_input;

/// Every printable ASCII character with every general combining mark.
fn marked_ascii() -> impl Iterator<Item = String> {
    ('!'..='~').flat_map(|base| ('\u{300}'..='\u{36f}').map(move |mark| format!("ab{base}{mark}")))
}

fn problem(input: &str) -> Option<String> {
    let login = match NormalizedLogin::prepare(input) {
        Ok(login) => login,
        Err(
            ValidationError::TooShort | ValidationError::TooLong | ValidationError::PrecisRejected,
        ) => return None,
        Err(error) => return Some(format!("{input:?}: {error:?}")),
    };
    let again = NormalizedLogin::prepare(login.as_str());
    let again = again.as_ref().map(NormalizedLogin::as_str);
    (again != Ok(login.as_str())).then(|| format!("{input:?} -> {:?} -> {again:?}", login.as_str()))
}

#[test]
fn every_prepared_login_is_its_own_prepared_form() {
    let mut problems = Vec::new();
    for input in marked_ascii() {
        problems.extend(problem(&input));
    }
    for_each_input(200_000, |input| problems.extend(problem(input)));
    problems.truncate(20);
    assert!(problems.is_empty(), "{problems:#?}");
}

#[test]
fn preparation_cannot_make_a_character_that_no_login_may_have() {
    let not_equal = ["ab\u{2260}", "ab=\u{338}"];
    let cherokee = ["\u{ab70}\u{ab71}", "\u{13a0}\u{13a1}"];
    for login in [not_equal, cherokee].concat() {
        assert_eq!(
            NormalizedLogin::prepare(login).err(),
            Some(ValidationError::PrecisRejected),
            "{login:?}"
        );
    }
    let login = NormalizedLogin::prepare("Cafe\u{301}=1").unwrap();
    assert_eq!(login.as_str(), "caf\u{e9}=1");
}
