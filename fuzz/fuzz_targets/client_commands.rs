#![forbid(unsafe_code)]
#![no_main]

//! What a registered client sends, and the names and numbers in it. The input is one line. It is
//! read as a command and as each kind of value.

use std::fmt::Debug;

use agenc_relay_client_wire::{
    AccessTokenPolicy, CanonicalBase64Url, FramedLine, RegistrationCommand, parse_message,
    parse_registration_command, parse_u64_decimal, split_payload,
    validate_post_registration_command,
};
use agenc_relay_types::{
    AccountId, AccountLabel, ChannelName, DisplayName, MAX_DISPLAY_NAME_BYTES, MaskSubject,
    Nickname, NormalizedLogin, ServerName, TypedMask, UserId,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    check_command(text);
    check_names(text);
    check_prepared_names(text);
    check_mask(text);
    check_values(text);
});

/// Both ways to read a command agree about the ones that need a registration.
fn check_command(text: &str) {
    let Ok(line) = FramedLine::new(text) else {
        return;
    };
    let Ok(Some(message)) = parse_message(line) else {
        return;
    };
    let kind = validate_post_registration_command(&message).map(|command| command.kind());
    let command = parse_registration_command(&message, AccessTokenPolicy::IgnoreCompatibilityPass);
    match command {
        Ok(RegistrationCommand::PostRegistration(found)) => assert_eq!(kind, Ok(found)),
        _ => assert!(kind.is_err()),
    }
}

/// Names that are taken as they are, or refused.
fn check_names(text: &str) {
    if let Ok(name) = Nickname::parse(text) {
        assert_eq!(name.presentation(), text);
        let canonical = Nickname::parse(name.canonical());
        assert!(canonical.is_ok_and(|other| other == name));
    }
    if let Ok(name) = ChannelName::parse(text) {
        assert_eq!(name.presentation(), text);
        let canonical = ChannelName::parse(name.canonical());
        assert!(canonical.is_ok_and(|other| other.canonical() == name.canonical()));
    }
    if let Ok(label) = AccountLabel::parse(text) {
        assert_eq!(label.as_str(), text);
    }
    if let Ok(name) = ServerName::parse(text) {
        assert_eq!(name.as_str(), text);
    }
}

/// Names that are brought into a normal form, which has to be its own normal form.
fn check_prepared_names(text: &str) {
    if let Ok(name) = DisplayName::prepare(text) {
        assert!(name.as_str().len() <= MAX_DISPLAY_NAME_BYTES);
        let again = DisplayName::prepare(name.as_str());
        assert!(again.is_ok_and(|again| again.as_str() == name.as_str()));
    }
    if let Ok(login) = NormalizedLogin::prepare(text) {
        let again = NormalizedLogin::prepare(login.as_str());
        assert!(again.is_ok_and(|again| again.as_str() == login.as_str()));
    }
}

fn check_mask(text: &str) {
    let Ok(mask) = TypedMask::parse(text) else {
        return;
    };
    if let MaskSubject::Nickname(glob) | MaskSubject::Cloak(glob) = mask.subject() {
        let _ = glob.is_match("a_long_nickname_with_32_letters_");
        let _ = glob.is_match("abcdefgh23.ijklmnopqrstuvwx");
    }
}

/// Identifiers and numbers have one text.
fn check_values(text: &str) {
    check_text(text, AccountId::parse(text), |id| id.to_text());
    check_text(text, UserId::parse(text), |id| id.to_base64url());
    check_text(text, parse_u64_decimal(text), |number| number.to_string());
    check_text(text, CanonicalBase64Url::parse(text, 1, 96), |value| {
        split_payload(value.as_bytes())
            .iter()
            .map(|chunk| chunk.as_str())
            .collect()
    });
}

fn check_text<T, E: Debug>(text: &str, value: Result<T, E>, write: impl Fn(T) -> String) {
    if let Ok(value) = value {
        assert_eq!(write(value), text);
    }
}
