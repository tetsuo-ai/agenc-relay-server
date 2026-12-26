//! The names of users, channels, accounts and relays.

use std::borrow::Cow;
use std::cmp::Ordering;
use std::hash::{Hash, Hasher};

use precis_profiles::precis_core::profile::{PrecisFastInvocation as _, Rules as _};
use precis_profiles::{Nickname as PrecisNickname, UsernameCaseMapped};
use zeroize::Zeroize;

use crate::{SERVER_PREFIX_NAME_BYTES, ValidationError};

/// The longest text that is prepared as a login or a display name.
pub const MAX_PRECIS_INPUT_BYTES: usize = 256;
/// The longest display name.
pub const MAX_DISPLAY_NAME_BYTES: usize = 64;
/// The longest name of a channel, with its `#`.
pub const MAX_CHANNEL_NAME_BYTES: usize = 64;
const MAX_DNS_LABEL_BYTES: usize = 63;
const MAX_DNS_NAME_BYTES: usize = 253;
/// So often the rules for a display name are applied until nothing changes any more. A name that
/// still changes then is refused (RFC 8266 section 2.1, RFC 8264 section 7).
const PRECIS_ENFORCEMENT_PASSES: usize = 3;

fn is_ascii_name_character(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-')
}

fn ascii_lowercase_copy(input: &str) -> Result<String, ValidationError> {
    let mut canonical = String::new();
    canonical
        .try_reserve_exact(input.len())
        .map_err(|_| ValidationError::AllocationFailed)?;
    for byte in input.bytes() {
        canonical.push(char::from(byte.to_ascii_lowercase()));
    }
    Ok(canonical)
}

fn fallible_string_copy(input: &str) -> Result<String, ValidationError> {
    let mut output = String::new();
    output
        .try_reserve_exact(input.len())
        .map_err(|_| ValidationError::AllocationFailed)?;
    output.push_str(input);
    Ok(output)
}

fn into_owned_fallible(input: Cow<'_, str>) -> Result<String, ValidationError> {
    match input {
        Cow::Borrowed(value) => fallible_string_copy(value),
        Cow::Owned(value) => Ok(value),
    }
}

/// A nickname. Two that differ only in upper and lower case are the same.
#[derive(Clone)]
pub struct Nickname {
    presentation: String,
    canonical: String,
}

impl Nickname {
    /// Checks a nickname without a copy of it.
    pub fn validate(input: &str) -> Result<(), ValidationError> {
        let Some((&first, remaining)) = input.as_bytes().split_first() else {
            return Err(ValidationError::Empty);
        };
        if input.len() > 32 {
            return Err(ValidationError::TooLong);
        }
        if !(first.is_ascii_alphabetic() || first == b'_')
            || !remaining.iter().copied().all(is_ascii_name_character)
        {
            return Err(ValidationError::InvalidCharacter);
        }
        Ok(())
    }

    /// Parses the exact portable nickname grammar.
    pub fn parse(input: &str) -> Result<Self, ValidationError> {
        Self::validate(input)?;
        let canonical = ascii_lowercase_copy(input)?;
        let mut presentation = String::new();
        presentation
            .try_reserve_exact(input.len())
            .map_err(|_| ValidationError::AllocationFailed)?;
        presentation.push_str(input);
        Ok(Self {
            presentation,
            canonical,
        })
    }

    /// The name as it was given.
    #[must_use]
    pub fn presentation(&self) -> &str {
        &self.presentation
    }

    /// The name in lower case, for comparisons.
    #[must_use]
    pub fn canonical(&self) -> &str {
        &self.canonical
    }
}

impl PartialEq for Nickname {
    fn eq(&self, other: &Self) -> bool {
        self.canonical == other.canonical
    }
}

impl Eq for Nickname {}

impl PartialOrd for Nickname {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Nickname {
    fn cmp(&self, other: &Self) -> Ordering {
        self.canonical.cmp(&other.canonical)
    }
}

impl Hash for Nickname {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.canonical.hash(state);
    }
}

/// The name of a channel. Two that differ only in upper and lower case are the same.
#[derive(Clone)]
pub struct ChannelName {
    presentation: String,
    canonical: String,
}

impl ChannelName {
    /// Checks a channel name without a copy of it.
    pub fn validate(input: &str) -> Result<(), ValidationError> {
        let Some((&prefix, remaining)) = input.as_bytes().split_first() else {
            return Err(ValidationError::Empty);
        };
        if input.len() < 2 {
            return Err(ValidationError::TooShort);
        }
        if input.len() > MAX_CHANNEL_NAME_BYTES {
            return Err(ValidationError::TooLong);
        }
        if prefix != b'#' {
            return Err(ValidationError::InvalidPrefix);
        }
        if !remaining
            .iter()
            .copied()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-' | b'+'))
        {
            return Err(ValidationError::InvalidCharacter);
        }
        Ok(())
    }

    /// Parses one channel name.
    pub fn parse(input: &str) -> Result<Self, ValidationError> {
        Self::validate(input)?;
        let canonical = ascii_lowercase_copy(input)?;
        let mut presentation = String::new();
        presentation
            .try_reserve_exact(input.len())
            .map_err(|_| ValidationError::AllocationFailed)?;
        presentation.push_str(input);
        Ok(Self {
            presentation,
            canonical,
        })
    }

    /// The name as it was given.
    #[must_use]
    pub fn presentation(&self) -> &str {
        &self.presentation
    }

    /// The name in lower case, for comparisons.
    #[must_use]
    pub fn canonical(&self) -> &str {
        &self.canonical
    }
}

impl PartialEq for ChannelName {
    fn eq(&self, other: &Self) -> bool {
        self.canonical == other.canonical
    }
}

impl Eq for ChannelName {}

impl PartialOrd for ChannelName {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for ChannelName {
    fn cmp(&self, other: &Self) -> Ordering {
        self.canonical.cmp(&other.canonical)
    }
}

impl Hash for ChannelName {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.canonical.hash(state);
    }
}

fn is_space_separator(character: char) -> bool {
    matches!(
        character,
        '\u{0020}' | '\u{00a0}' | '\u{1680}' | '\u{2000}'
            ..='\u{200a}' | '\u{202f}' | '\u{205f}' | '\u{3000}'
    )
}

fn canonicalize_precis_spaces(input: &str) -> Result<String, ValidationError> {
    if input.len() > MAX_PRECIS_INPUT_BYTES {
        return Err(ValidationError::TooLong);
    }
    collapse_precis_spaces(input)
}

/// Makes one ordinary space out of any number of spaces of any kind, and takes away those at both
/// ends (the additional mapping rule of RFC 8266).
fn collapse_precis_spaces(input: &str) -> Result<String, ValidationError> {
    let mut canonical = String::new();
    canonical
        .try_reserve_exact(input.len())
        .map_err(|_| ValidationError::AllocationFailed)?;
    let mut pending_space = false;
    for character in input.chars() {
        if is_space_separator(character) {
            pending_space = !canonical.is_empty();
            continue;
        }
        if pending_space {
            canonical.push(' ');
            pending_space = false;
        }
        canonical.push(character);
    }
    Ok(canonical)
}

/// The name with which a user logs in. Other users never see it.
pub struct NormalizedLogin(String);

impl NormalizedLogin {
    /// Prepares a login as the profile UsernameCaseMapped of RFC 8265 says.
    ///
    /// The profile checks the characters before it changes them, so it can return some that it
    /// refuses, such as "≠" from "=" and a combining stroke. Such a login is refused here: the
    /// relay takes a login only in a form that the profile leaves as it is.
    pub fn prepare(input: &str) -> Result<Self, ValidationError> {
        if input.len() > MAX_PRECIS_INPUT_BYTES {
            return Err(ValidationError::TooLong);
        }
        let normalized = Self::enforce(input)?;
        if Self::enforce(normalized.as_str())?.0 != normalized.0 {
            return Err(ValidationError::PrecisRejected);
        }
        if !(3..=64).contains(&normalized.0.len()) {
            return Err(if normalized.0.len() < 3 {
                ValidationError::TooShort
            } else {
                ValidationError::TooLong
            });
        }
        Ok(normalized)
    }

    fn enforce(input: &str) -> Result<Self, ValidationError> {
        UsernameCaseMapped::enforce(input)
            .map_err(|_| ValidationError::PrecisRejected)
            .and_then(into_owned_fallible)
            .map(Self)
    }

    /// Borrows the prepared login.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl Drop for NormalizedLogin {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

/// The name of an account that everybody can see. Upper and lower case are different.
pub struct AccountLabel(String);

impl AccountLabel {
    /// Checks a label without a copy of it.
    pub fn validate(input: &str) -> Result<(), ValidationError> {
        let Some((&first, remaining)) = input.as_bytes().split_first() else {
            return Err(ValidationError::Empty);
        };
        if input.len() > 32 {
            return Err(ValidationError::TooLong);
        }
        if !first.is_ascii_alphanumeric()
            || !remaining
                .iter()
                .copied()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
        {
            return Err(ValidationError::InvalidCharacter);
        }
        Ok(())
    }

    /// Parses the closed safe-ASCII account-label grammar.
    pub fn parse(input: &str) -> Result<Self, ValidationError> {
        Self::validate(input)?;
        fallible_string_copy(input).map(Self)
    }

    /// Borrows the label.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// The name that people see beside a nickname. It is not unique and gives no rights.
pub struct DisplayName(String);

impl DisplayName {
    /// Prepares a name as RFC 8266 says. Its rules are applied until the name does not change any
    /// more, because the normalization can make new spaces.
    ///
    /// A text of spaces only gives the empty name, which is that of a user who gives none.
    pub fn prepare(input: &str) -> Result<Self, ValidationError> {
        let mut current = canonicalize_precis_spaces(input)?;
        if current.is_empty() {
            return Ok(Self(current));
        }
        for _pass in 0..PRECIS_ENFORCEMENT_PASSES {
            let next = enforce_nickname_rules(&current)?;
            if next == current {
                if current.len() > MAX_DISPLAY_NAME_BYTES {
                    return Err(ValidationError::TooLong);
                }
                return Ok(Self(current));
            }
            current = next;
        }
        Err(ValidationError::PrecisRejected)
    }

    /// Borrows the prepared name.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Applies the rules of RFC 8266 section 2.3 once: no forbidden character, single spaces, the
/// normal form NFKC, and not empty. The first and the third come from the crate `precis_profiles`.
fn enforce_nickname_rules(input: &str) -> Result<String, ValidationError> {
    PrecisNickname::prepare(input).map_err(|_| ValidationError::PrecisRejected)?;
    let spaced = collapse_precis_spaces(input)?;
    let normalized = PrecisNickname::new()
        .normalization_rule(spaced)
        .map_err(|_| ValidationError::PrecisRejected)?;
    if normalized.is_empty() {
        return Err(ValidationError::PrecisRejected);
    }
    into_owned_fallible(normalized)
}

/// Checks that a text is a DNS name with a dot in lower case. An IPv4 address has this form too.
pub fn validate_dns_name(text: &str) -> Result<(), ValidationError> {
    if text.is_empty() {
        return Err(ValidationError::Empty);
    }
    if text.len() > MAX_DNS_NAME_BYTES {
        return Err(ValidationError::TooLong);
    }
    if !text.contains('.') || !text.split('.').all(is_dns_label) {
        return Err(ValidationError::InvalidCharacter);
    }
    Ok(())
}

fn is_dns_label(label: &str) -> bool {
    if label.is_empty()
        || label.len() > MAX_DNS_LABEL_BYTES
        || label.starts_with('-')
        || label.ends_with('-')
    {
        return false;
    }
    label
        .bytes()
        .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
}

/// The name of a relay: a DNS name that leaves enough room in the lines that begin with it.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct ServerName(String);

impl ServerName {
    /// Accepts DNS names of at most 127 characters.
    pub fn parse(text: &str) -> Result<Self, ValidationError> {
        Self::validate(text)?;
        fallible_string_copy(text).map(Self)
    }

    /// Checks a name without a copy of it.
    pub fn validate(text: &str) -> Result<(), ValidationError> {
        if text.len() as u64 > SERVER_PREFIX_NAME_BYTES {
            return Err(ValidationError::TooLong);
        }
        validate_dns_name(text)
    }

    /// Borrows the name.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// What other users see in place of a user name and an address. Both parts are random.
#[derive(Clone, Copy, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct PublicCloak {
    user_component: [u8; 10],
    host_component: [u8; 16],
}

impl PublicCloak {
    /// Reads the two parts, 10 and 16 characters of base32 in lower case.
    pub fn parse(user: &str, host: &str) -> Result<Self, ValidationError> {
        if user.len() != 10 || host.len() != 16 {
            return Err(ValidationError::IdentifierLength);
        }
        if !user
            .bytes()
            .chain(host.bytes())
            .all(|byte| matches!(byte, b'a'..=b'z' | b'2'..=b'7'))
        {
            return Err(ValidationError::InvalidCharacter);
        }
        let mut user_component = [0_u8; 10];
        let mut host_component = [0_u8; 16];
        user_component.copy_from_slice(user.as_bytes());
        host_component.copy_from_slice(host.as_bytes());
        Ok(Self {
            user_component,
            host_component,
        })
    }

    /// Reads the two parts as bytes.
    pub fn from_components(
        user_component: [u8; 10],
        host_component: [u8; 16],
    ) -> Result<Self, ValidationError> {
        let user =
            std::str::from_utf8(&user_component).map_err(|_| ValidationError::InvalidUtf8)?;
        let host =
            std::str::from_utf8(&host_component).map_err(|_| ValidationError::InvalidUtf8)?;
        Self::parse(user, host)
    }

    /// The part in place of the user name.
    #[must_use]
    pub const fn user_component(&self) -> &[u8; 10] {
        &self.user_component
    }

    /// The part in place of the address.
    #[must_use]
    pub const fn host_component(&self) -> &[u8; 16] {
        &self.host_component
    }
}
