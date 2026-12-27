//! The masks with which channels name users, and their patterns.

use crate::{AccountRandomId, UserId, ValidationError};

/// The longest pattern.
pub const MAX_GLOB_BYTES: usize = 96;
/// The longest mask.
pub const MAX_TYPED_MASK_BYTES: usize = 128;

#[derive(Clone, Copy, Eq, PartialEq)]
enum GlobCase {
    AsciiInsensitive,
    Exact,
}

/// A pattern with `*` for any characters and `?` for a single one.
#[derive(Clone, Eq, PartialEq)]
pub struct CompiledGlob {
    pattern: String,
    case: GlobCase,
}

impl CompiledGlob {
    fn compile(input: &str, case: GlobCase) -> Result<Self, ValidationError> {
        if !(1..=MAX_GLOB_BYTES).contains(&input.len()) {
            return Err(if input.is_empty() {
                ValidationError::Empty
            } else {
                ValidationError::TooLong
            });
        }
        if !input.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-' | b'*' | b'?')
        }) {
            return Err(ValidationError::InvalidCharacter);
        }
        let mut pattern = String::new();
        pattern
            .try_reserve_exact(input.len())
            .map_err(|_| ValidationError::AllocationFailed)?;
        let mut previous_star = false;
        for byte in input.bytes() {
            if byte == b'*' && previous_star {
                continue;
            }
            let canonical = if case == GlobCase::AsciiInsensitive {
                byte.to_ascii_lowercase()
            } else {
                byte
            };
            pattern.push(char::from(canonical));
            previous_star = byte == b'*';
        }
        Ok(Self { pattern, case })
    }

    /// Each bit of `states` says whether the pattern can fit up to its position. So no way to fit it
    /// is tried twice, however many there are. A star also fits nothing, so the position behind it
    /// is reached at once.
    fn skip_stars(&self, mut states: u128) -> u128 {
        loop {
            let mut expanded = states;
            for (position, token) in self.pattern.bytes().enumerate() {
                let active = states & (1_u128 << position) != 0;
                if active && token == b'*' {
                    expanded |= 1_u128 << (position + 1);
                }
            }
            if expanded == states {
                return states;
            }
            states = expanded;
        }
    }

    /// Whether the pattern fits the whole text.
    #[must_use]
    pub fn is_match(&self, input: &str) -> bool {
        if !input.is_ascii() {
            return false;
        }
        let mut states = self.skip_stars(1);
        for input_byte in input.bytes() {
            let candidate = if self.case == GlobCase::AsciiInsensitive {
                input_byte.to_ascii_lowercase()
            } else {
                input_byte
            };
            let mut next = 0_u128;
            for (position, token) in self.pattern.bytes().enumerate() {
                if states & (1_u128 << position) == 0 {
                    continue;
                }
                if token == b'*' {
                    next |= 1_u128 << position;
                    continue;
                }
                if token == b'?' || token == candidate {
                    next |= 1_u128 << (position + 1);
                }
            }
            states = self.skip_stars(next);
        }
        states & (1_u128 << self.pattern.len()) != 0
    }

    /// The pattern without repeated stars, and in lower case if the case does not matter.
    #[must_use]
    pub fn pattern(&self) -> &str {
        &self.pattern
    }
}

/// Whom a mask names.
#[derive(Clone, Eq, PartialEq)]
pub enum MaskSubject {
    /// An account.
    Account(AccountRandomId),
    /// A single session.
    User(UserId),
    /// Everybody whose nickname fits, in upper or lower case.
    Nickname(CompiledGlob),
    /// Everybody whose cloaked address fits.
    Cloak(CompiledGlob),
}

/// A mask.
#[derive(Clone, Eq, PartialEq)]
pub struct TypedMask {
    quiet: bool,
    subject: MaskSubject,
}

impl TypedMask {
    /// Reads `$a:<account>`, `$u:<user>`, `$n:<nickname>` or `$c:<cloak>`, also with `$q:` in front.
    pub fn parse(input: &str) -> Result<Self, ValidationError> {
        if input.len() > MAX_TYPED_MASK_BYTES {
            return Err(ValidationError::TooLong);
        }
        if let Some(inner) = input.strip_prefix("$q:") {
            let mut mask = Self::parse_subject(inner)?;
            mask.quiet = true;
            return Ok(mask);
        }
        Self::parse_subject(input)
    }

    fn parse_subject(input: &str) -> Result<Self, ValidationError> {
        if input.starts_with("$q:") {
            return Err(ValidationError::InvalidMask);
        }
        let subject = if let Some(value) = input.strip_prefix("$a:") {
            MaskSubject::Account(AccountRandomId::parse(value)?)
        } else if let Some(value) = input.strip_prefix("$u:") {
            MaskSubject::User(UserId::parse(value)?)
        } else if let Some(value) = input.strip_prefix("$n:") {
            MaskSubject::Nickname(CompiledGlob::compile(value, GlobCase::AsciiInsensitive)?)
        } else if let Some(value) = input.strip_prefix("$c:") {
            MaskSubject::Cloak(CompiledGlob::compile(value, GlobCase::Exact)?)
        } else {
            return Err(ValidationError::InvalidPrefix);
        };
        Ok(Self {
            quiet: false,
            subject,
        })
    }

    /// The mask as [`Self::parse`] reads it.
    #[must_use]
    pub fn to_text(&self) -> String {
        let subject = match &self.subject {
            MaskSubject::Account(account) => format!("$a:{}", account.to_text()),
            MaskSubject::User(user_id) => format!("$u:{}", user_id.to_base64url()),
            MaskSubject::Nickname(glob) => format!("$n:{}", glob.pattern()),
            MaskSubject::Cloak(glob) => format!("$c:{}", glob.pattern()),
        };
        if self.quiet {
            format!("$q:{subject}")
        } else {
            subject
        }
    }

    /// Whether it has `$q:` in front: these users may be in the channel, but not speak.
    #[must_use]
    pub const fn is_quiet(&self) -> bool {
        self.quiet
    }

    /// Whom it names.
    #[must_use]
    pub const fn subject(&self) -> &MaskSubject {
        &self.subject
    }
}
