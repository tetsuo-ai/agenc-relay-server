//! The names that people choose, as they are shown and as they are compared.

use std::hash::{Hash, Hasher};

use agenc_relay_types::{AccountLabel, BoundedUtf8, ChannelName, DisplayName, Nickname};

use crate::DomainError;

/// A validated away message.
pub type AwayText = BoundedUtf8<0, 256>;

/// A validated plaintext topic.
pub type TopicText = BoundedUtf8<0, 1024>;

fn copy_bounded(input: &str) -> Result<String, DomainError> {
    let mut output = String::new();
    output
        .try_reserve_exact(input.len())
        .map_err(|_| DomainError::AllocationFailed)?;
    output.push_str(input);
    Ok(output)
}

/// A domain-owned nickname with routing identity separate from presentation.
#[derive(Clone)]
pub struct NicknameValue {
    presentation: String,
    canonical: String,
}

impl PartialEq for NicknameValue {
    fn eq(&self, other: &Self) -> bool {
        self.canonical == other.canonical
    }
}

impl Eq for NicknameValue {}

impl PartialOrd for NicknameValue {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for NicknameValue {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.canonical.cmp(&other.canonical)
    }
}

impl Hash for NicknameValue {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.canonical.hash(state);
    }
}

impl NicknameValue {
    /// Copies one already validated foundational nickname.
    pub fn from_validated(nickname: &Nickname) -> Result<Self, DomainError> {
        Ok(Self {
            presentation: copy_bounded(nickname.presentation())?,
            canonical: copy_bounded(nickname.canonical())?,
        })
    }

    /// Parses and owns one nickname.
    pub fn parse(input: &str) -> Result<Self, DomainError> {
        Self::from_validated(&Nickname::parse(input)?)
    }

    /// Borrows the first accepted display spelling.
    #[must_use]
    pub fn presentation(&self) -> &str {
        &self.presentation
    }

    /// Borrows the lowercase routing identity.
    #[must_use]
    pub fn canonical(&self) -> &str {
        &self.canonical
    }
}

/// A domain-owned channel name with routing identity separate from presentation.
#[derive(Clone)]
pub struct ChannelNameValue {
    presentation: String,
    canonical: String,
}

impl PartialEq for ChannelNameValue {
    fn eq(&self, other: &Self) -> bool {
        self.canonical == other.canonical
    }
}

impl Eq for ChannelNameValue {}

impl PartialOrd for ChannelNameValue {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for ChannelNameValue {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.canonical.cmp(&other.canonical)
    }
}

impl Hash for ChannelNameValue {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.canonical.hash(state);
    }
}

impl ChannelNameValue {
    /// Copies one already validated foundational channel name.
    pub fn from_validated(channel: &ChannelName) -> Result<Self, DomainError> {
        Ok(Self {
            presentation: copy_bounded(channel.presentation())?,
            canonical: copy_bounded(channel.canonical())?,
        })
    }

    /// Parses and owns one channel name.
    pub fn parse(input: &str) -> Result<Self, DomainError> {
        Self::from_validated(&ChannelName::parse(input)?)
    }

    /// Borrows the first accepted display spelling.
    #[must_use]
    pub fn presentation(&self) -> &str {
        &self.presentation
    }

    /// Borrows the lowercase routing identity.
    #[must_use]
    pub fn canonical(&self) -> &str {
        &self.canonical
    }
}

/// A domain-owned prepared display name.
#[derive(Clone, Eq, PartialEq)]
pub struct DisplayNameValue(String);

impl DisplayNameValue {
    /// Copies one prepared display name.
    pub fn from_validated(display_name: &DisplayName) -> Result<Self, DomainError> {
        copy_bounded(display_name.as_str()).map(Self)
    }

    /// Applies the pinned preparation profile and owns the result.
    pub fn prepare(input: &str) -> Result<Self, DomainError> {
        Self::from_validated(&DisplayName::prepare(input)?)
    }

    /// Borrows prepared public display text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// A domain-owned public account label.
#[derive(Clone, Eq, PartialEq)]
pub struct AccountLabelValue(String);

impl AccountLabelValue {
    /// Copies one validated public account label.
    pub fn from_validated(label: &AccountLabel) -> Result<Self, DomainError> {
        copy_bounded(label.as_str()).map(Self)
    }

    /// Parses and owns one public account label.
    pub fn parse(input: &str) -> Result<Self, DomainError> {
        Self::from_validated(&AccountLabel::parse(input)?)
    }

    /// Borrows the exact public spelling.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}
