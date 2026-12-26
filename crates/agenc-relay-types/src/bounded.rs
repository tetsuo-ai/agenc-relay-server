//! Text with a smallest and a largest length.

use crate::ValidationError;

fn validate_length<const MIN: usize, const MAX: usize>(
    length: usize,
) -> Result<(), ValidationError> {
    if length < MIN {
        return Err(if length == 0 {
            ValidationError::Empty
        } else {
            ValidationError::TooShort
        });
    }
    if length > MAX {
        return Err(ValidationError::TooLong);
    }
    Ok(())
}

/// Which control characters a text may have.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ControlPolicy {
    /// None.
    RejectAll,
    /// Only the tab.
    PermitHorizontalTab,
}

/// A text of `MIN` to `MAX` bytes without forbidden control characters.
#[derive(Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct BoundedUtf8<const MIN: usize, const MAX: usize> {
    text: String,
}

impl<const MIN: usize, const MAX: usize> BoundedUtf8<MIN, MAX> {
    /// Checks a text and copies it.
    pub fn try_from_str(input: &str, controls: ControlPolicy) -> Result<Self, ValidationError> {
        validate_length::<MIN, MAX>(input.len())?;
        for character in input.chars() {
            if character == '\0' {
                return Err(ValidationError::Nul);
            }
            if character.is_control()
                && !(controls == ControlPolicy::PermitHorizontalTab && character == '\t')
            {
                return Err(ValidationError::Control);
            }
        }
        let mut text = String::new();
        text.try_reserve_exact(input.len())
            .map_err(|_| ValidationError::AllocationFailed)?;
        text.push_str(input);
        Ok(Self { text })
    }

    /// Borrows the text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.text
    }

    /// Whether it has no characters.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.text.is_empty()
    }
}
