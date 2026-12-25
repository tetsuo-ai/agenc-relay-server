//! Random numbers that a test wrote down.

use std::error::Error;
use std::fmt;

use agenc_relay_types::{EntropyError, EntropySource};

/// The longest script of one source.
const MAX_SCRIPT_BYTES: usize = 1_048_576;

/// The script of a source is longer than a test needs.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ScriptTooLong;

impl fmt::Display for ScriptTooLong {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("the script of random numbers is too long")
    }
}

impl Error for ScriptTooLong {}

/// An entropy source that hands out the bytes of a script in order.
///
/// A request for more than is left fails and takes nothing.
#[derive(Debug, Eq, PartialEq)]
pub struct ScriptedEntropy {
    rest: Vec<u8>,
}

impl ScriptedEntropy {
    /// Creates a source that hands out `script`.
    pub fn new(mut script: Vec<u8>) -> Result<Self, ScriptTooLong> {
        if script.len() > MAX_SCRIPT_BYTES {
            return Err(ScriptTooLong);
        }
        script.reverse();
        Ok(Self { rest: script })
    }
}

impl EntropySource for ScriptedEntropy {
    fn fill_exact(&mut self, destination: &mut [u8]) -> Result<(), EntropyError> {
        let left = self
            .rest
            .len()
            .checked_sub(destination.len())
            .ok_or(EntropyError::Unavailable)?;
        for (slot, byte) in destination.iter_mut().zip(self.rest.drain(left..).rev()) {
            *slot = byte;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_script_is_handed_out_in_order() {
        let mut entropy = ScriptedEntropy::new(vec![1, 2, 3, 4, 5]).unwrap();
        let mut first = [0; 2];
        let mut second = [0; 3];
        entropy.fill_exact(&mut first).unwrap();
        entropy.fill_exact(&mut second).unwrap();
        assert_eq!((first, second), ([1, 2], [3, 4, 5]));
    }

    #[test]
    fn a_request_for_more_than_is_left_takes_nothing() {
        let mut entropy = ScriptedEntropy::new(vec![1, 2, 3]).unwrap();
        assert_eq!(
            entropy.fill_exact(&mut [0; 4]),
            Err(EntropyError::Unavailable)
        );
        let mut all = [0; 3];
        entropy.fill_exact(&mut all).unwrap();
        assert_eq!(all, [1, 2, 3]);
    }
}
