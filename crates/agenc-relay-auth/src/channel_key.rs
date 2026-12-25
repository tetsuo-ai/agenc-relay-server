//! How the relay stores the key of a channel.

use argon2::{Algorithm, Argon2, Params, Version};

use crate::AuthError;

/// Length of the salt that is stored with a channel key.
pub const CHANNEL_KEY_SALT_BYTES: usize = 16;
/// Length of a stored channel key.
pub const CHANNEL_KEY_HASH_BYTES: usize = 32;

/// Hashes a channel key with Argon2id: 64 MiB, three passes and four lanes. Run this on a worker.
pub fn derive_channel_key_verifier(
    key: &[u8],
    salt: &[u8; CHANNEL_KEY_SALT_BYTES],
) -> Result<[u8; CHANNEL_KEY_HASH_BYTES], AuthError> {
    let mut hash = [0; CHANNEL_KEY_HASH_BYTES];
    Params::new(64 * 1024, 3, 4, Some(CHANNEL_KEY_HASH_BYTES))
        .map(|parameters| Argon2::new(Algorithm::Argon2id, Version::V0x13, parameters))
        .and_then(|argon2| argon2.hash_password_into(key, salt, &mut hash))
        .map_err(|_| AuthError::Internal)?;
    Ok(hash)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_hash_depends_on_key_and_salt() -> Result<(), AuthError> {
        let hash = derive_channel_key_verifier(b"channel key", &[3; 16])?;
        assert_eq!(derive_channel_key_verifier(b"channel key", &[3; 16])?, hash);
        assert_ne!(derive_channel_key_verifier(b"channel kex", &[3; 16])?, hash);
        assert_ne!(derive_channel_key_verifier(b"channel key", &[4; 16])?, hash);
        Ok(())
    }
}
