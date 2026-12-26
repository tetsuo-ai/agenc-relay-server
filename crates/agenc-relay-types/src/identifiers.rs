//! Identifiers of a fixed length, and how they are written as text.

use std::fmt;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use zeroize::Zeroize;

use crate::{EntropyError, EntropySource, ValidationError};

const fn unpadded_base64_len(bytes: usize) -> usize {
    (bytes * 4).div_ceil(3)
}

fn parse_fixed<const SIZE: usize>(text: &str) -> Result<[u8; SIZE], ValidationError> {
    if text.len() != unpadded_base64_len(SIZE) {
        return Err(ValidationError::IdentifierLength);
    }
    // The decoder refuses bits at the end that mean nothing. So an identifier has only one text.
    let mut bytes = [0_u8; SIZE];
    URL_SAFE_NO_PAD
        .decode_slice(text, &mut bytes)
        .map_err(|_| ValidationError::NonCanonical)?;
    Ok(bytes)
}

fn encode_fixed(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

macro_rules! identifier {
    ($name:ident, $bytes:expr, $documentation:literal) => {
        #[doc = $documentation]
        #[derive(Clone, Copy, Eq, Hash, Ord, PartialEq, PartialOrd)]
        pub struct $name([u8; $bytes]);

        impl $name {
            /// The identifier with these bytes.
            #[must_use]
            pub const fn from_bytes(bytes: [u8; $bytes]) -> Self {
                Self(bytes)
            }

            /// A new random identifier.
            pub fn generate(entropy: &mut impl EntropySource) -> Result<Self, EntropyError> {
                let mut bytes = [0_u8; $bytes];
                entropy.fill_exact(&mut bytes)?;
                Ok(Self(bytes))
            }

            /// Reads the text that [`Self::to_base64url`] writes, and no other.
            pub fn parse(text: &str) -> Result<Self, ValidationError> {
                parse_fixed(text).map(Self)
            }

            /// Its bytes.
            #[must_use]
            pub const fn as_bytes(&self) -> &[u8; $bytes] {
                &self.0
            }

            /// Its text in URL-safe base64 without padding.
            #[must_use]
            pub fn to_base64url(&self) -> String {
                encode_fixed(&self.0)
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str(concat!(stringify!($name), "([redacted])"))
            }
        }
    };
}

identifier!(NetworkId, 32, "The identity of a network.");
identifier!(ServerId, 16, "The identity of a relay.");
identifier!(
    ServerIncarnation,
    16,
    "The identity of the database of a relay for other relays. A restore gives a new one."
);
identifier!(
    RecoveryEpoch,
    16,
    "The identity of the unbroken history of a relay. A restore begins a new one."
);
identifier!(
    SessionId,
    16,
    "The identity of a session of a client. Only relays see it."
);
identifier!(
    DeviceId,
    16,
    "The identity of a device: the first 16 bytes of the fingerprint of its leaf key."
);
identifier!(UserId, 16, "The identity of a session for other clients.");
identifier!(
    ChannelInstanceId,
    16,
    "The identity of a channel. A later channel with the same name has another one."
);
identifier!(MessageId, 16, "The identity of a message.");
identifier!(
    RequestId,
    16,
    "The identity of a request of an edge. The same request twice has the same one."
);
identifier!(
    EventId,
    16,
    "The identity of an event that the coordinator tells its edges."
);
identifier!(
    OriginId,
    16,
    "The identity of a connection of a client to an edge."
);
identifier!(
    TransactionId,
    16,
    "The identity of an exchange that creates an account, logs in or changes a password."
);
identifier!(
    DatabaseId,
    16,
    "The identity of a database. Its rows are bound to it. A restore gives a new one."
);
identifier!(InviteId, 16, "The identity of an invitation.");
identifier!(
    EntryId,
    16,
    "The identity of an entry in a list of a channel."
);
identifier!(OperatorId, 16, "The identity of an operator.");

/// The random bytes that name an account.
#[derive(Clone, Copy, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct AccountRandomId([u8; 16]);

impl AccountRandomId {
    /// The account with these bytes.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    /// Reads the text that [`Self::to_text`] writes, and no other.
    pub fn parse(text: &str) -> Result<Self, ValidationError> {
        let Some(encoded) = text.strip_prefix("a_") else {
            return Err(ValidationError::InvalidPrefix);
        };
        parse_fixed(encoded).map(Self)
    }

    /// The bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }

    /// `a_` and the bytes in URL-safe base64, 24 characters.
    #[must_use]
    pub fn to_text(&self) -> String {
        let mut text = String::with_capacity(24);
        text.push_str("a_");
        text.push_str(&encode_fixed(&self.0));
        text
    }

    /// The account with these bytes.
    #[must_use]
    pub const fn to_account_id(self) -> AccountId {
        AccountId(self)
    }
}

impl fmt::Debug for AccountRandomId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("AccountRandomId([redacted])")
    }
}

/// The identity of an account. People see it as the text `a_...`.
#[derive(Clone, Copy, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct AccountId(AccountRandomId);

impl AccountId {
    /// The account with these random bytes.
    #[must_use]
    pub const fn from_random(random: AccountRandomId) -> Self {
        Self(random)
    }

    /// Reads the text that [`Self::to_text`] writes, and no other.
    pub fn parse(text: &str) -> Result<Self, ValidationError> {
        AccountRandomId::parse(text).map(Self)
    }

    /// Reads the text as relays send it to each other.
    pub fn parse_wire_bytes(bytes: &[u8]) -> Result<Self, ValidationError> {
        let text = std::str::from_utf8(bytes).map_err(|_| ValidationError::InvalidUtf8)?;
        Self::parse(text)
    }

    /// Its random bytes.
    #[must_use]
    pub const fn random(self) -> AccountRandomId {
        self.0
    }

    /// `a_` and the bytes in URL-safe base64, 24 characters.
    #[must_use]
    pub fn to_text(self) -> String {
        self.0.to_text()
    }
}

impl fmt::Debug for AccountId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("AccountId([redacted])")
    }
}

/// The name of a client in the proof of its password (OPAQUE). Only this client learns it.
#[derive(Clone)]
pub struct OpaqueCredentialId([u8; 32]);

impl OpaqueCredentialId {
    /// The name with these bytes.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Its bytes, which have to stay between the relay and this client.
    #[must_use]
    pub const fn expose_for_account_service(&self) -> &[u8; 32] {
        &self.0
    }
}

impl Drop for OpaqueCredentialId {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

#[cfg(test)]
mod tests {
    use super::{AccountRandomId, NetworkId};
    use crate::ValidationError;

    #[test]
    fn an_identifier_has_only_one_text() {
        assert_eq!(
            NetworkId::parse("short"),
            Err(ValidationError::IdentifierLength)
        );
        assert_eq!(
            NetworkId::parse(&"!".repeat(43)),
            Err(ValidationError::NonCanonical)
        );
        assert_eq!(
            AccountRandomId::parse("AAAAAAAAAAAAAAAAAAAAAA"),
            Err(ValidationError::InvalidPrefix)
        );

        let network = NetworkId::from_bytes([0_u8; 32]);
        let text = network.to_base64url();
        assert_eq!(NetworkId::parse(&text), Ok(network));
        // The last two bits of the text mean nothing.
        let other = format!("{}B", &text[..42]);
        assert_eq!(NetworkId::parse(&other), Err(ValidationError::NonCanonical));
    }
}
