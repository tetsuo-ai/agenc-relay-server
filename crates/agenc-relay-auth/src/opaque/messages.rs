//! The messages of OPAQUE. Each is checked when it is read: all of its group elements are valid.

use opaque_ke::{
    CredentialFinalization, CredentialRequest, CredentialResponse, RegistrationRequest,
    RegistrationResponse, ServerRegistration,
};
use zeroize::{Zeroize as _, Zeroizing};

use super::suite::Suite;
use crate::AuthError;

macro_rules! message {
    ($(#[$doc:meta])* $name:ident($message:ident), $length:literal) => {
        $(#[$doc])*
        pub struct $name(pub(super) $message<Suite>);

        impl $name {
            /// Length of the encoded message.
            pub const BYTES: usize = $length;

            /// Reads the message.
            pub fn from_bytes(bytes: &[u8; $length]) -> Result<Self, AuthError> {
                $message::deserialize(bytes)
                    .map(Self)
                    .map_err(|_| AuthError::InvalidEncoding)
            }

            /// Encodes the message.
            #[must_use]
            pub fn to_bytes(&self) -> Zeroizing<[u8; $length]> {
                let mut serialized = self.0.serialize();
                let mut bytes = Zeroizing::new([0; $length]);
                bytes.copy_from_slice(&serialized);
                serialized.as_mut_slice().zeroize();
                bytes
            }
        }
    };
}

message!(
    /// The blinded password of a registration.
    OpaqueRegistrationRequest(RegistrationRequest),
    32
);
message!(
    /// The coordinator's answer to it.
    OpaqueRegistrationResponse(RegistrationResponse),
    64
);
message!(
    /// What the coordinator stores to check the password later. Only the password opens it.
    OpaqueRecord(ServerRegistration),
    192
);
message!(
    /// The blinded password and key share of a login.
    OpaqueKe1(CredentialRequest),
    96
);
message!(
    /// The coordinator's answer to it.
    OpaqueKe2(CredentialResponse),
    320
);
message!(
    /// The proof of the password.
    OpaqueKe3(CredentialFinalization),
    64
);
