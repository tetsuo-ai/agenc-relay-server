//! OPAQUE (RFC 9807): a client proves a password that the coordinator never sees.
//!
//! The coordinator stores a record that only the right password opens. A password takes two
//! messages of the client to register, and two to prove.

mod client;
mod messages;
mod server;
mod suite;

pub use client::{
    PASSWORD_MAX_BYTES, PASSWORD_MIN_BYTES, PasswordProof, PasswordRegistration, prove_password,
    register_password,
};
pub use messages::{
    OpaqueKe1, OpaqueKe2, OpaqueKe3, OpaqueRecord, OpaqueRegistrationRequest,
    OpaqueRegistrationResponse,
};
pub use server::{OPAQUE_SERVER_KEYS_BYTES, OpaqueLogin, OpaqueServer};

#[cfg(test)]
mod tests;
