#![forbid(unsafe_code)]

//! Accounts: their passwords, their creation by invitation and the sealed messages about them.
//!
//! Clients and coordinator share this crate. [`AccountRequest`] and [`AccountAnswer`] are the
//! messages, OPAQUE is how a password is proved in them.

mod channel_key;
mod error;
mod invitation;
mod opaque;
mod wire;

pub use channel_key::{
    CHANNEL_KEY_HASH_BYTES, CHANNEL_KEY_SALT_BYTES, derive_channel_key_verifier,
};
pub use error::AuthError;
pub use invitation::{
    ACCOUNT_CREATION_INVITE_BYTES, AccountCreationInvite, invitation_interval_admits,
};
pub use opaque::{
    OPAQUE_SERVER_KEYS_BYTES, OpaqueKe1, OpaqueKe2, OpaqueKe3, OpaqueLogin, OpaqueRecord,
    OpaqueRegistrationRequest, OpaqueRegistrationResponse, OpaqueServer, PASSWORD_MAX_BYTES,
    PASSWORD_MIN_BYTES, PasswordProof, PasswordRegistration, prove_password, register_password,
};
pub use wire::{
    ACCOUNT_ANSWER_BYTES, ACCOUNT_REQUEST_BYTES, AccountAnswer, AccountRequest, AccountStep,
    AnswerOpener, CreateFinish, CreateStart, CreationRefusal, LoginAction, LoginFinish, LoginStart,
    Responder, RootFingerprint,
};
