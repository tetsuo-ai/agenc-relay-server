//! The client's half of OPAQUE.

use agenc_relay_types::{NetworkId, OpaqueCredentialId};
use opaque_ke::errors::ProtocolError;
use opaque_ke::{
    ClientLogin, ClientLoginFinishParameters, ClientRegistration,
    ClientRegistrationFinishParameters, ServerRegistration,
};
use zeroize::{Zeroize as _, Zeroizing};

use super::messages::{
    OpaqueKe1, OpaqueKe2, OpaqueKe3, OpaqueRecord, OpaqueRegistrationRequest,
    OpaqueRegistrationResponse,
};
use super::suite::{Generator, Stretch, Suite, context, identifiers};
use crate::AuthError;

/// A new password has at least this many bytes.
pub const PASSWORD_MIN_BYTES: usize = 12;
/// A password has at most this many bytes.
pub const PASSWORD_MAX_BYTES: usize = 1_024;

/// Starts to register a password.
pub fn register_password(
    password: &str,
) -> Result<(OpaqueRegistrationRequest, PasswordRegistration), AuthError> {
    register_password_with(&mut Generator::new()?, password)
}

pub(super) fn register_password_with(
    generator: &mut Generator,
    password: &str,
) -> Result<(OpaqueRegistrationRequest, PasswordRegistration), AuthError> {
    if !(PASSWORD_MIN_BYTES..=PASSWORD_MAX_BYTES).contains(&password.len()) {
        return Err(AuthError::InvalidPassword);
    }
    let started = ClientRegistration::start(generator, password.as_bytes()).map_err(refused)?;
    let registration = PasswordRegistration {
        state: started.state,
        password: Zeroizing::new(password.to_owned()),
    };
    Ok((OpaqueRegistrationRequest(started.message), registration))
}

/// The registration of a password between its two messages.
pub struct PasswordRegistration {
    state: ClientRegistration<Suite>,
    password: Zeroizing<String>,
}

impl PasswordRegistration {
    /// Makes the record that the coordinator will store. This takes 64 MiB of memory for a moment.
    pub fn finish(
        self,
        response: &OpaqueRegistrationResponse,
        network: &NetworkId,
        credential_id: &OpaqueCredentialId,
    ) -> Result<OpaqueRecord, AuthError> {
        self.finish_with(&mut Generator::new()?, response, network, credential_id)
    }

    pub(super) fn finish_with(
        self,
        generator: &mut Generator,
        response: &OpaqueRegistrationResponse,
        network: &NetworkId,
        credential_id: &OpaqueCredentialId,
    ) -> Result<OpaqueRecord, AuthError> {
        let parameters = ClientRegistrationFinishParameters::new(
            identifiers(network, credential_id),
            Some(&Stretch),
        );
        let mut finished = self
            .state
            .finish(
                generator,
                self.password.as_bytes(),
                response.0.clone(),
                parameters,
            )
            .map_err(refused)?;
        finished.export_key.as_mut_slice().zeroize();
        Ok(OpaqueRecord(ServerRegistration::finish(finished.message)))
    }
}

/// Starts to prove a password.
pub fn prove_password(password: &str) -> Result<(OpaqueKe1, PasswordProof), AuthError> {
    prove_password_with(&mut Generator::new()?, password)
}

pub(super) fn prove_password_with(
    generator: &mut Generator,
    password: &str,
) -> Result<(OpaqueKe1, PasswordProof), AuthError> {
    if password.len() > PASSWORD_MAX_BYTES {
        return Err(AuthError::InvalidPassword);
    }
    let started = ClientLogin::start(generator, password.as_bytes()).map_err(refused)?;
    let proof = PasswordProof {
        state: started.state,
        password: Zeroizing::new(password.to_owned()),
    };
    Ok((OpaqueKe1(started.message), proof))
}

/// The proof of a password between its two messages.
pub struct PasswordProof {
    state: ClientLogin<Suite>,
    password: Zeroizing<String>,
}

impl PasswordProof {
    /// Checks the coordinator's answer and makes the proof. This takes 64 MiB of memory for a
    /// moment.
    ///
    /// [`AuthError::AuthenticationFailed`] means that the login is unknown or the password wrong.
    pub fn finish(
        self,
        ke2: &OpaqueKe2,
        network: &NetworkId,
        credential_id: &OpaqueCredentialId,
    ) -> Result<OpaqueKe3, AuthError> {
        self.finish_with(&mut Generator::new()?, ke2, network, credential_id)
    }

    pub(super) fn finish_with(
        self,
        generator: &mut Generator,
        ke2: &OpaqueKe2,
        network: &NetworkId,
        credential_id: &OpaqueCredentialId,
    ) -> Result<OpaqueKe3, AuthError> {
        let context = context(network);
        let parameters = ClientLoginFinishParameters::new(
            Some(&context),
            identifiers(network, credential_id),
            Some(&Stretch),
        );
        let mut finished = self
            .state
            .finish(
                generator,
                self.password.as_bytes(),
                ke2.0.clone(),
                parameters,
            )
            .map_err(refused)?;
        finished.export_key.as_mut_slice().zeroize();
        finished.session_key.as_mut_slice().zeroize();
        Ok(OpaqueKe3(finished.message))
    }
}

fn refused(error: ProtocolError) -> AuthError {
    match error {
        ProtocolError::InvalidLoginError => AuthError::AuthenticationFailed,
        ProtocolError::LibraryError(_) => AuthError::Internal,
        _ => AuthError::InvalidEncoding,
    }
}
