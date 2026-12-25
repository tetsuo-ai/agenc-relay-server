//! The coordinator's half of OPAQUE.

use agenc_relay_types::{NetworkId, OpaqueCredentialId};
use opaque_ke::{ServerLogin, ServerLoginParameters, ServerRegistration, ServerSetup};
use zeroize::{Zeroize as _, Zeroizing};

use super::messages::{
    OpaqueKe1, OpaqueKe2, OpaqueKe3, OpaqueRecord, OpaqueRegistrationRequest,
    OpaqueRegistrationResponse,
};
use super::suite::{Generator, Suite, context, identifiers};
use crate::AuthError;

/// Length of the encoded keys of a coordinator.
pub const OPAQUE_SERVER_KEYS_BYTES: usize = 128;

/// The coordinator's keys. All password records of the network depend on them.
pub struct OpaqueServer(ServerSetup<Suite>);

impl OpaqueServer {
    /// Makes new keys.
    pub fn generate() -> Result<Self, AuthError> {
        Ok(Self::generate_with(&mut Generator::new()?))
    }

    pub(super) fn generate_with(generator: &mut Generator) -> Self {
        Self(ServerSetup::new(generator))
    }

    /// Reads the keys.
    pub fn from_bytes(bytes: &[u8; OPAQUE_SERVER_KEYS_BYTES]) -> Result<Self, AuthError> {
        ServerSetup::deserialize(bytes)
            .map(Self)
            .map_err(|_| AuthError::InvalidEncoding)
    }

    /// Encodes the keys for the key file.
    #[must_use]
    pub fn expose(&self) -> Zeroizing<[u8; OPAQUE_SERVER_KEYS_BYTES]> {
        let mut serialized = self.0.serialize();
        let mut bytes = Zeroizing::new([0; OPAQUE_SERVER_KEYS_BYTES]);
        bytes.copy_from_slice(&serialized);
        serialized.as_mut_slice().zeroize();
        bytes
    }

    /// Answers the registration of a password for one record.
    pub fn register(
        &self,
        credential_id: &OpaqueCredentialId,
        request: &OpaqueRegistrationRequest,
    ) -> Result<OpaqueRegistrationResponse, AuthError> {
        let credential_id = credential_id.expose_for_account_service();
        ServerRegistration::start(&self.0, request.0.clone(), credential_id)
            .map(|answer| OpaqueRegistrationResponse(answer.message))
            .map_err(|_| AuthError::InvalidEncoding)
    }

    /// Answers a login. An unknown login has no record: it gets an answer that looks the same and
    /// takes the same work, and no proof fits it.
    pub fn log_in(
        &self,
        network: NetworkId,
        credential_id: OpaqueCredentialId,
        record: Option<&OpaqueRecord>,
        ke1: &OpaqueKe1,
    ) -> Result<(OpaqueKe2, OpaqueLogin), AuthError> {
        self.log_in_with(&mut Generator::new()?, network, credential_id, record, ke1)
    }

    pub(super) fn log_in_with(
        &self,
        generator: &mut Generator,
        network: NetworkId,
        credential_id: OpaqueCredentialId,
        record: Option<&OpaqueRecord>,
        ke1: &OpaqueKe1,
    ) -> Result<(OpaqueKe2, OpaqueLogin), AuthError> {
        let answer = ServerLogin::start(
            generator,
            &self.0,
            record.map(|record| record.0.clone()),
            ke1.0.clone(),
            credential_id.expose_for_account_service(),
            ServerLoginParameters {
                context: Some(&context(&network)),
                identifiers: identifiers(&network, &credential_id),
            },
        )
        .map_err(|_| AuthError::InvalidEncoding)?;
        let login = OpaqueLogin {
            state: answer.state,
            network,
            credential_id,
        };
        Ok((OpaqueKe2(answer.message), login))
    }
}

/// One login between its two messages.
pub struct OpaqueLogin {
    state: ServerLogin<Suite>,
    network: NetworkId,
    credential_id: OpaqueCredentialId,
}

impl OpaqueLogin {
    /// Checks the proof. A login has one attempt.
    pub fn finish(self, ke3: &OpaqueKe3) -> Result<(), AuthError> {
        let parameters = ServerLoginParameters {
            context: Some(&context(&self.network)),
            identifiers: identifiers(&self.network, &self.credential_id),
        };
        match self.state.finish(ke3.0.clone(), parameters) {
            Ok(_session_key) => Ok(()),
            Err(_) => Err(AuthError::AuthenticationFailed),
        }
    }
}
