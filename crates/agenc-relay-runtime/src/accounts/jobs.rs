//! The parts of a login that a crypto worker does.

use agenc_relay_auth::{
    AccountRequest, AccountStep, AuthError, OpaqueKe1, OpaqueKe2, OpaqueLogin, OpaqueRecord,
    OpaqueRegistrationRequest, OpaqueRegistrationResponse, OpaqueServer, Responder,
};
use agenc_relay_conversations::Encoded as _;
use agenc_relay_conversations::identity::Roster;
use agenc_relay_conversations::login::DeviceLoginFinish;
use agenc_relay_crypto::SealingKey;
use agenc_relay_types::{NetworkId, OpaqueCredentialId};
use zeroize::Zeroizing;

use super::device::{DeviceChallenge, ProvenDevice};
use crate::sync::Arc;

/// One piece of work.
pub(crate) enum AccountJob {
    /// Opens a sealed request.
    Open {
        network: NetworkId,
        step: AccountStep,
        key: Arc<SealingKey>,
        message: Zeroizing<Vec<u8>>,
    },
    /// Answers the first message of a login, and the blinded new password that may come with it.
    LogIn {
        server: Arc<OpaqueServer>,
        network: NetworkId,
        credential_id: OpaqueCredentialId,
        record: Option<Box<OpaqueRecord>>,
        ke1: Box<OpaqueKe1>,
        new_password: Option<OpaqueRegistrationRequest>,
    },
    /// Answers the blinded password of a new account.
    Register {
        server: Arc<OpaqueServer>,
        credential_id: OpaqueCredentialId,
        password: OpaqueRegistrationRequest,
    },
    /// Checks the proof of a device and the list of devices that comes with it.
    CheckDevice {
        network: NetworkId,
        challenge: Box<DeviceChallenge>,
        message: Zeroizing<Vec<u8>>,
    },
}

/// What came of it.
pub(crate) enum AccountJobOutput {
    /// The request and the key for its answer.
    Opened(Box<AccountRequest>, Responder),
    /// The relay's part of a login.
    PasswordAnswered(Box<PasswordAnswer>),
    /// The relay's part of a password record.
    Registered(Box<OpaqueRegistrationResponse>),
    /// The signature is right.
    DeviceProven(Box<ProvenDevice>),
}

/// The relay's part of a login.
pub(crate) struct PasswordAnswer {
    /// Answers the first message.
    pub(super) ke2: OpaqueKe2,
    /// Checks the proof that follows.
    pub(super) login: OpaqueLogin,
    /// Answers the blinded new password.
    pub(super) new_password: Option<OpaqueRegistrationResponse>,
}

impl AccountJob {
    /// Does the work. An error means that the message is of no use.
    pub(crate) fn run(self) -> Result<AccountJobOutput, AuthError> {
        match self {
            Self::Open {
                network,
                step,
                key,
                message,
            } => {
                let (request, responder) = AccountRequest::open(network, step, &key, &message)?;
                Ok(AccountJobOutput::Opened(Box::new(request), responder))
            }
            Self::LogIn {
                server,
                network,
                credential_id,
                record,
                ke1,
                new_password,
            } => {
                let new_password = new_password
                    .map(|password| server.register(&credential_id, &password))
                    .transpose()?;
                let record = record.as_deref();
                let (ke2, login) = server.log_in(network, credential_id, record, &ke1)?;
                Ok(AccountJobOutput::PasswordAnswered(Box::new(
                    PasswordAnswer {
                        ke2,
                        login,
                        new_password,
                    },
                )))
            }
            Self::Register {
                server,
                credential_id,
                password,
            } => server
                .register(&credential_id, &password)
                .map(|response| AccountJobOutput::Registered(Box::new(response))),
            Self::CheckDevice {
                network,
                challenge,
                message,
            } => {
                let finish =
                    DeviceLoginFinish::decode(&message).map_err(|_| AuthError::InvalidEncoding)?;
                let signer = challenge.login().signer(&finish, network)?;
                Ok(AccountJobOutput::DeviceProven(Box::new(ProvenDevice {
                    account: challenge.start.account,
                    device: challenge.start.device,
                    signer,
                    roster: Roster::open(&finish.roster, network).ok(),
                })))
            }
        }
    }
}
