//! The client's half of creating an account and logging in with a password, for tests that talk
//! to the fixture's account service.
#![forbid(unsafe_code)]

use agenc_relay_auth::{
    AccountAnswer, AccountCreationInvite, AccountRequest, AnswerOpener, CreateFinish, CreateStart,
    LoginAction, LoginFinish, LoginStart, OpaqueKe3, PasswordProof, PasswordRegistration,
    RootFingerprint, prove_password, register_password,
};
use agenc_relay_crypto::{SealingKey, SealingPublicKey};
use agenc_relay_types::{NetworkId, NormalizedLogin};

use super::{SEALING, TestResult};

/// Somebody who has the relay's descriptor.
pub(crate) struct AccountClient {
    network: NetworkId,
    service: SealingPublicKey,
}

/// A sealed message for the account service, with what opens the answer.
pub(crate) struct Asked {
    pub(crate) message: Vec<u8>,
    opener: AnswerOpener,
}

impl Asked {
    /// Reads the answer.
    pub(crate) fn open(self, answer: &[u8]) -> TestResult<AccountAnswer> {
        Ok(self.opener.open(answer)?)
    }
}

impl AccountClient {
    pub(crate) fn new(network: NetworkId) -> TestResult<Self> {
        Ok(Self {
            network,
            service: SealingKey::from_bytes(SEALING).public_key()?,
        })
    }

    /// Somebody who has the descriptor of another relay.
    pub(crate) const fn of(network: NetworkId, service: SealingPublicKey) -> Self {
        Self { network, service }
    }

    fn ask(&self, request: &AccountRequest) -> TestResult<Asked> {
        let (message, opener) = request.seal(self.network, &self.service)?;
        Ok(Asked { message, opener })
    }

    /// The first message of a login.
    pub(crate) fn start_login(
        &self,
        login: &str,
        password: &str,
    ) -> TestResult<(Asked, PasswordProof)> {
        let (ke1, proof) = prove_password(password)?;
        let asked = self.ask(&AccountRequest::LoginStart(LoginStart {
            login: NormalizedLogin::prepare(login)?,
            ke1,
            new_password: None,
        }))?;
        Ok((asked, proof))
    }

    /// The first message of a login that will change the password to `new`.
    pub(crate) fn start_password_change(
        &self,
        login: &str,
        old: &str,
        new: &str,
    ) -> TestResult<(Asked, PasswordProof, PasswordRegistration)> {
        let (ke1, proof) = prove_password(old)?;
        let (new_password, registration) = register_password(new)?;
        let asked = self.ask(&AccountRequest::LoginStart(LoginStart {
            login: NormalizedLogin::prepare(login)?,
            ke1,
            new_password: Some(new_password),
        }))?;
        Ok((asked, proof, registration))
    }

    /// The second message of a login: the proof and what shall happen then.
    pub(crate) fn finish_login(
        &self,
        proof: PasswordProof,
        challenge: AccountAnswer,
        action: LoginAction,
    ) -> TestResult<Asked> {
        let AccountAnswer::LoginChallenge {
            transaction,
            credential_id,
            ke2,
            new_password: None,
        } = challenge
        else {
            return Err("not the challenge of a login".into());
        };
        let ke3 = proof.finish(&ke2, &self.network, &credential_id)?;
        self.ask(&AccountRequest::LoginFinish(LoginFinish {
            transaction,
            ke3,
            action,
        }))
    }

    /// The second message of somebody who does not know the password. A proper client notices
    /// this itself and has nothing to send, so the proof is made up.
    pub(crate) fn guess(&self, challenge: AccountAnswer, action: LoginAction) -> TestResult<Asked> {
        let AccountAnswer::LoginChallenge { transaction, .. } = challenge else {
            return Err("not the challenge of a login".into());
        };
        let ke3 = OpaqueKe3::from_bytes(&[7; OpaqueKe3::BYTES])?;
        self.ask(&AccountRequest::LoginFinish(LoginFinish {
            transaction,
            ke3,
            action,
        }))
    }

    /// The second message of a login that changes the password.
    pub(crate) fn finish_password_change(
        &self,
        proof: PasswordProof,
        registration: PasswordRegistration,
        challenge: AccountAnswer,
    ) -> TestResult<Asked> {
        let AccountAnswer::LoginChallenge {
            transaction,
            credential_id,
            ke2,
            new_password: Some(new_password),
        } = challenge
        else {
            return Err("not the challenge of a password change".into());
        };
        let ke3 = proof.finish(&ke2, &self.network, &credential_id)?;
        let record = registration.finish(&new_password, &self.network, &credential_id)?;
        self.ask(&AccountRequest::LoginFinish(LoginFinish {
            transaction,
            ke3,
            action: LoginAction::ChangePassword(Box::new(record)),
        }))
    }

    /// The first message for a new account.
    pub(crate) fn start_creation(
        &self,
        login: &str,
        password: &str,
        invitation: Option<AccountCreationInvite>,
    ) -> TestResult<(Asked, PasswordRegistration)> {
        let (request, registration) = register_password(password)?;
        let asked = self.ask(&AccountRequest::CreateStart(CreateStart {
            login: NormalizedLogin::prepare(login)?,
            registration: request,
            invitation,
        }))?;
        Ok((asked, registration))
    }

    /// The second message for a new account.
    pub(crate) fn finish_creation(
        &self,
        registration: PasswordRegistration,
        challenge: AccountAnswer,
        root: RootFingerprint,
    ) -> TestResult<Asked> {
        let AccountAnswer::CreateChallenge {
            transaction,
            credential_id,
            registration: response,
        } = challenge
        else {
            return Err("not the challenge of a creation".into());
        };
        let record = registration.finish(&response, &self.network, &credential_id)?;
        self.ask(&AccountRequest::CreateFinish(CreateFinish {
            transaction,
            record,
            root,
        }))
    }
}
