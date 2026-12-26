//! The sealed messages between a client and the account service.
//!
//! A client creates an account or proves a password in two requests, each with one answer. It seals
//! every request for the coordinator, so an edge that forwards it learns only which step it is.
//! Whoever opens a request can answer it, and nobody else. All requests have one length, and so
//! have all answers.

use agenc_relay_crypto::{
    REPLY_OVERHEAD_BYTES, Reply, SEALED_OVERHEAD_BYTES, SealingKey, SealingPublicKey, open, seal,
};
use agenc_relay_types::{
    AccountId, AccountRandomId, NetworkId, NormalizedLogin, OpaqueCredentialId, TransactionId,
};
use zeroize::Zeroizing;

use crate::AuthError;
use crate::invitation::AccountCreationInvite;
use crate::opaque::{
    OpaqueKe1, OpaqueKe2, OpaqueKe3, OpaqueRecord, OpaqueRegistrationRequest,
    OpaqueRegistrationResponse,
};

/// Length of every request and answer before it is sealed.
const PLAINTEXT_BYTES: usize = 512;

/// Length of every sealed request.
pub const ACCOUNT_REQUEST_BYTES: usize = PLAINTEXT_BYTES + SEALED_OVERHEAD_BYTES;
/// Length of every sealed answer.
pub const ACCOUNT_ANSWER_BYTES: usize = PLAINTEXT_BYTES + REPLY_OVERHEAD_BYTES;

/// The SHA-256 fingerprint of an account's root key.
pub type RootFingerprint = [u8; 32];

/// Which of the four requests a sealed message is. The step travels outside the seal and is
/// authenticated by it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AccountStep {
    /// Asks to create an account.
    CreateStart,
    /// Creates it.
    CreateFinish,
    /// Asks to prove a password.
    LoginStart,
    /// Proves it, and says what to do then.
    LoginFinish,
}

impl AccountStep {
    /// Names the step, the network and the direction of a message.
    fn context(self, direction: &str, network: NetworkId) -> Vec<u8> {
        let step = match self {
            Self::CreateStart => "create start",
            Self::CreateFinish => "create finish",
            Self::LoginStart => "login start",
            Self::LoginFinish => "login finish",
        };
        let label = format!("agenc-chat account {step} {direction} v1");
        [label.as_bytes(), network.as_bytes()].concat()
    }
}

/// One request of a client.
pub enum AccountRequest {
    /// Asks to create an account.
    CreateStart(CreateStart),
    /// Creates it.
    CreateFinish(CreateFinish),
    /// Asks to prove a password.
    LoginStart(LoginStart),
    /// Proves it, and says what to do then.
    LoginFinish(LoginFinish),
}

/// Asks to create an account.
pub struct CreateStart {
    /// The private name with which the account will log in.
    pub login: NormalizedLogin,
    /// The blinded password.
    pub registration: OpaqueRegistrationRequest,
    /// Needed where accounts are created by invitation.
    pub invitation: Option<AccountCreationInvite>,
}

/// Creates the account.
pub struct CreateFinish {
    /// The transaction of the challenge.
    pub transaction: TransactionId,
    /// What the coordinator stores to check the password later.
    pub record: OpaqueRecord,
    /// The fingerprint of the account's root key.
    pub root: RootFingerprint,
}

/// Asks to prove a password.
pub struct LoginStart {
    /// The account's private login name.
    pub login: NormalizedLogin,
    /// The first message of the key exchange.
    pub ke1: OpaqueKe1,
    /// The blinded new password, if this login is to end with one.
    pub new_password: Option<OpaqueRegistrationRequest>,
}

/// Proves the password.
pub struct LoginFinish {
    /// The transaction of the challenge.
    pub transaction: TransactionId,
    /// The proof.
    pub ke3: OpaqueKe3,
    /// What to do once the proof is accepted.
    pub action: LoginAction,
}

/// What a login with the password does.
pub enum LoginAction {
    /// Opens a session.
    OpenSession,
    /// Replaces the password and opens a session. All other sessions of the account end.
    ChangePassword(Box<OpaqueRecord>),
    /// Replaces the root key and opens a session. All devices of the account are removed.
    ReplaceRoot(RootFingerprint),
    /// Deletes the account.
    DeleteAccount,
}

/// One answer of the coordinator.
pub enum AccountAnswer {
    /// Continues the creation of an account.
    CreateChallenge {
        /// Names the exchange in the second request.
        transaction: TransactionId,
        /// Identifies the password record.
        credential_id: OpaqueCredentialId,
        /// The coordinator's part of the password record.
        registration: OpaqueRegistrationResponse,
    },
    /// The account exists now.
    Created(AccountId),
    /// The account was not created.
    CreationRefused(CreationRefusal),
    /// Continues a login. An unknown login gets a challenge like any other.
    LoginChallenge {
        /// Names the exchange in the second request.
        transaction: TransactionId,
        /// Identifies the password record.
        credential_id: OpaqueCredentialId,
        /// The second message of the key exchange.
        ke2: Box<OpaqueKe2>,
        /// The coordinator's part of a new password record, if the request asked for one.
        new_password: Option<OpaqueRegistrationResponse>,
    },
    /// The password was right and the action is done.
    LoggedIn {
        /// The public identity of the account.
        account: AccountId,
        /// The root key that the account has now.
        root: RootFingerprint,
        /// The highest number that any roster of the account had. The next one needs a higher one.
        roster_number: u64,
    },
    /// The password was right and the account is deleted. Nobody is logged in.
    Deleted,
    /// The password was right, but the account is the only owner of a registered channel. It is not
    /// deleted, and nobody is logged in.
    OwnsChannel,
    /// The proof is wrong, the account suspended or the exchange too old.
    LoginRefused,
}

/// Why an account was not created. The client learns this only at the end of the exchange.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CreationRefusal {
    /// The login name belongs to another account.
    LoginTaken,
    /// This network does not let people create accounts.
    Closed,
    /// The invitation is missing, not genuine, expired or used.
    Invitation,
    /// The exchange took too long.
    Expired,
}

impl AccountRequest {
    /// Returns which step this request is.
    #[must_use]
    pub const fn step(&self) -> AccountStep {
        match self {
            Self::CreateStart(_) => AccountStep::CreateStart,
            Self::CreateFinish(_) => AccountStep::CreateFinish,
            Self::LoginStart(_) => AccountStep::LoginStart,
            Self::LoginFinish(_) => AccountStep::LoginFinish,
        }
    }

    /// Seals the request for a coordinator. The second value opens the answer.
    pub fn seal(
        &self,
        network: NetworkId,
        recipient: &SealingPublicKey,
    ) -> Result<(Vec<u8>, AnswerOpener), AuthError> {
        let step = self.step();
        let context = step.context("request", network);
        let (sealed, reply) = seal(recipient, &context, self.encode()?.as_slice())?;
        let opener = AnswerOpener {
            network,
            step,
            reply,
        };
        Ok((sealed, opener))
    }

    /// Opens a request. The second value answers it.
    pub fn open(
        network: NetworkId,
        step: AccountStep,
        key: &SealingKey,
        sealed: &[u8],
    ) -> Result<(Self, Responder), AuthError> {
        if sealed.len() != ACCOUNT_REQUEST_BYTES {
            return Err(AuthError::InvalidEncoding);
        }
        let (plaintext, reply) = open(key, &step.context("request", network), sealed)?;
        let responder = Responder {
            network,
            step,
            reply,
        };
        Ok((Self::decode(step, &plaintext)?, responder))
    }

    fn encode(&self) -> Result<Zeroizing<[u8; PLAINTEXT_BYTES]>, AuthError> {
        let mut writer = Writer::new();
        match self {
            Self::CreateStart(request) => {
                writer.optional(request.login.as_str().as_bytes())?;
                writer.fixed(request.registration.to_bytes().as_slice())?;
                match &request.invitation {
                    Some(invitation) => writer.optional(invitation.expose())?,
                    None => writer.optional(&[])?,
                }
            }
            Self::CreateFinish(request) => {
                writer.fixed(request.transaction.as_bytes())?;
                writer.fixed(request.record.to_bytes().as_slice())?;
                writer.fixed(&request.root)?;
            }
            Self::LoginStart(request) => {
                writer.optional(request.login.as_str().as_bytes())?;
                writer.fixed(request.ke1.to_bytes().as_slice())?;
                match &request.new_password {
                    Some(registration) => writer.optional(registration.to_bytes().as_slice())?,
                    None => writer.optional(&[])?,
                }
            }
            Self::LoginFinish(request) => {
                writer.fixed(request.transaction.as_bytes())?;
                writer.fixed(request.ke3.to_bytes().as_slice())?;
                match &request.action {
                    LoginAction::OpenSession => writer.fixed(&[0])?,
                    LoginAction::ChangePassword(record) => {
                        writer.fixed(&[1])?;
                        writer.fixed(record.to_bytes().as_slice())?;
                    }
                    LoginAction::ReplaceRoot(root) => {
                        writer.fixed(&[2])?;
                        writer.fixed(root)?;
                    }
                    LoginAction::DeleteAccount => writer.fixed(&[3])?,
                }
            }
        }
        Ok(writer.finish())
    }

    fn decode(step: AccountStep, plaintext: &[u8]) -> Result<Self, AuthError> {
        let mut reader = Reader(plaintext);
        let request = match step {
            AccountStep::CreateStart => Self::CreateStart(CreateStart {
                login: reader.login()?,
                registration: OpaqueRegistrationRequest::from_bytes(reader.fixed()?)?,
                invitation: reader
                    .optional()?
                    .map(AccountCreationInvite::parse)
                    .transpose()?,
            }),
            AccountStep::CreateFinish => Self::CreateFinish(CreateFinish {
                transaction: TransactionId::from_bytes(*reader.fixed()?),
                record: OpaqueRecord::from_bytes(reader.fixed()?)?,
                root: *reader.fixed()?,
            }),
            AccountStep::LoginStart => Self::LoginStart(LoginStart {
                login: reader.login()?,
                ke1: OpaqueKe1::from_bytes(reader.fixed()?)?,
                new_password: reader
                    .optional_fixed()?
                    .map(OpaqueRegistrationRequest::from_bytes)
                    .transpose()?,
            }),
            AccountStep::LoginFinish => Self::LoginFinish(LoginFinish {
                transaction: TransactionId::from_bytes(*reader.fixed()?),
                ke3: OpaqueKe3::from_bytes(reader.fixed()?)?,
                action: match reader.fixed()? {
                    [0] => LoginAction::OpenSession,
                    [1] => LoginAction::ChangePassword(Box::new(OpaqueRecord::from_bytes(
                        reader.fixed()?,
                    )?)),
                    [2] => LoginAction::ReplaceRoot(*reader.fixed()?),
                    [3] => LoginAction::DeleteAccount,
                    _ => return Err(AuthError::InvalidEncoding),
                },
            }),
        };
        reader.finish()?;
        Ok(request)
    }
}

/// Answers one opened request.
pub struct Responder {
    network: NetworkId,
    step: AccountStep,
    reply: Reply,
}

impl Responder {
    /// Seals the answer.
    pub fn answer(self, answer: &AccountAnswer) -> Result<Vec<u8>, AuthError> {
        if !answer.fits(self.step) {
            return Err(AuthError::InvalidEncoding);
        }
        let context = self.step.context("answer", self.network);
        Ok(self.reply.seal(&context, answer.encode()?.as_slice())?)
    }
}

/// Opens the answer to one request.
pub struct AnswerOpener {
    network: NetworkId,
    step: AccountStep,
    reply: Reply,
}

impl AnswerOpener {
    /// Opens the answer and reads it.
    pub fn open(self, sealed: &[u8]) -> Result<AccountAnswer, AuthError> {
        if sealed.len() != ACCOUNT_ANSWER_BYTES {
            return Err(AuthError::InvalidEncoding);
        }
        let context = self.step.context("answer", self.network);
        AccountAnswer::decode(self.step, &self.reply.open(&context, sealed)?)
    }
}

impl AccountAnswer {
    /// Whether this is an answer to that step.
    const fn fits(&self, step: AccountStep) -> bool {
        matches!(
            (step, self),
            (AccountStep::CreateStart, Self::CreateChallenge { .. })
                | (
                    AccountStep::CreateFinish,
                    Self::Created(_) | Self::CreationRefused(_)
                )
                | (AccountStep::LoginStart, Self::LoginChallenge { .. })
                | (
                    AccountStep::LoginFinish,
                    Self::LoggedIn { .. } | Self::Deleted | Self::OwnsChannel | Self::LoginRefused
                )
        )
    }

    fn encode(&self) -> Result<Zeroizing<[u8; PLAINTEXT_BYTES]>, AuthError> {
        let mut writer = Writer::new();
        match self {
            Self::CreateChallenge {
                transaction,
                credential_id,
                registration,
            } => {
                writer.fixed(transaction.as_bytes())?;
                writer.fixed(credential_id.expose_for_account_service())?;
                writer.fixed(registration.to_bytes().as_slice())?;
            }
            Self::Created(account) => {
                writer.fixed(&[0])?;
                writer.fixed(account.random().as_bytes())?;
            }
            Self::CreationRefused(refusal) => writer.fixed(&[match refusal {
                CreationRefusal::LoginTaken => 1,
                CreationRefusal::Closed => 2,
                CreationRefusal::Invitation => 3,
                CreationRefusal::Expired => 4,
            }])?,
            Self::LoginChallenge {
                transaction,
                credential_id,
                ke2,
                new_password,
            } => {
                writer.fixed(transaction.as_bytes())?;
                writer.fixed(credential_id.expose_for_account_service())?;
                writer.fixed(ke2.to_bytes().as_slice())?;
                match new_password {
                    Some(registration) => writer.optional(registration.to_bytes().as_slice())?,
                    None => writer.optional(&[])?,
                }
            }
            Self::LoggedIn {
                account,
                root,
                roster_number,
            } => {
                writer.fixed(&[0])?;
                writer.fixed(account.random().as_bytes())?;
                writer.fixed(root)?;
                writer.fixed(&roster_number.to_be_bytes())?;
            }
            Self::LoginRefused => writer.fixed(&[1])?,
            Self::Deleted => writer.fixed(&[2])?,
            Self::OwnsChannel => writer.fixed(&[3])?,
        }
        Ok(writer.finish())
    }

    fn decode(step: AccountStep, plaintext: &[u8]) -> Result<Self, AuthError> {
        let mut reader = Reader(plaintext);
        let answer = match step {
            AccountStep::CreateStart => Self::CreateChallenge {
                transaction: TransactionId::from_bytes(*reader.fixed()?),
                credential_id: OpaqueCredentialId::from_bytes(*reader.fixed()?),
                registration: OpaqueRegistrationResponse::from_bytes(reader.fixed()?)?,
            },
            AccountStep::CreateFinish => match reader.fixed()? {
                [0] => Self::Created(reader.account()?),
                [1] => Self::CreationRefused(CreationRefusal::LoginTaken),
                [2] => Self::CreationRefused(CreationRefusal::Closed),
                [3] => Self::CreationRefused(CreationRefusal::Invitation),
                [4] => Self::CreationRefused(CreationRefusal::Expired),
                _ => return Err(AuthError::InvalidEncoding),
            },
            AccountStep::LoginStart => Self::LoginChallenge {
                transaction: TransactionId::from_bytes(*reader.fixed()?),
                credential_id: OpaqueCredentialId::from_bytes(*reader.fixed()?),
                ke2: Box::new(OpaqueKe2::from_bytes(reader.fixed()?)?),
                new_password: reader
                    .optional_fixed()?
                    .map(OpaqueRegistrationResponse::from_bytes)
                    .transpose()?,
            },
            AccountStep::LoginFinish => match reader.fixed()? {
                [0] => Self::LoggedIn {
                    account: reader.account()?,
                    root: *reader.fixed()?,
                    roster_number: u64::from_be_bytes(*reader.fixed()?),
                },
                [1] => Self::LoginRefused,
                [2] => Self::Deleted,
                [3] => Self::OwnsChannel,
                _ => return Err(AuthError::InvalidEncoding),
            },
        };
        reader.finish()?;
        Ok(answer)
    }
}

/// Writes fields into a plaintext of the common length. What they leave stays zero.
struct Writer {
    plaintext: Zeroizing<[u8; PLAINTEXT_BYTES]>,
    length: usize,
}

impl Writer {
    fn new() -> Self {
        Self {
            plaintext: Zeroizing::new([0; PLAINTEXT_BYTES]),
            length: 0,
        }
    }

    fn fixed(&mut self, field: &[u8]) -> Result<(), AuthError> {
        self.plaintext
            .get_mut(self.length..)
            .and_then(|rest| rest.get_mut(..field.len()))
            .ok_or(AuthError::InvalidEncoding)?
            .copy_from_slice(field);
        self.length += field.len();
        Ok(())
    }

    /// Writes a field after its length. An empty field stands for a missing one.
    fn optional(&mut self, field: &[u8]) -> Result<(), AuthError> {
        let length = u8::try_from(field.len()).map_err(|_| AuthError::InvalidEncoding)?;
        self.fixed(&[length])?;
        self.fixed(field)
    }

    fn finish(self) -> Zeroizing<[u8; PLAINTEXT_BYTES]> {
        self.plaintext
    }
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, length: usize) -> Result<&'a [u8], AuthError> {
        let (field, rest) = self
            .0
            .split_at_checked(length)
            .ok_or(AuthError::InvalidEncoding)?;
        self.0 = rest;
        Ok(field)
    }

    fn fixed<const SIZE: usize>(&mut self) -> Result<&'a [u8; SIZE], AuthError> {
        self.take(SIZE)?
            .try_into()
            .map_err(|_| AuthError::InvalidEncoding)
    }

    fn optional(&mut self) -> Result<Option<&'a [u8]>, AuthError> {
        let [length] = self.fixed()?;
        let field = self.take(usize::from(*length))?;
        Ok((!field.is_empty()).then_some(field))
    }

    fn optional_fixed<const SIZE: usize>(&mut self) -> Result<Option<&'a [u8; SIZE]>, AuthError> {
        self.optional()?
            .map(|field| field.try_into().map_err(|_| AuthError::InvalidEncoding))
            .transpose()
    }

    /// Reads a login that is in its normal form already.
    fn login(&mut self) -> Result<NormalizedLogin, AuthError> {
        let field = self.optional()?.ok_or(AuthError::InvalidEncoding)?;
        let text = core::str::from_utf8(field).map_err(|_| AuthError::InvalidEncoding)?;
        let login = NormalizedLogin::prepare(text).map_err(|_| AuthError::InvalidEncoding)?;
        if login.as_str() != text {
            return Err(AuthError::InvalidEncoding);
        }
        Ok(login)
    }

    fn account(&mut self) -> Result<AccountId, AuthError> {
        Ok(AccountRandomId::from_bytes(*self.fixed()?).to_account_id())
    }

    fn finish(self) -> Result<(), AuthError> {
        if self.0.iter().all(|byte| *byte == 0) {
            Ok(())
        } else {
            Err(AuthError::InvalidEncoding)
        }
    }
}

#[cfg(test)]
mod tests {
    use agenc_relay_crypto::InvitationKey;
    use agenc_relay_types::{InviteId, UtcSecond};

    use super::*;
    use crate::opaque::{OpaqueServer, prove_password, register_password};

    const NETWORK: NetworkId = NetworkId::from_bytes([1; 32]);
    const TRANSACTION: TransactionId = TransactionId::from_bytes([2; 16]);
    const ACCOUNT: AccountId = AccountId::from_random(AccountRandomId::from_bytes([3; 16]));
    const PASSWORD: &str = "a password for tests";

    fn credential_id() -> OpaqueCredentialId {
        OpaqueCredentialId::from_bytes([4; 32])
    }

    fn invalid<T>(_: T) -> AuthError {
        AuthError::Internal
    }

    /// Every kind of request with every kind of optional content.
    fn requests() -> Result<Vec<AccountRequest>, AuthError> {
        let server = OpaqueServer::generate()?;
        let record = || -> Result<OpaqueRecord, AuthError> {
            let (request, registration) = register_password(PASSWORD)?;
            let response = server.register(&credential_id(), &request)?;
            registration.finish(&response, &NETWORK, &credential_id())
        };
        let registration = || register_password(PASSWORD).map(|(request, _)| request);
        let invitation = AccountCreationInvite::issue(
            NETWORK,
            InviteId::from_bytes([5; 16]),
            UtcSecond::from_unix_seconds(10),
            UtcSecond::from_unix_seconds(20),
            &InvitationKey::from_bytes([6; 32]),
        )?;
        let login = |text: &str| NormalizedLogin::prepare(text).map_err(invalid);
        let finish = |action| -> Result<AccountRequest, AuthError> {
            let (ke1, proof) = prove_password(PASSWORD)?;
            let (ke2, _login) = server.log_in(NETWORK, credential_id(), Some(&record()?), &ke1)?;
            Ok(AccountRequest::LoginFinish(LoginFinish {
                transaction: TRANSACTION,
                ke3: proof.finish(&ke2, &NETWORK, &credential_id())?,
                action,
            }))
        };
        Ok(vec![
            AccountRequest::CreateStart(CreateStart {
                login: login("abc")?,
                registration: registration()?,
                invitation: None,
            }),
            AccountRequest::CreateStart(CreateStart {
                login: login(&"a".repeat(64))?,
                registration: registration()?,
                invitation: Some(invitation),
            }),
            AccountRequest::CreateFinish(CreateFinish {
                transaction: TRANSACTION,
                record: record()?,
                root: [7; 32],
            }),
            AccountRequest::LoginStart(LoginStart {
                login: login("abc")?,
                ke1: prove_password(PASSWORD)?.0,
                new_password: None,
            }),
            AccountRequest::LoginStart(LoginStart {
                login: login(&"a".repeat(64))?,
                ke1: prove_password(PASSWORD)?.0,
                new_password: Some(registration()?),
            }),
            finish(LoginAction::OpenSession)?,
            finish(LoginAction::ChangePassword(Box::new(record()?)))?,
            finish(LoginAction::ReplaceRoot([8; 32]))?,
            finish(LoginAction::DeleteAccount)?,
        ])
    }

    /// Every kind of answer, each with its step.
    fn answers() -> Result<Vec<(AccountStep, AccountAnswer)>, AuthError> {
        let server = OpaqueServer::generate()?;
        let registration = || -> Result<OpaqueRegistrationResponse, AuthError> {
            server.register(&credential_id(), &register_password(PASSWORD)?.0)
        };
        let challenge = |new_password| -> Result<AccountAnswer, AuthError> {
            let (ke1, _proof) = prove_password(PASSWORD)?;
            let (ke2, _login) = server.log_in(NETWORK, credential_id(), None, &ke1)?;
            Ok(AccountAnswer::LoginChallenge {
                transaction: TRANSACTION,
                credential_id: credential_id(),
                ke2: Box::new(ke2),
                new_password,
            })
        };
        let refused = |refusal| {
            (
                AccountStep::CreateFinish,
                AccountAnswer::CreationRefused(refusal),
            )
        };
        Ok(vec![
            (
                AccountStep::CreateStart,
                AccountAnswer::CreateChallenge {
                    transaction: TRANSACTION,
                    credential_id: credential_id(),
                    registration: registration()?,
                },
            ),
            (AccountStep::CreateFinish, AccountAnswer::Created(ACCOUNT)),
            refused(CreationRefusal::LoginTaken),
            refused(CreationRefusal::Closed),
            refused(CreationRefusal::Invitation),
            refused(CreationRefusal::Expired),
            (AccountStep::LoginStart, challenge(None)?),
            (AccountStep::LoginStart, challenge(Some(registration()?))?),
            (
                AccountStep::LoginFinish,
                AccountAnswer::LoggedIn {
                    account: ACCOUNT,
                    root: [9; 32],
                    roster_number: 1_800_000_000_000,
                },
            ),
            (AccountStep::LoginFinish, AccountAnswer::Deleted),
            (AccountStep::LoginFinish, AccountAnswer::OwnsChannel),
            (AccountStep::LoginFinish, AccountAnswer::LoginRefused),
        ])
    }

    #[test]
    fn every_request_and_answer_arrives_unchanged_and_has_one_length() -> Result<(), AuthError> {
        let key = SealingKey::generate()?;
        let public_key = key.public_key()?;
        for request in requests()? {
            let (sealed, _opener) = request.seal(NETWORK, &public_key)?;
            assert_eq!(sealed.len(), ACCOUNT_REQUEST_BYTES);
            let (opened, _responder) =
                AccountRequest::open(NETWORK, request.step(), &key, &sealed)?;
            assert_eq!(opened.encode()?, request.encode()?);
        }
        for (step, answer) in answers()? {
            let request = requests()?
                .into_iter()
                .find(|request| request.step() == step)
                .ok_or(AuthError::Internal)?;
            let (sealed, opener) = request.seal(NETWORK, &public_key)?;
            let (_request, responder) = AccountRequest::open(NETWORK, step, &key, &sealed)?;
            let sealed = responder.answer(&answer)?;
            assert_eq!(sealed.len(), ACCOUNT_ANSWER_BYTES);
            assert_eq!(opener.open(&sealed)?.encode()?, answer.encode()?);
        }
        Ok(())
    }

    /// Other clients know them only from the document.
    #[test]
    fn the_numbers_of_actions_and_outcomes_are_fixed() -> Result<(), AuthError> {
        let outcomes = |step| -> Result<Vec<u8>, AuthError> {
            let answers = answers()?.into_iter().filter(|(one, _)| *one == step);
            answers.map(|(_, answer)| Ok(answer.encode()?[0])).collect()
        };
        // Created, or refused: the login is taken, closed, the invitation, expired.
        assert_eq!(outcomes(AccountStep::CreateFinish)?, [0, 1, 2, 3, 4]);
        // Logged in, deleted, the owner of a channel, refused.
        assert_eq!(outcomes(AccountStep::LoginFinish)?, [0, 2, 3, 1]);

        // Open a session, change the password, replace the root key, delete the account.
        let is_finish = |request: &AccountRequest| request.step() == AccountStep::LoginFinish;
        let requests = requests()?.into_iter().filter(is_finish);
        let action = |request: AccountRequest| Ok(request.encode()?[16 + 64]);
        let actions: Result<Vec<u8>, AuthError> = requests.map(action).collect();
        assert_eq!(actions?, [0, 1, 2, 3]);
        Ok(())
    }

    #[test]
    fn a_request_opens_only_for_its_recipient_network_and_step() -> Result<(), AuthError> {
        let key = SealingKey::generate()?;
        let other_key = SealingKey::generate()?;
        let elsewhere = NetworkId::from_bytes([9; 32]);
        let request = requests()?.remove(0);
        let (sealed, _opener) = request.seal(NETWORK, &key.public_key()?)?;
        let start = AccountStep::CreateStart;
        assert!(AccountRequest::open(NETWORK, start, &key, &sealed).is_ok());
        for (network, step, key) in [
            (elsewhere, start, &key),
            (NETWORK, AccountStep::LoginStart, &key),
            (NETWORK, start, &other_key),
        ] {
            assert!(AccountRequest::open(network, step, key, &sealed).is_err());
        }
        assert!(AccountRequest::open(NETWORK, start, &key, &sealed[1..]).is_err());
        assert!(AccountRequest::open(NETWORK, start, &key, &[&sealed[..], &[0]].concat()).is_err());
        Ok(())
    }

    #[test]
    fn an_answer_opens_only_for_its_request() -> Result<(), AuthError> {
        let key = SealingKey::generate()?;
        let request = requests()?.remove(0);
        let exchange = || -> Result<_, AuthError> {
            let (sealed, opener) = request.seal(NETWORK, &key.public_key()?)?;
            let (_, responder) = AccountRequest::open(NETWORK, request.step(), &key, &sealed)?;
            Ok((opener, responder))
        };
        let answer = &answers()?.remove(0).1;
        let (opener, responder) = exchange()?;
        let (other_opener, other_responder) = exchange()?;
        let sealed = responder.answer(answer)?;
        assert!(other_opener.open(&sealed).is_err());
        assert!(opener.open(&sealed).is_ok());
        assert!(
            other_responder
                .answer(&AccountAnswer::LoginRefused)
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn what_is_sealed_always_has_512_bytes() -> Result<(), AuthError> {
        let key = SealingKey::generate()?;
        let public_key = key.public_key()?;
        let request = requests()?.remove(0);
        let step = request.step();
        let [context, answer_context] =
            ["request", "answer"].map(|direction| step.context(direction, NETWORK));
        let content = request.encode()?;
        let answer = answers()?.remove(0).1.encode()?;
        // What is missing or more would only be zeros.
        for length in [511, 512, 513] {
            let resized = |content: &[u8]| {
                let mut content = content.to_vec();
                content.resize(length, 0);
                content
            };
            let (sealed, _reply) = seal(&public_key, &context, &resized(content.as_slice()))?;
            let opened = AccountRequest::open(NETWORK, step, &key, &sealed);
            assert_eq!(opened.is_ok(), length == 512);

            let (sealed, opener) = request.seal(NETWORK, &public_key)?;
            let (_request, responder) = AccountRequest::open(NETWORK, step, &key, &sealed)?;
            let answer = resized(answer.as_slice());
            let sealed = responder.reply.seal(&answer_context, &answer)?;
            assert_eq!(opener.open(&sealed).is_ok(), length == 512);
        }
        Ok(())
    }

    #[test]
    fn malformed_content_is_refused() -> Result<(), AuthError> {
        for request in requests()? {
            let plaintext = request.encode()?;
            let mut trailing = plaintext.clone();
            trailing[PLAINTEXT_BYTES - 1] = 1;
            assert!(AccountRequest::decode(request.step(), trailing.as_slice()).is_err());
            assert!(AccountRequest::decode(request.step(), &plaintext[..36]).is_err());
            assert!(AccountRequest::decode(request.step(), &[0xff; PLAINTEXT_BYTES]).is_err());
        }
        for (step, answer) in answers()? {
            let mut trailing = answer.encode()?;
            trailing[PLAINTEXT_BYTES - 1] = 1;
            assert!(AccountAnswer::decode(step, trailing.as_slice()).is_err());
        }
        for step in [AccountStep::CreateFinish, AccountStep::LoginFinish] {
            assert!(AccountAnswer::decode(step, &[0xff; PLAINTEXT_BYTES]).is_err());
        }
        let mut upper_case = Writer::new();
        upper_case.optional(b"ABC")?;
        upper_case.fixed(register_password(PASSWORD)?.0.to_bytes().as_slice())?;
        upper_case.optional(&[])?;
        let plaintext = upper_case.finish();
        assert!(AccountRequest::decode(AccountStep::CreateStart, plaintext.as_slice()).is_err());
        Ok(())
    }
}
