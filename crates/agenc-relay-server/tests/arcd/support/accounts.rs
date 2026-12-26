//! New accounts, and logins that prove the password.

use agenc_relay_auth::{
    AccountAnswer, AccountCreationInvite, AccountRequest, AuthError, CreateFinish, CreateStart,
    LoginAction, LoginFinish, LoginStart, OpaqueKe3, RootFingerprint, prove_password,
    register_password,
};
use agenc_relay_types::{AccountId, LoginMechanism, NormalizedLogin};

use super::{ArcClient, NodeFixture, TestResult, arcd, failure, printed};

pub(crate) const ACCOUNT_LOGIN: &str = "live-account";
pub(crate) const ACCOUNT_PASSWORD: &str = "live account password";
pub(crate) const REPLACEMENT_PASSWORD: &str = "replacement password";
/// The capabilities an account session that uses its controls negotiates.
pub(crate) const ACCOUNT_CAPS: &str = "sasl message-tags echo-message batch labeled-response standard-replies agenc.ag/account-controls agenc.ag/channel-controls account-tag";

/// The error of a login that the relay refused.
pub(crate) const LOGIN_REFUSED: &str = "the relay refused the login";

/// What a login does once the password is proved.
#[derive(Clone, Copy)]
pub(crate) enum PasswordAction<'a> {
    OpenSession,
    ChangePassword(&'a str),
    ReplaceRoot(RootFingerprint),
    DeleteAccount,
}

/// What a new account is made with. Its password is [`ACCOUNT_PASSWORD`].
pub(crate) struct NewAccount<'a> {
    pub(crate) login: &'a str,
    pub(crate) root: RootFingerprint,
    pub(crate) invitation: Option<AccountCreationInvite>,
}

impl ArcClient {
    /// Seals a request, sends it, and returns the opened answer and whether the client is logged
    /// in now.
    fn ask(
        &mut self,
        fixture: &NodeFixture,
        request: &AccountRequest,
        is_last: bool,
    ) -> TestResult<(AccountAnswer, bool)> {
        let (sealed, opener) = request.seal(fixture.network_id, &fixture.account_service)?;
        let (message, is_accepted) = self.exchange_login_message(&sealed, is_last)?;
        Ok((opener.open(&message)?, is_accepted))
    }

    /// Logs in with a password and does `action` then. Returns the answer of the account service;
    /// a wrong password gives [`AccountAnswer::LoginRefused`].
    pub(crate) fn prove(
        &mut self,
        fixture: &NodeFixture,
        (login, password): (&str, &str),
        action: PasswordAction<'_>,
    ) -> TestResult<AccountAnswer> {
        self.choose_mechanism(LoginMechanism::Password)?;
        let (ke1, proof) = prove_password(password)?;
        let (new_password, registration) = match action {
            PasswordAction::ChangePassword(new) => {
                let (request, registration) = register_password(new)?;
                (Some(request), Some(registration))
            }
            PasswordAction::OpenSession
            | PasswordAction::ReplaceRoot(_)
            | PasswordAction::DeleteAccount => (None, None),
        };
        let start = AccountRequest::LoginStart(LoginStart {
            login: NormalizedLogin::prepare(login)?,
            ke1,
            new_password,
        });
        let AccountAnswer::LoginChallenge {
            transaction,
            credential_id,
            ke2,
            new_password,
        } = self.ask(fixture, &start, false)?.0
        else {
            return Err(failure("the login did not get a challenge"));
        };
        let (ke3, action) = match proof.finish(&ke2, &fixture.network_id, &credential_id) {
            Ok(ke3) => (ke3, action),
            // A proper client notices here that its password is wrong. This one tries its luck.
            Err(AuthError::AuthenticationFailed) => {
                let made_up = OpaqueKe3::from_bytes(&[7; OpaqueKe3::BYTES])?;
                (made_up, PasswordAction::OpenSession)
            }
            Err(error) => return Err(error.into()),
        };
        let action = match (action, registration, new_password) {
            (PasswordAction::OpenSession, _, _) => LoginAction::OpenSession,
            (PasswordAction::ReplaceRoot(root), _, _) => LoginAction::ReplaceRoot(root),
            (PasswordAction::DeleteAccount, _, _) => LoginAction::DeleteAccount,
            (PasswordAction::ChangePassword(_), Some(registration), Some(response)) => {
                let record = registration.finish(&response, &fixture.network_id, &credential_id)?;
                LoginAction::ChangePassword(Box::new(record))
            }
            _ => return Err(failure("the challenge has no answer to the new password")),
        };
        let finish = AccountRequest::LoginFinish(LoginFinish {
            transaction,
            ke3,
            action,
        });
        let (answer, is_accepted) = self.ask(fixture, &finish, true)?;
        self.expect_login(
            is_accepted,
            matches!(answer, AccountAnswer::LoggedIn { .. }),
        )?;
        Ok(answer)
    }

    /// Asks for a new account and returns the answer of the account service. The client is logged
    /// in as the account if it exists now.
    pub(crate) fn request_account(
        &mut self,
        fixture: &NodeFixture,
        account: NewAccount<'_>,
    ) -> TestResult<AccountAnswer> {
        self.choose_mechanism(LoginMechanism::Create)?;
        let (registration, password) = register_password(ACCOUNT_PASSWORD)?;
        let start = AccountRequest::CreateStart(CreateStart {
            login: NormalizedLogin::prepare(account.login)?,
            registration,
            invitation: account.invitation,
        });
        let AccountAnswer::CreateChallenge {
            transaction,
            credential_id,
            registration,
        } = self.ask(fixture, &start, false)?.0
        else {
            return Err(failure("the new account did not get a challenge"));
        };
        let finish = AccountRequest::CreateFinish(CreateFinish {
            transaction,
            record: password.finish(&registration, &fixture.network_id, &credential_id)?,
            root: account.root,
        });
        let (answer, is_accepted) = self.ask(fixture, &finish, true)?;
        self.expect_login(is_accepted, matches!(answer, AccountAnswer::Created(_)))?;
        Ok(answer)
    }

    /// The numeric at the end of a login has to say the same as the sealed answer.
    fn expect_login(&mut self, is_accepted: bool, is_logged_in: bool) -> TestResult {
        if is_accepted != is_logged_in {
            return Err(failure("the numeric and the answer do not agree"));
        }
        self.logged_in = is_logged_in;
        Ok(())
    }
}

/// The text with which an operator invites somebody to make an account.
pub(crate) fn invitation_text(fixture: &NodeFixture) -> TestResult<String> {
    let mut invite = arcd();
    invite.args(["account-invite", "create", "--config"]);
    printed(invite.arg(&fixture.config_path).output()?)
}

/// Creates an account without devices, where everybody can have one.
pub(crate) fn create_account(
    client: &mut ArcClient,
    fixture: &NodeFixture,
    login: &str,
) -> TestResult<AccountId> {
    let account = NewAccount {
        login,
        root: [0; 32],
        invitation: None,
    };
    match client.request_account(fixture, account)? {
        AccountAnswer::Created(account_id) => Ok(account_id),
        AccountAnswer::CreationRefused(reason) => {
            Err(failure(format!("the account was not created: {reason:?}")))
        }
        _ => Err(failure("a new account got the answer to something else")),
    }
}

/// Creates an account on a connection of its own.
pub(crate) fn provision_account(fixture: &NodeFixture, login: &str) -> TestResult<AccountId> {
    let mut client = ArcClient::connect(fixture)?;
    client.negotiate_sasl()?;
    create_account(&mut client, fixture, login)
}

/// Logs `client` in as `expected_account`.
pub(crate) fn authenticate(
    client: &mut ArcClient,
    fixture: &NodeFixture,
    login: &str,
    password: &str,
    expected_account: AccountId,
) -> TestResult {
    let answer = client.prove(fixture, (login, password), PasswordAction::OpenSession)?;
    expect_account(&answer, expected_account)
}

/// Replaces [`ACCOUNT_PASSWORD`] and logs `client` in. All other sessions of the account end.
pub(crate) fn change_password(
    client: &mut ArcClient,
    fixture: &NodeFixture,
    login: &str,
    expected_account: AccountId,
) -> TestResult {
    let action = PasswordAction::ChangePassword(REPLACEMENT_PASSWORD);
    let answer = client.prove(fixture, (login, ACCOUNT_PASSWORD), action)?;
    expect_account(&answer, expected_account)
}

fn expect_account(answer: &AccountAnswer, expected: AccountId) -> TestResult {
    match answer {
        AccountAnswer::LoggedIn { account, .. } if *account == expected => Ok(()),
        AccountAnswer::LoggedIn { .. } => Err(failure("logged in to another account")),
        _ => Err(failure(LOGIN_REFUSED)),
    }
}

/// Logs in on a new connection with the account capabilities and registers
/// it as `nickname`.
pub(crate) fn login_session(
    fixture: &NodeFixture,
    nickname: &str,
    login: &str,
    account_id: AccountId,
) -> TestResult<ArcClient> {
    let mut client = ArcClient::connect(fixture)?;
    client.capabilities()?;
    client.request_capabilities(ACCOUNT_CAPS)?;
    authenticate(&mut client, fixture, login, ACCOUNT_PASSWORD, account_id)?;
    client.complete_registration(nickname)?;
    Ok(client)
}

/// Creates `login` and opens a session of it as `nickname`.
pub(crate) fn account_session(
    fixture: &NodeFixture,
    nickname: &str,
    login: &str,
) -> TestResult<(ArcClient, AccountId)> {
    let account_id = provision_account(fixture, login)?;
    let client = login_session(fixture, nickname, login, account_id)?;
    Ok((client, account_id))
}
