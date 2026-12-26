//! Logins with a password, and what somebody can do with the password: change it, replace the root
//! key or delete the account.

use agenc_relay_auth::{
    AccountAnswer, LoginAction, LoginFinish, LoginStart, OpaqueKe1, OpaqueLogin, OpaqueRecord,
    OpaqueRegistrationRequest, Responder,
};
use agenc_relay_config::RateKey;
use agenc_relay_crypto::derive_fake_credential_id;
use agenc_relay_domain::DomainError;
use agenc_relay_storage::{PersistentRecordValue, ReadPlan, ReadResult, StorageError, TableId};
use agenc_relay_types::{
    AccountId, AccountRandomId, Generation, NormalizedLogin, TransactionId, UtcSecond,
};

use super::exchange::{Exchange, ExchangeId};
use super::index::LoginOwner;
use super::jobs::{AccountJob, PasswordAnswer};
use super::rows::Rows;
use super::{AcceptedLogin, AccountService, Asker, Decision, Next};
use crate::RuntimeError;
use crate::admission::BucketKey;
use crate::observe::events::AccountRefusalReason;
use crate::state_core::StateCoreContext;
use crate::state_core::durable::KeyDeriver;
use crate::sync::Arc;

/// How long nobody can take the login of a deleted account.
const DELETED_LOGIN_SECONDS: u64 = 30 * 24 * 60 * 60;

/// Who a client says it is.
pub(super) struct Claim {
    login: NormalizedLogin,
    /// The owner of the login, with a made-up account behind an unknown login.
    owner: LoginOwner,
    /// The account's session generation. `None` if the login is unknown.
    generation: Option<Generation>,
}

/// A login whose password record is being read.
pub(super) struct PasswordLookup {
    claim: Claim,
    ke1: OpaqueKe1,
    new_password: Option<OpaqueRegistrationRequest>,
}

/// A login that waits for the proof.
pub(super) struct PasswordChallenge {
    claim: Claim,
    login: OpaqueLogin,
}

/// A client that has proven the password, and what it wants.
struct ProvenPassword {
    login: NormalizedLogin,
    owner: LoginOwner,
    generation: Generation,
    action: LoginAction,
}

impl AccountService {
    /// Starts a login. An unknown login takes the same way as a known one.
    pub(super) fn start_password(
        &mut self,
        context: &mut StateCoreContext,
        asker: Asker,
        responder: Responder,
        request: LoginStart,
    ) {
        let Ok(attempts) = self.index.attempts_of(&request.login) else {
            return self.fail(context, asker, AccountRefusalReason::Unavailable);
        };
        if !context.charge(RateKey::OpaqueAttempt, BucketKey::LoginHash(attempts)) {
            return self.fail(context, asker, AccountRefusalReason::RateLimit);
        }
        let read = self.claim(context, request.login).and_then(|claim| {
            let key = KeyDeriver::account_key(claim.owner.account_id)?;
            let read = context.submit_storage_read(ReadPlan::exact(TableId::OpaqueRecord, key))?;
            Ok((read, claim))
        });
        let Ok((read, claim)) = read else {
            return self.fail(context, asker, AccountRefusalReason::Unavailable);
        };
        let lookup = PasswordLookup {
            claim,
            ke1: request.ke1,
            new_password: request.new_password,
        };
        self.reads
            .insert(read, (asker, responder, Box::new(lookup)));
    }

    /// Answers the first message with the record that storage has read.
    pub(super) fn password_record_read(
        &mut self,
        context: &mut StateCoreContext,
        asker: Asker,
        responder: Responder,
        lookup: Box<PasswordLookup>,
        result: Result<ReadResult, StorageError>,
    ) {
        let record = result
            .map_err(RuntimeError::from)
            .and_then(|result| password_record(context, result));
        let record = match record {
            Ok(record) if record.is_some() == lookup.claim.generation.is_some() => record,
            // An account without a password, or no answer from storage.
            _ => return self.fail(context, asker, AccountRefusalReason::Unavailable),
        };
        let PasswordLookup {
            claim,
            ke1,
            new_password,
        } = *lookup;
        let job = AccountJob::LogIn {
            server: Arc::clone(&self.opaque),
            network: self.network,
            credential_id: claim.owner.credential_id.clone(),
            record: record.map(Box::new),
            ke1: Box::new(ke1),
            new_password,
        };
        self.work(
            context,
            asker,
            Next::Password(responder, Box::new(claim)),
            job,
        );
    }

    /// Sends the relay's part of the login and waits for the proof.
    pub(super) fn challenge_password(
        &mut self,
        context: &mut StateCoreContext,
        asker: Asker,
        responder: Responder,
        claim: Claim,
        answer: PasswordAnswer,
    ) {
        let Ok(transaction) = context.random().map(TransactionId::from_bytes) else {
            return self.fail(context, asker, AccountRefusalReason::Unavailable);
        };
        let challenge = AccountAnswer::LoginChallenge {
            transaction,
            credential_id: claim.owner.credential_id.clone(),
            ke2: Box::new(answer.ke2),
            new_password: answer.new_password,
        };
        let exchange = Exchange::Password(Box::new(PasswordChallenge {
            claim,
            login: answer.login,
        }));
        self.exchanges.open(
            ExchangeId::Transaction(transaction),
            exchange,
            context.now(),
        );
        self.challenge(asker, responder, &challenge);
    }

    /// Checks the proof and does what the client wants.
    pub(super) fn finish_password(
        &mut self,
        context: &mut StateCoreContext,
        asker: Asker,
        responder: Responder,
        request: LoginFinish,
    ) {
        let id = ExchangeId::Transaction(request.transaction);
        let refused = AccountAnswer::LoginRefused;
        let Some(Exchange::Password(challenge)) = self.exchanges.close(id, context.now()) else {
            let reason = AccountRefusalReason::NoLiveExchange;
            return self.refuse_sealed(context, asker, responder, reason, &refused);
        };
        let PasswordChallenge { claim, login } = *challenge;
        let (Ok(()), Some(generation)) = (login.finish(&request.ke3), claim.generation) else {
            let reason = AccountRefusalReason::Unproven;
            return self.refuse_sealed(context, asker, responder, reason, &refused);
        };
        let proven = ProvenPassword {
            login: claim.login,
            owner: claim.owner,
            generation,
            action: request.action,
        };
        let decision = proven.decide(self, context);
        self.settle(context, asker, Some(responder), decision);
    }

    /// Finds the account of a login. An unknown one gets an account and a record that do not
    /// exist, always the same ones.
    fn claim(
        &self,
        context: &StateCoreContext,
        login: NormalizedLogin,
    ) -> Result<Claim, RuntimeError> {
        let fake = derive_fake_credential_id(&self.fake_credential_key, self.network, &login)
            .map_err(|_| RuntimeError::InvalidValue)?;
        let (owner, generation) = match self.index.owner(&login)? {
            Some(owner) => {
                let account = context
                    .domain()
                    .account(owner.account_id)
                    .ok_or(RuntimeError::InvalidValue)?;
                (owner.clone(), Some(account.session_generation()))
            }
            None => {
                let mut absent = [0; 16];
                absent.copy_from_slice(&fake.expose_for_account_service()[..16]);
                let owner = LoginOwner {
                    account_id: AccountId::from_random(AccountRandomId::from_bytes(absent)),
                    credential_id: fake,
                };
                (owner, None)
            }
        };
        Ok(Claim {
            login,
            owner,
            generation,
        })
    }
}

impl ProvenPassword {
    /// The password counts only while the account is as it was when the login started. An error
    /// means that the service cannot answer.
    fn decide(
        &self,
        service: &AccountService,
        context: &StateCoreContext,
    ) -> Result<Decision, RuntimeError> {
        let now = context.utc_now().map_err(|_| RuntimeError::InvalidValue)?;
        let domain = context.domain();
        let account_id = self.owner.account_id;
        let account = domain
            .account(account_id)
            .filter(|account| account.session_generation() == self.generation)
            .filter(|_| !domain.account_is_suspended(account_id, now));
        let Some(account) = account else {
            return Ok(Decision::refused(
                AccountRefusalReason::Unproven,
                Some(AccountAnswer::LoginRefused),
            ));
        };
        let mut rows = Rows::default();
        if let LoginAction::DeleteAccount = self.action {
            return self.delete(service, context, now, rows);
        }
        service.index.renew(&self.login, &mut rows)?;
        let mut generation = self.generation;
        let mut root = *account.root();
        let plan = match &self.action {
            LoginAction::ChangePassword(record) => {
                let (plan, next) = domain
                    .plan_account_credential_replaced(account_id, generation)
                    .map_err(|_| RuntimeError::InvalidValue)?;
                rows.put_password(account_id, plan.resulting_revision(), next, record)?;
                generation = next;
                Some(plan)
            }
            LoginAction::ReplaceRoot(new_root) => {
                let plan = domain
                    .plan_root_replaced(account_id, generation, *new_root)
                    .map_err(|_| RuntimeError::InvalidValue)?;
                if plan.is_some() {
                    rows.delete_of_account(TableId::Roster, account_id, context.index())?;
                    root = *new_root;
                }
                plan
            }
            LoginAction::OpenSession | LoginAction::DeleteAccount => None,
        };
        let plan = match plan {
            None if !rows.writes.is_empty() => Some(
                domain
                    .plan_account_service_checkpoint()
                    .map_err(|_| RuntimeError::InvalidValue)?,
            ),
            plan => plan,
        };
        Ok(Decision {
            change: plan.map(|plan| (plan, rows)),
            login: Some(AcceptedLogin {
                account_id,
                device: None,
                generation,
            }),
            answer: Some(AccountAnswer::LoggedIn {
                account: account_id,
                root,
                roster_number: account.roster_number(),
            }),
            refusal: None,
        })
    }

    fn delete(
        &self,
        service: &AccountService,
        context: &StateCoreContext,
        now: UtcSecond,
        mut rows: Rows,
    ) -> Result<Decision, RuntimeError> {
        let account_id = self.owner.account_id;
        let plan = match context
            .domain()
            .plan_account_deleted(account_id, self.generation)
        {
            Ok(plan) => plan,
            Err(DomainError::BadState) => {
                return Ok(Decision::refused(
                    AccountRefusalReason::OwnsChannel,
                    Some(AccountAnswer::OwnsChannel),
                ));
            }
            Err(_) => return Err(RuntimeError::InvalidValue),
        };
        let until = now
            .get()
            .checked_add(DELETED_LOGIN_SECONDS)
            .ok_or(RuntimeError::Overflow)?;
        service.index.bury(&self.login, until, &mut rows)?;
        for table in [TableId::OpaqueRecord, TableId::Roster] {
            rows.delete_of_account(table, account_id, context.index())?;
        }
        Ok(Decision {
            change: Some((plan, rows)),
            login: None,
            answer: Some(AccountAnswer::Deleted),
            refusal: None,
        })
    }
}

/// The password record in the result of a read. An unknown login has none.
fn password_record(
    context: &StateCoreContext,
    result: ReadResult,
) -> Result<Option<OpaqueRecord>, RuntimeError> {
    let Some(row) = result.records.into_iter().next() else {
        return Ok(None);
    };
    let opened = context.open_storage_plaintext(row.table, &row.key, &row.sealed_record)?;
    let value = PersistentRecordValue::decode(row.table, opened.expose_for_storage_codec())?;
    let record = value
        .body()
        .try_into()
        .map_err(|_| RuntimeError::InvalidValue)?;
    OpaqueRecord::from_bytes(record)
        .map(Some)
        .map_err(|_| RuntimeError::InvalidValue)
}
