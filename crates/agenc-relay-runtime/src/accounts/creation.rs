//! New accounts.
//!
//! The client learns only at the end why it gets no account, after it has done its part of the
//! work.

use agenc_relay_auth::{
    AccountAnswer, AccountCreationInvite, CreateFinish, CreateStart, CreationRefusal, OpaqueRecord,
    OpaqueRegistrationResponse, Responder, RootFingerprint,
};
use agenc_relay_config::RegistrationPolicy;
use agenc_relay_domain::AccountState;
use agenc_relay_storage::TableId;
use agenc_relay_types::{
    AccountId, AccountRandomId, Generation, NormalizedLogin, OpaqueCredentialId, TransactionId,
    UtcSecond,
};

use super::exchange::{Exchange, ExchangeId};
use super::index::LoginOwner;
use super::jobs::AccountJob;
use super::rows::{Rows, invitation_key};
use super::{AcceptedLogin, AccountService, Asker, Decision, Next};
use crate::RuntimeError;
use crate::admission::{BucketKey, BucketKind};
use crate::observe::events::AccountRefusalReason;
use crate::state_core::StateCoreContext;
use crate::sync::Arc;

/// The session generation of a new account.
const FIRST_GENERATION: u64 = 1;

/// A login name for which somebody wants an account.
pub(super) struct NewLogin {
    login: NormalizedLogin,
    credential_id: OpaqueCredentialId,
    invitation: Option<AccountCreationInvite>,
}

/// A complete request for an account.
struct NewAccount {
    account_id: AccountId,
    login: NewLogin,
    record: OpaqueRecord,
    root: RootFingerprint,
}

impl AccountService {
    pub(super) fn start_creation(
        &mut self,
        context: &mut StateCoreContext,
        asker: Asker,
        responder: Responder,
        request: CreateStart,
    ) {
        let Ok(credential_id) = context.random().map(OpaqueCredentialId::from_bytes) else {
            return self.fail(context, asker, AccountRefusalReason::Unavailable);
        };
        let job = AccountJob::Register {
            server: Arc::clone(&self.opaque),
            credential_id: credential_id.clone(),
            password: request.registration,
        };
        let login = NewLogin {
            login: request.login,
            credential_id,
            invitation: request.invitation,
        };
        self.work(
            context,
            asker,
            Next::Creation(responder, Box::new(login)),
            job,
        );
    }

    /// Sends the relay's part of the password record and waits for the client's.
    pub(super) fn challenge_creation(
        &mut self,
        context: &mut StateCoreContext,
        asker: Asker,
        responder: Responder,
        login: Box<NewLogin>,
        registration: OpaqueRegistrationResponse,
    ) {
        let Ok(transaction) = context.random().map(TransactionId::from_bytes) else {
            return self.fail(context, asker, AccountRefusalReason::Unavailable);
        };
        let challenge = AccountAnswer::CreateChallenge {
            transaction,
            credential_id: login.credential_id.clone(),
            registration,
        };
        self.exchanges.open(
            ExchangeId::Transaction(transaction),
            Exchange::Creation(login),
            context.now(),
        );
        self.challenge(asker, responder, &challenge);
    }

    pub(super) fn finish_creation(
        &mut self,
        context: &mut StateCoreContext,
        asker: Asker,
        responder: Responder,
        request: CreateFinish,
    ) {
        let id = ExchangeId::Transaction(request.transaction);
        let Some(Exchange::Creation(login)) = self.exchanges.close(id, context.now()) else {
            let reason = AccountRefusalReason::NoLiveExchange;
            let expired = AccountAnswer::CreationRefused(CreationRefusal::Expired);
            return self.refuse_sealed(context, asker, responder, reason, &expired);
        };
        // Whoever has an invitation could use it to find out which logins exist.
        if self.policy.registration == RegistrationPolicy::Invite
            && let Some(invitation) = &login.invitation
            && let Ok(now) = context.utc_now()
            && self.is_genuine(invitation, now)
            && !context.charge(
                BucketKind::AccountCreation,
                BucketKey::Invite(invitation.invite_id()),
            )
        {
            return self.fail(context, asker, AccountRefusalReason::RateLimit);
        }
        let Ok(account_id) = context.random().map(AccountRandomId::from_bytes) else {
            return self.fail(context, asker, AccountRefusalReason::Unavailable);
        };
        let account = NewAccount {
            account_id: AccountId::from_random(account_id),
            login: *login,
            record: request.record,
            root: request.root,
        };
        let decision = account.decide(self, context);
        self.settle(context, asker, Some(responder), decision);
    }

    fn is_genuine(&self, invitation: &AccountCreationInvite, now: UtcSecond) -> bool {
        self.invitation_key
            .as_ref()
            .is_some_and(|key| invitation.verify(key, self.network, now).is_ok())
    }

    /// Whether an invitation is genuine, valid now and unused. A clock that has just jumped tells
    /// nothing about that.
    fn may_use(
        &self,
        invitation: &AccountCreationInvite,
        context: &StateCoreContext,
    ) -> Result<bool, RuntimeError> {
        let now = context.utc_now().map_err(|_| RuntimeError::InvalidValue)?;
        if !context.drift().accepts_wall(context.now(), now) {
            return Err(RuntimeError::InvalidValue);
        }
        let row = invitation_key(invitation)?;
        Ok(self.is_genuine(invitation, now) && !context.index().holds(TableId::SpentInvite, &row))
    }
}

impl NewAccount {
    /// Who gets an account depends on the configuration. An error means that the service cannot
    /// answer.
    fn decide(
        &self,
        service: &AccountService,
        context: &StateCoreContext,
    ) -> Result<Decision, RuntimeError> {
        let invitation = match service.policy.registration {
            RegistrationPolicy::Open => None,
            RegistrationPolicy::Invite => match &self.login.invitation {
                Some(invitation) if service.may_use(invitation, context)? => Some(invitation),
                _ => return Ok(refused(CreationRefusal::Invitation)),
            },
            RegistrationPolicy::Closed => return Ok(refused(CreationRefusal::Closed)),
        };
        if service.index.is_taken(&self.login.login, context.index())? {
            return Ok(refused(CreationRefusal::LoginTaken));
        }
        let domain = context.domain();
        let generation =
            Generation::new(FIRST_GENERATION).map_err(|_| RuntimeError::InvalidValue)?;
        let policy = service.policy;
        let account = AccountState::with_policies(
            self.account_id,
            self.root,
            generation,
            domain.revision(),
            policy.default_presence,
            policy.default_guest_direct_messages,
            policy.default_direct_messages,
        );
        let plan = domain
            .plan_account_created(account)
            .map_err(|_| RuntimeError::InvalidValue)?;
        let revision = plan.resulting_revision();
        let mut rows = Rows::default();
        let owner = LoginOwner {
            account_id: self.account_id,
            credential_id: self.login.credential_id.clone(),
        };
        service
            .index
            .put_owner(&self.login.login, owner, &mut rows)?;
        rows.put_password(self.account_id, revision, generation, &self.record)?;
        if let Some(invitation) = invitation {
            rows.spend_invitation(invitation, revision)?;
        }
        Ok(Decision {
            change: Some((plan, rows)),
            login: Some(AcceptedLogin {
                account_id: self.account_id,
                device: None,
                generation,
            }),
            answer: Some(AccountAnswer::Created(self.account_id)),
            refusal: None,
        })
    }
}

const fn refused(reason: CreationRefusal) -> Decision {
    Decision::refused(
        AccountRefusalReason::NotCreated,
        Some(AccountAnswer::CreationRefused(reason)),
    )
}
