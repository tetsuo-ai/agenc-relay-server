//! The account service: logins with a password or as a device, and new accounts.
//!
//! Only the node that keeps the accounts runs it. A client sends two messages and gets an answer
//! to each. Clients of this node ask the service directly, those of an edge through the
//! federation. The service knows neither connections nor lines, only who has to get an answer.
//!
//! Everything that takes long runs in the crypto workers. The state between the two messages is
//! kept in memory. What a login changes reaches storage in one batch, and the client hears of it
//! after the commit. If anything gets lost on the way, the client logs in again.

mod creation;
mod device;
mod exchange;
mod expiry;
mod index;
mod jobs;
mod password;
mod rows;
#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, BTreeSet};

use agenc_relay_auth::{
    ACCOUNT_REQUEST_BYTES, AccountAnswer, AccountRequest, AccountStep, OpaqueServer, Responder,
};
use agenc_relay_conversations::login::ChannelBinding;
use agenc_relay_crypto::{InvitationKey, LoginIndexKey, OpaqueFakeCredentialKey, SealingKey};
use agenc_relay_domain::MutationPlan;
use agenc_relay_domain::federation::{OperationKey, SessionHideKind};
use agenc_relay_types::{
    AccountId, DeviceId, Generation, LoginMechanism, NetworkId, RecoveryEpoch, ServerId,
};
use zeroize::Zeroizing;

use self::creation::NewLogin;
use self::exchange::Exchanges;
use self::index::LoginIndex;
pub(crate) use self::index::LoginOwner;
pub(crate) use self::jobs::{AccountJob, AccountJobOutput};
use self::password::{Claim, PasswordLookup};
pub(crate) use self::rows::RowEnd;
use self::rows::{Effect, Rows};
use crate::RuntimeError;
use crate::bridge::crypto::{CryptoJobOutput, RuntimeCryptoJob};
use crate::bridge::{
    CryptoCompletionMessage, CryptoJobId, StorageReadCompletionMessage, StorageReadId,
};
use crate::connection::sink::ConnectionGeneration;
use crate::mutation_render::render_ended_sessions;
use crate::observe::events::AccountRefusalReason;
use crate::runtime_config::AccountRuntimePolicy;
use crate::state_core::durable::RecordWrite;
use crate::state_core::reconstruct::AccountServiceReconstruction;
use crate::state_core::{StageAccepted, StageRefused, StateCoreContext};
use crate::sync::Arc;

/// The keys and the stored state that the service starts with.
pub(crate) struct AccountServiceConfig {
    /// Tells devices whether the database was restored from a backup.
    pub(crate) recovery_epoch: RecoveryEpoch,
    /// Opens the requests that clients seal for the service.
    pub(crate) sealing_key: SealingKey,
    /// Checks passwords.
    pub(crate) opaque: OpaqueServer,
    /// Makes unknown logins look like known ones.
    pub(crate) fake_credential_key: OpaqueFakeCredentialKey,
    /// Checks invitations. Without it nobody is invited.
    pub(crate) invitation_key: Option<InvitationKey>,
    pub(crate) login_index_key: LoginIndexKey,
    /// Set while the operator replaces the key of the login index.
    pub(crate) previous_login_index_key: Option<LoginIndexKey>,
    /// What storage holds.
    pub(crate) stored: AccountServiceReconstruction,
}

/// Who asked and gets the answer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Asker {
    /// A client of this node, with the number of its attempt to log in.
    Client {
        generation: ConnectionGeneration,
        attempt: u8,
    },
    /// The client of an edge, in this request.
    Edge(OperationKey),
}

/// One message of a client.
pub(crate) struct Question {
    pub(crate) mechanism: LoginMechanism,
    /// Whether it is the first message of the login.
    pub(crate) first: bool,
    pub(crate) message: Zeroizing<Vec<u8>>,
    /// The node that holds the client's connection.
    pub(crate) server: ServerId,
    /// Names the client's TLS connection. A device signs it.
    pub(crate) channel_binding: Option<ChannelBinding>,
}

/// Who the client is now.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct AcceptedLogin {
    pub(crate) account_id: AccountId,
    /// `None` after a login with a password.
    pub(crate) device: Option<DeviceId>,
    /// The account's session generation. The login is void once the account has another one.
    pub(crate) generation: Generation,
}

/// The answer to one message. The bytes are for the client; there may be none.
#[derive(Debug, Eq, PartialEq)]
pub(crate) enum LoginReply {
    /// The client has to send its second message.
    Continue(Vec<u8>),
    /// The client is logged in.
    Accepted(AcceptedLogin, Vec<u8>),
    /// The client is not logged in.
    Refused(Vec<u8>),
    /// The service could not answer. The client may try again.
    Unavailable,
}

/// What follows the work of a crypto worker.
enum Next {
    /// What the opened request asks for.
    Request,
    /// The challenge of a login with a password.
    Password(Responder, Box<Claim>),
    /// The challenge of a new account.
    Creation(Responder, Box<NewLogin>),
    /// The end of a device login.
    Device,
}

/// What a checked request does.
struct Decision {
    /// What has to be stored first.
    change: Option<(MutationPlan, Rows)>,
    /// Whether the client is logged in then.
    login: Option<AcceptedLogin>,
    /// What it is told.
    answer: Option<AccountAnswer>,
    /// Why it does not get what it wants.
    refusal: Option<AccountRefusalReason>,
}

/// A change that storage has taken.
struct Staged {
    effects: Vec<Effect>,
    reply: Option<(Asker, LoginReply)>,
}

/// The account service.
pub(crate) struct AccountService {
    network: NetworkId,
    recovery_epoch: RecoveryEpoch,
    sealing_key: Arc<SealingKey>,
    opaque: Arc<OpaqueServer>,
    fake_credential_key: OpaqueFakeCredentialKey,
    invitation_key: Option<InvitationKey>,
    policy: AccountRuntimePolicy,
    index: LoginIndex,
    /// Rows that are deleted some day, the next one first.
    ends: BTreeSet<RowEnd>,
    /// Whether it is time to look for rows to delete.
    is_sweep_due: bool,
    exchanges: Exchanges,
    jobs: BTreeMap<CryptoJobId, (Asker, Next)>,
    reads: BTreeMap<StorageReadId, (Asker, Responder, Box<PasswordLookup>)>,
    /// The change in the batch that storage gets next or is working on. There is at most one.
    staged: Option<Staged>,
    replies: Vec<(Asker, LoginReply)>,
}

impl AccountService {
    /// Prepares the service. The policy says who may create an account, and with which settings.
    /// The keys have to fit the stored state.
    pub(crate) fn new(
        network: NetworkId,
        policy: AccountRuntimePolicy,
        config: AccountServiceConfig,
    ) -> Result<Self, RuntimeError> {
        let AccountServiceReconstruction {
            login_index_key_state,
            logins,
            row_ends,
            ..
        } = config.stored;
        Ok(Self {
            network,
            recovery_epoch: config.recovery_epoch,
            sealing_key: Arc::new(config.sealing_key),
            opaque: Arc::new(config.opaque),
            fake_credential_key: config.fake_credential_key,
            invitation_key: config.invitation_key,
            policy,
            index: LoginIndex::new(
                network,
                config.login_index_key,
                config.previous_login_index_key,
                login_index_key_state,
                logins,
            )?,
            ends: row_ends,
            is_sweep_due: false,
            exchanges: Exchanges::default(),
            jobs: BTreeMap::new(),
            reads: BTreeMap::new(),
            staged: None,
            replies: Vec::new(),
        })
    }

    /// Applies a changed configuration. It counts for every account that is not created yet.
    pub(crate) const fn set_policy(&mut self, policy: AccountRuntimePolicy) {
        self.policy = policy;
    }

    /// Takes one message of a client. The answer comes through [`Self::take_replies`], possibly
    /// at once.
    pub(crate) fn ask(&mut self, context: &mut StateCoreContext, asker: Asker, question: Question) {
        let step = match (question.mechanism, question.first) {
            (LoginMechanism::Password, true) => AccountStep::LoginStart,
            (LoginMechanism::Password, false) => AccountStep::LoginFinish,
            (LoginMechanism::Create, true) => AccountStep::CreateStart,
            (LoginMechanism::Create, false) => AccountStep::CreateFinish,
            (LoginMechanism::Device, true) => return self.start_device(context, asker, &question),
            (LoginMechanism::Device, false) => return self.finish_device(context, asker, question),
        };
        if question.message.len() != ACCOUNT_REQUEST_BYTES {
            return self.refuse(context, asker, AccountRefusalReason::RequestUnreadable);
        }
        let job = AccountJob::Open {
            network: self.network,
            step,
            key: Arc::clone(&self.sealing_key),
            message: question.message,
        };
        self.work(context, asker, Next::Request, job);
    }

    /// The answers since the last call.
    pub(crate) fn take_replies(&mut self) -> Vec<(Asker, LoginReply)> {
        std::mem::take(&mut self.replies)
    }

    /// Whether the service gave this work to the crypto workers.
    pub(crate) fn owns_job(&self, job: CryptoJobId) -> bool {
        self.jobs.contains_key(&job)
    }

    /// Whether the service asked storage for this.
    pub(crate) fn owns_read(&self, read: StorageReadId) -> bool {
        self.reads.contains_key(&read)
    }

    /// Goes on after a crypto worker is done.
    pub(crate) fn crypto_completed(
        &mut self,
        context: &mut StateCoreContext,
        message: CryptoCompletionMessage<CryptoJobOutput>,
    ) {
        let Some((asker, next)) = self.jobs.remove(&message.job_id) else {
            return;
        };
        let Ok(CryptoJobOutput::Account(output)) = message.output else {
            return self.fail(context, asker, AccountRefusalReason::Unavailable);
        };
        match (next, *output) {
            (Next::Request, Ok(AccountJobOutput::Opened(request, responder))) => {
                self.opened(context, asker, *request, responder);
            }
            (Next::Password(responder, claim), Ok(AccountJobOutput::PasswordAnswered(answer))) => {
                self.challenge_password(context, asker, responder, *claim, *answer);
            }
            (Next::Creation(responder, login), Ok(AccountJobOutput::Registered(registration))) => {
                self.challenge_creation(context, asker, responder, login, *registration);
            }
            (Next::Device, Ok(AccountJobOutput::DeviceProven(device))) => {
                let decision = device.decide(context);
                self.settle(context, asker, None, decision);
            }
            (Next::Device, Err(_)) => self.refuse(context, asker, AccountRefusalReason::Unproven),
            (_, Err(_)) => self.refuse(context, asker, AccountRefusalReason::RequestUnreadable),
            (_, Ok(_)) => self.fail(context, asker, AccountRefusalReason::Unavailable),
        }
    }

    /// Goes on with the password record that storage has read.
    pub(crate) fn storage_read_completed(
        &mut self,
        context: &mut StateCoreContext,
        message: StorageReadCompletionMessage,
    ) {
        if let Some((asker, responder, lookup)) = self.reads.remove(&message.read_id) {
            self.password_record_read(context, asker, responder, lookup, message.result);
        }
    }

    /// The batch in storage is committed. This has to be called before anything is staged for the
    /// next one.
    pub(crate) fn batch_applied(&mut self) {
        if let Some(staged) = self.staged.take() {
            self.stored(staged);
        }
    }

    /// The batch is rejected, so nothing of it has happened. This has to be called before anything
    /// is staged for the next one.
    pub(crate) fn batch_rejected(&mut self, context: &StateCoreContext) {
        if let Some((asker, _)) = self.staged.take().and_then(|staged| staged.reply) {
            self.fail(context, asker, AccountRefusalReason::Unavailable);
        }
    }

    fn opened(
        &mut self,
        context: &mut StateCoreContext,
        asker: Asker,
        request: AccountRequest,
        responder: Responder,
    ) {
        match request {
            AccountRequest::LoginStart(request) => {
                self.start_password(context, asker, responder, request);
            }
            AccountRequest::LoginFinish(request) => {
                self.finish_password(context, asker, responder, request);
            }
            AccountRequest::CreateStart(request) => {
                self.start_creation(context, asker, responder, request);
            }
            AccountRequest::CreateFinish(request) => {
                self.finish_creation(context, asker, responder, request);
            }
        }
    }

    /// Does what was decided about a checked request, and answers it. A worker's result comes in
    /// only while storage is free, so no other batch is in the way. The answer to a device is not
    /// sealed.
    fn settle(
        &mut self,
        context: &mut StateCoreContext,
        asker: Asker,
        responder: Option<Responder>,
        decision: Result<Decision, RuntimeError>,
    ) {
        let Ok(decision) = decision else {
            return self.fail(context, asker, AccountRefusalReason::Unavailable);
        };
        let staged = match decision.change {
            Some((plan, rows)) => match stage(context, plan, rows.writes) {
                Ok(accepted) => Some((accepted, rows.effects)),
                Err(_) => return self.fail(context, asker, AccountRefusalReason::Unavailable),
            },
            None => None,
        };
        if let Some(reason) = decision.refusal {
            context.account_request_refused(reason);
        }
        let reply = reply(responder, decision.login, decision.answer.as_ref());
        match staged {
            Some((accepted, effects)) => self.staged(accepted, effects, Some((asker, reply))),
            None => self.replies.push((asker, reply)),
        }
    }

    /// Remembers a change until storage has committed it.
    fn staged(
        &mut self,
        accepted: StageAccepted,
        effects: Vec<Effect>,
        reply: Option<(Asker, LoginReply)>,
    ) {
        let staged = Staged { effects, reply };
        match accepted {
            StageAccepted::Staged => self.staged = Some(staged),
            StageAccepted::AppliedInStep(_) => self.stored(staged),
        }
    }

    /// A change is stored: what the service remembers follows, and the client hears of it.
    fn stored(&mut self, staged: Staged) {
        for effect in staged.effects {
            match effect {
                Effect::Index(effect) => self.index.apply(effect),
                Effect::Kept(row) => {
                    self.ends.insert(row);
                }
                Effect::Expired(row) => {
                    self.ends.remove(&row);
                }
            }
        }
        self.replies.extend(staged.reply);
    }

    /// Gives work to the crypto workers.
    fn work(&mut self, context: &mut StateCoreContext, asker: Asker, next: Next, job: AccountJob) {
        let job = RuntimeCryptoJob::Account(Box::new(job));
        match context.crypto_mut().submit(job) {
            Ok(job) => {
                self.jobs.insert(job, (asker, next));
            }
            Err(_) => self.fail(context, asker, AccountRefusalReason::Unavailable),
        }
    }

    /// Asks for the second message with a sealed challenge.
    fn challenge(&mut self, asker: Asker, responder: Responder, challenge: &AccountAnswer) {
        let reply = match responder.answer(challenge) {
            Ok(sealed) => LoginReply::Continue(sealed),
            Err(_) => LoginReply::Unavailable,
        };
        self.replies.push((asker, reply));
    }

    /// Refuses a request and does not tell the client why.
    fn refuse(&mut self, context: &StateCoreContext, asker: Asker, reason: AccountRefusalReason) {
        context.account_request_refused(reason);
        self.replies.push((asker, LoginReply::Refused(Vec::new())));
    }

    /// Refuses a sealed request and tells the client why.
    fn refuse_sealed(
        &mut self,
        context: &StateCoreContext,
        asker: Asker,
        responder: Responder,
        reason: AccountRefusalReason,
        answer: &AccountAnswer,
    ) {
        context.account_request_refused(reason);
        let reply = reply(Some(responder), None, Some(answer));
        self.replies.push((asker, reply));
    }

    /// Says that a request cannot be answered.
    fn fail(&mut self, context: &StateCoreContext, asker: Asker, reason: AccountRefusalReason) {
        context.account_request_refused(reason);
        self.replies.push((asker, LoginReply::Unavailable));
    }
}

/// The last reply of a login. The answer is sealed if there is a key for it.
fn reply(
    responder: Option<Responder>,
    login: Option<AcceptedLogin>,
    answer: Option<&AccountAnswer>,
) -> LoginReply {
    let message = match (responder, answer) {
        (Some(responder), Some(answer)) => match responder.answer(answer) {
            Ok(sealed) => sealed,
            Err(_) => return LoginReply::Unavailable,
        },
        _ => Vec::new(),
    };
    match login {
        Some(login) => LoginReply::Accepted(login, message),
        None => LoginReply::Refused(message),
    }
}

impl Decision {
    /// Nobody is logged in, and nothing changes.
    const fn refused(reason: AccountRefusalReason, answer: Option<AccountAnswer>) -> Self {
        Self {
            change: None,
            login: None,
            answer,
            refusal: Some(reason),
        }
    }
}

/// Hands a change to storage. Everybody who sees a session that ends with it hears of that.
fn stage(
    context: &mut StateCoreContext,
    plan: MutationPlan,
    writes: Vec<RecordWrite>,
) -> Result<StageAccepted, StageRefused> {
    let fanout = render_ended_sessions(context, &plan, SessionHideKind::SecurityFenced)
        .map_err(|error| StageRefused::Fanout(error.into()))?;
    context.stage_durable_with_records(plan, fanout, None, writes)
}
