//! Logins of devices.
//!
//! A device signs a challenge with its login key. The signed list of the account's devices says
//! which key belongs to which device. The device sends the newest list that it knows, and the relay
//! takes it over if it is newer than its own. In this way the first device of an account makes
//! itself known, and a relay that was restored from a backup gets the current list back.

use agenc_relay_conversations::Encoded as _;
use agenc_relay_conversations::identity::{Delivery, DeviceId, Fingerprint, KnownRoster, Roster};
use agenc_relay_conversations::login::{
    ChannelBinding, DeviceLogin, DeviceLoginChallenge, DeviceLoginStart,
};
use agenc_relay_types::AccountId;

use super::exchange::{Exchange, ExchangeId};
use super::jobs::AccountJob;
use super::rows::Rows;
use super::{AcceptedLogin, AccountService, Asker, Decision, LoginReply, Next, Question};
use crate::observe::events::AccountRefusalReason;
use crate::state_core::StateCoreContext;
use crate::{RuntimeError, rosters};

/// A login that waits for the signature.
pub(crate) struct DeviceChallenge {
    pub(super) start: DeviceLoginStart,
    pub(super) challenge: DeviceLoginChallenge,
    pub(super) channel_binding: ChannelBinding,
}

impl DeviceChallenge {
    /// What the device signs.
    pub(super) const fn login(&self) -> DeviceLogin<'_> {
        DeviceLogin {
            start: &self.start,
            challenge: &self.challenge,
            channel_binding: &self.channel_binding,
        }
    }
}

/// A device that has signed the challenge, with a key that the account may or may not know.
pub(crate) struct ProvenDevice {
    pub(super) account: AccountId,
    pub(super) device: DeviceId,
    /// The fingerprint of the key.
    pub(super) signer: Fingerprint,
    /// The list that the device sent, if its signature is right.
    pub(super) roster: Option<Roster>,
}

impl AccountService {
    /// Sends a challenge. Unknown accounts and devices get one as well.
    pub(super) fn start_device(
        &mut self,
        context: &mut StateCoreContext,
        asker: Asker,
        question: &Question,
    ) {
        let start = DeviceLoginStart::decode(&question.message)
            .ok()
            .filter(|start| start.network == self.network);
        let (Some(start), Some(channel_binding)) = (start, question.channel_binding) else {
            return self.refuse(context, asker, AccountRefusalReason::RequestUnreadable);
        };
        let (Ok(challenge), Ok(now)) = (context.random(), context.utc_milliseconds()) else {
            return self.fail(context, asker, AccountRefusalReason::Unavailable);
        };
        let challenge = DeviceLoginChallenge {
            server: question.server,
            recovery_epoch: self.recovery_epoch,
            time: now.get(),
            challenge,
        };
        let Ok(message) = challenge.encode() else {
            return self.fail(context, asker, AccountRefusalReason::Unavailable);
        };
        let exchange = Exchange::Device(Box::new(DeviceChallenge {
            start,
            challenge,
            channel_binding,
        }));
        self.exchanges.open(
            ExchangeId::Connection(channel_binding),
            exchange,
            context.now(),
        );
        self.replies.push((asker, LoginReply::Continue(message)));
    }

    /// Has the signature checked.
    pub(super) fn finish_device(
        &mut self,
        context: &mut StateCoreContext,
        asker: Asker,
        question: Question,
    ) {
        let exchange = question.channel_binding.and_then(|binding| {
            self.exchanges
                .close(ExchangeId::Connection(binding), context.now())
        });
        let Some(Exchange::Device(challenge)) = exchange else {
            return self.refuse(context, asker, AccountRefusalReason::NoLiveExchange);
        };
        let job = AccountJob::CheckDevice {
            network: self.network,
            challenge,
            message: question.message,
        };
        self.work(context, asker, Next::Device, job);
    }
}

impl ProvenDevice {
    /// The device is logged in if the newest list has its key. A newer list counts in any case: the
    /// account's root key has signed it. An error means that the service cannot answer.
    pub(super) fn decide(&self, context: &StateCoreContext) -> Result<Decision, RuntimeError> {
        let now = context.utc_milliseconds();
        let now = now.map_err(|_| RuntimeError::InvalidValue)?;
        let domain = context.domain();
        let account = domain
            .account(self.account)
            .filter(|_| !domain.account_is_suspended(self.account, now.second()));
        let Some(account) = account else {
            return Ok(Decision::refused(AccountRefusalReason::Unproven, None));
        };
        let known = KnownRoster {
            root: *account.root(),
            number: account.roster_number(),
            hash: None,
        };
        let newer = self.roster.as_ref().filter(|roster| {
            roster.principal().account == self.account
                && roster.compare_at_relay(&known, 0, now.get()) == Ok(Delivery::Newer)
        });
        let login_key = match newer {
            Some(roster) => roster.device(self.device).map(|device| device.login_hash),
            None => account
                .devices()
                .get(self.device)
                .map(|device| device.login_hash),
        };
        let is_listed = login_key == Some(self.signer);
        let change = match newer {
            Some(roster) => {
                let (plan, row) = rosters::install(domain, roster)?;
                let mut rows = Rows::default();
                rows.writes.push(row);
                Some((plan, rows))
            }
            None => None,
        };
        Ok(Decision {
            change,
            login: is_listed.then_some(AcceptedLogin {
                account_id: self.account,
                device: Some(self.device),
                generation: account.session_generation(),
            }),
            answer: None,
            refusal: (!is_listed).then_some(AccountRefusalReason::Unproven),
        })
    }
}
