//! What a test does with a device that takes part in conversations, whichever library it uses.

use std::error::Error as StdError;
use std::fmt;

use agenc_relay_conversations::client::{self, Edit};
use agenc_relay_conversations::identity::{ConversationId, Device, Roster, RosterDevice};
use agenc_relay_conversations::message::Seen;
use agenc_relay_conversations::policy::ConversationPolicy;
use agenc_relay_conversations::rules;
use agenc_relay_conversations::service::{
    Claimed, Commit, Create, GroupObject, LogEntry, PutPackages, Send, WelcomeObject,
};
use agenc_relay_crypto::SigningKey;
use agenc_relay_testkit::chats::{Heard, Person, Phone};
use mls_rs::error::MlsError;

use crate::rules::Violation;

/// What a commit is to change. Without any of it, the commit renews the keys of its author.
#[derive(Default)]
pub struct Plan<'a> {
    /// The new policy.
    pub policy: Option<ConversationPolicy>,
    /// The key packages that the relay handed out, each with the roster that has to list it.
    pub add: Vec<(&'a Claimed, &'a Roster)>,
    /// The devices that have to go.
    pub remove: Vec<Device>,
}

/// A device that takes part in conversations. Times are in Unix milliseconds.
pub trait Party: std::marker::Send {
    /// A new device. Its person has to put it on a roster.
    fn new(person: &Person, now: u64) -> Result<Self, Error>
    where
        Self: Sized;

    /// The device as others see it.
    fn device(&self) -> Device;

    /// The key with which the device logs in.
    fn login_key(&self) -> &SigningKey;

    /// How a roster lists the device.
    fn entry(&self) -> RosterDevice;

    /// New key packages: so many for one use, and perhaps one as the last resort.
    fn packages(
        &mut self,
        one_time: usize,
        with_last_resort: bool,
        now: u64,
    ) -> Result<PutPackages, Error>;

    /// Whether the device believes to be in the group.
    fn is_in(&self, id: ConversationId) -> bool;

    /// The number of the last entry that the device has read, or 0.
    fn position(&self, id: ConversationId) -> u64;

    /// The epoch of its group.
    fn epoch(&self, id: ConversationId) -> Option<u64>;

    /// What the conversation is, as its group says.
    fn policy(&self, id: ConversationId) -> Option<ConversationPolicy>;

    /// The devices in its group.
    fn devices(&self, id: ConversationId) -> Vec<Device>;

    /// What it has read in the epoch of its group.
    fn seen(&self, id: ConversationId) -> Option<Seen>;

    /// Creates a group. The device is in it at once; if the relay refuses it, the device
    /// [forgets](Self::forget) it.
    fn create(
        &mut self,
        policy: &ConversationPolicy,
        now: u64,
    ) -> Result<(ConversationId, Create), Error>;

    /// Prepares a commit. It counts when it comes back in the log.
    fn commit(&mut self, id: ConversationId, plan: &Plan<'_>, now: u64) -> Result<Commit, Error>;

    /// Drops a commit that the relay refused.
    fn discard(&mut self, id: ConversationId);

    /// Joins by external commit. When the relay has accepted it, the device needs the
    /// [number](Self::start_after) of the entry; if the relay refuses it, the device
    /// [forgets](Self::forget) the group.
    fn join(&mut self, id: ConversationId, group: &GroupObject) -> Result<Commit, Error>;

    /// Skips the entries up to this one: the commit with which the device joined.
    fn start_after(&mut self, id: ConversationId, sequence: u64);

    /// Joins with a Welcome.
    fn enter(&mut self, id: ConversationId, welcome: &WelcomeObject) -> Result<(), Error>;

    /// Deletes what it knows of a conversation.
    fn forget(&mut self, id: ConversationId);

    /// Encrypts a message.
    fn say(&mut self, id: ConversationId, text: &str, now: u64) -> Result<Send, Error>;

    /// Reads the next entry of the log. An error means that the device cannot go on in this group.
    fn read(&mut self, id: ConversationId, entry: &LogEntry) -> Result<Heard, Error>;
}

/// The usual client.
impl Party for Phone {
    fn new(person: &Person, now: u64) -> Result<Self, Error> {
        Ok(Self::new(person, now))
    }

    fn device(&self) -> Device {
        self.device()
    }

    fn login_key(&self) -> &SigningKey {
        self.login_key()
    }

    fn entry(&self) -> RosterDevice {
        self.entry()
    }

    fn packages(
        &mut self,
        one_time: usize,
        with_last_resort: bool,
        now: u64,
    ) -> Result<PutPackages, Error> {
        Ok(self.packages(one_time, with_last_resort, now))
    }

    fn is_in(&self, id: ConversationId) -> bool {
        self.is_in(id)
    }

    fn position(&self, id: ConversationId) -> u64 {
        self.position(id)
    }

    fn epoch(&self, id: ConversationId) -> Option<u64> {
        self.epoch(id)
    }

    fn policy(&self, id: ConversationId) -> Option<ConversationPolicy> {
        self.policy(id)
    }

    fn devices(&self, id: ConversationId) -> Vec<Device> {
        self.devices(id)
    }

    fn seen(&self, id: ConversationId) -> Option<Seen> {
        self.seen(id)
    }

    fn create(
        &mut self,
        policy: &ConversationPolicy,
        now: u64,
    ) -> Result<(ConversationId, Create), Error> {
        Ok(self.create(policy, now))
    }

    fn commit(&mut self, id: ConversationId, plan: &Plan<'_>, now: u64) -> Result<Commit, Error> {
        let add = plan.add.iter();
        let add = add.map(|(claimed, roster)| self.check(claimed, roster, now));
        let edit = Edit {
            policy: plan.policy.clone(),
            add: add.collect::<Result<_, _>>()?,
            remove: plan.remove.clone(),
        };
        Ok(self.commit(id, edit, now)?)
    }

    fn discard(&mut self, id: ConversationId) {
        self.discard(id);
    }

    fn join(&mut self, id: ConversationId, group: &GroupObject) -> Result<Commit, Error> {
        Ok(self.join(id, group)?)
    }

    fn start_after(&mut self, id: ConversationId, sequence: u64) {
        self.start_after(id, sequence);
    }

    fn enter(&mut self, id: ConversationId, welcome: &WelcomeObject) -> Result<(), Error> {
        Ok(self.enter(id, welcome)?)
    }

    fn forget(&mut self, id: ConversationId) {
        self.forget(id);
    }

    fn say(&mut self, id: ConversationId, text: &str, now: u64) -> Result<Send, Error> {
        Ok(self.say(id, text, now))
    }

    fn read(&mut self, id: ConversationId, entry: &LogEntry) -> Result<Heard, Error> {
        Ok(self.read(id, entry)?)
    }
}

/// Why a device does not take something, or cannot do it.
#[derive(Debug)]
pub enum Error {
    /// It breaks a rule of the document.
    Rule(Violation),
    /// It belongs to another conversation, or to a time before the state of the device.
    WrongGroup,
    /// MLS itself does not allow it, or it cannot be read.
    Other(Box<dyn StdError + std::marker::Send + Sync>),
}

impl Error {
    pub(crate) fn other(error: impl Into<Box<dyn StdError + std::marker::Send + Sync>>) -> Self {
        Self::Other(error.into())
    }
}

impl fmt::Display for Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Rule(violation) => violation.fmt(formatter),
            Self::WrongGroup => formatter.write_str("the group is another one, or an old one"),
            Self::Other(error) => error.fmt(formatter),
        }
    }
}

impl StdError for Error {}

impl From<Violation> for Error {
    fn from(violation: Violation) -> Self {
        Self::Rule(violation)
    }
}

/// Our own rules come back from mls-rs as errors of mls-rs.
impl From<MlsError> for Error {
    fn from(error: MlsError) -> Self {
        let cause = match &error {
            MlsError::MlsRulesError(cause) | MlsError::IdentityProviderError(cause) => {
                cause.inner_dyn_error().downcast_ref()
            }
            _ => None,
        };
        match cause {
            Some(violation) => Self::Rule(*violation),
            None => Self::other(error),
        }
    }
}

impl From<client::Error> for Error {
    fn from(error: client::Error) -> Self {
        match error {
            client::Error::Rule(violation) => Self::Rule(rule_of(violation)),
            client::Error::WrongGroup => Self::WrongGroup,
            other => Self::other(other),
        }
    }
}

/// The rule of section 6.3 that the usual client means.
fn rule_of(violation: rules::Violation) -> Violation {
    use rules::Violation as Usual;
    match violation {
        Usual::Reference | Usual::Proposal(_) | Usual::RemovedTwice | Usual::Sender => {
            Violation::Proposals
        }
        Usual::Policy(_) | Usual::PolicyChange | Usual::Network => Violation::Policy,
        Usual::NotAdmitted => Violation::Members,
        Usual::ForeignLeaf => Violation::OtherDevice,
        Usual::Committer => Violation::Committer,
        Usual::AuthenticatedData | Usual::Leaf | Usual::Context | Usual::TooManyDevices => {
            Violation::Form
        }
        Usual::Credential => Violation::Credential,
    }
}
