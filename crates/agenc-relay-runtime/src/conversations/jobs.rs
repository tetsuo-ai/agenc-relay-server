//! The parts of a request that a crypto worker does: everything that has to look into the bytes of
//! a roster, a key package or a group.

use agenc_relay_conversations::Encoded as _;
use agenc_relay_conversations::check::{Checker, NewConversation, NewEpoch, Refusal};
use agenc_relay_conversations::identity::{Device, Roster, RosterError};
use agenc_relay_conversations::service::{Commit, GroupObject, PutPackages, Request};
use agenc_relay_types::NetworkId;

use crate::connection::ServiceObject;
use crate::supervisor::contain;
use crate::sync::Arc;

/// One piece of work.
pub(crate) struct ConversationJob {
    pub(super) network: NetworkId,
    pub(super) checker: Arc<Checker>,
    pub(super) request: Arc<Request>,
    /// The device that sends the request.
    pub(super) sender: Device,
    /// The time in Unix milliseconds.
    pub(super) now: u64,
    /// The group for which a commit was made.
    pub(super) group: Option<Arc<ServiceObject>>,
}

/// What came of it.
pub(crate) enum ConversationJobOutput {
    /// The root key has signed the roster.
    Roster(Result<Box<Roster>, RosterError>),
    /// Until when the key packages can be used: first the last resort, then the others.
    Packages(Result<Vec<u64>, Refusal>),
    /// The new conversation is in order.
    Conversation(Result<Box<NewConversation>, Refusal>),
    /// The commit is in order.
    Epoch(Result<Box<NewEpoch>, Refusal>),
    /// The check itself has failed.
    Failed,
}

impl ConversationJob {
    /// Does the work. Should the MLS library panic over what it reads here, then only this request
    /// fails.
    pub(crate) fn run(self) -> ConversationJobOutput {
        contain(|| self.check()).unwrap_or(ConversationJobOutput::Failed)
    }

    fn check(&self) -> ConversationJobOutput {
        match &*self.request {
            Request::PutRoster(put) => {
                let roster = Roster::open(&put.roster, self.network);
                ConversationJobOutput::Roster(roster.map(Box::new))
            }
            Request::PutPackages(put) => ConversationJobOutput::Packages(self.packages(put)),
            Request::Create(create) => {
                let new = self.checker.create(create, &self.sender);
                ConversationJobOutput::Conversation(new.map(Box::new))
            }
            Request::Commit(commit) => match self.epoch(commit) {
                Some(next) => ConversationJobOutput::Epoch(next.map(Box::new)),
                None => ConversationJobOutput::Failed,
            },
            _ => ConversationJobOutput::Failed,
        }
    }

    fn packages(&self, request: &PutPackages) -> Result<Vec<u64>, Refusal> {
        let last_resort = Some(&request.last_resort).filter(|package| !package.is_empty());
        let one_time = request.one_time.iter().map(|package| &package.0);
        let packages = last_resort.into_iter().chain(one_time);
        packages
            .map(|package| self.checker.key_package(package, &self.sender, self.now))
            .collect()
    }

    fn epoch(&self, commit: &Commit) -> Option<Result<NewEpoch, Refusal>> {
        let group = GroupObject::decode(self.group.as_ref()?.bytes()).ok()?;
        Some(self.checker.commit(&group, commit, &self.sender, self.now))
    }
}
