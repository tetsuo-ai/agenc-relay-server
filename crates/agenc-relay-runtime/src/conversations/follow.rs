//! What a change of accounts means for conversations and key packages (sections 3.3 and 6.10).
//!
//! Every plan of the domain goes through [`Update::follow`] before it is stored, whoever made it: a
//! new roster, a new root key and the deletion of an account travel together with their
//! consequences.

use std::collections::{BTreeMap, BTreeSet};

use agenc_relay_conversations::identity::{ConversationId, DeviceId};
use agenc_relay_conversations::service::{Event, Notice};
use agenc_relay_domain::{
    AccountState, DomainEvent, DomainState, DurableAccount, DurableWrite, MutationPlan,
};
use agenc_relay_types::AccountId;

use super::state::{Conversation, Conversations};
use super::update::{Audience, Update};
use crate::RuntimeError;

impl Update {
    /// Adds what follows from a plan. `domain` is the state before it, `now` the time in Unix
    /// milliseconds.
    pub(crate) fn follow(
        &mut self,
        known: &Conversations,
        domain: &DomainState,
        plan: &MutationPlan,
        now: u64,
    ) -> Result<(), RuntimeError> {
        let mut dropped: BTreeMap<AccountId, BTreeSet<DeviceId>> = BTreeMap::new();
        for event in plan.events() {
            match event {
                DomainEvent::DeviceDropped(account, device) => {
                    dropped.entry(*account).or_default().insert(*device);
                }
                DomainEvent::AccountDeleted(account) => {
                    let devices = domain.account(*account).map(|known| known.devices());
                    let devices = devices.into_iter().flat_map(|devices| devices.as_slice());
                    dropped.insert(*account, devices.map(|device| device.id()).collect());
                    self.close_without(known, domain, *account)?;
                }
                _ => {}
            }
        }
        for (account, devices) in &dropped {
            for device in devices {
                self.delete_packages(known, (*account, *device))?;
            }
            self.announce(known, *account, now, |conversation| {
                let mut members = conversation.members_of(*account);
                members.any(|device| devices.contains(&device.id()))
            })?;
        }
        for (old, new) in new_rosters(domain, plan) {
            self.tell(Audience::accounts([new.account_id]), &Notice::Changed)?;
            // The others can add it to the group, for the first time or again.
            if old.devices().as_slice().is_empty() && !new.devices.as_slice().is_empty() {
                self.announce(known, new.account_id, now, |_| true)?;
            }
        }
        Ok(())
    }

    /// Closes the conversations that nobody can lead any more without this account: the direct ones
    /// and the channels in which it is the only admin.
    fn close_without(
        &mut self,
        known: &Conversations,
        domain: &DomainState,
        account: AccountId,
    ) -> Result<(), RuntimeError> {
        let mut others = BTreeSet::new();
        for (id, conversation) in conversations_of(known, account) {
            if !can_lose(conversation, domain, account) {
                others.extend(conversation.record.accounts());
                self.close(id);
            }
        }
        if others.is_empty() {
            return Ok(());
        }
        self.tell(Audience::accounts(others), &Notice::Changed)
    }

    /// Writes into the logs of these conversations that the devices of an account have changed.
    fn announce(
        &mut self,
        known: &Conversations,
        account: AccountId,
        now: u64,
        concerns: impl Fn(&Conversation) -> bool,
    ) -> Result<(), RuntimeError> {
        for (id, conversation) in conversations_of(known, account) {
            if conversation.is_open() && !self.closes(id) && concerns(conversation) {
                let event = Event::Directory(account);
                self.append(known, id, now, event, Audience::readers(id))?;
            }
        }
        Ok(())
    }
}

/// The accounts that get a new roster, before and after it.
fn new_rosters<'a>(
    domain: &'a DomainState,
    plan: &'a MutationPlan,
) -> impl Iterator<Item = (&'a AccountState, &'a DurableAccount)> {
    let writes = plan.durable_writes().iter();
    writes.filter_map(|write| match write {
        DurableWrite::PutAccount(new) => {
            let old = domain.account(new.account_id)?;
            (old.roster_number() != new.roster_number).then_some((old, new))
        }
        _ => None,
    })
}

/// The conversations in which an account takes part. A replaced one is only there to be read.
fn conversations_of(
    known: &Conversations,
    account: AccountId,
) -> impl Iterator<Item = (ConversationId, &Conversation)> {
    known.of_account(account).filter(move |(_, conversation)| {
        !conversation.is_replaced() && conversation.record.has(account)
    })
}

/// Whether a conversation can go on without this account: another one leads the channel too. The
/// policy may still name accounts that are deleted. Nobody leads a direct conversation.
fn can_lose(conversation: &Conversation, domain: &DomainState, account: AccountId) -> bool {
    let left = &conversation.record.left;
    let policy = conversation.policy();
    policy.principals().iter().any(|principal| {
        principal.account != account
            && !left.contains(&principal.account)
            && domain.account(principal.account).is_some()
            && policy.is_admin(principal)
    })
}
