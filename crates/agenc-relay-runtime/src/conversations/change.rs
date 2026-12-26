//! The requests that change something: what is allowed, and what follows from it.
//!
//! The workers have checked the bytes by then. Here everything is judged that depends on accounts,
//! on other conversations and on limits, at the moment in which the change is stored.

use std::collections::BTreeSet;

use agenc_relay_conversations::check::{NewConversation, NewEpoch, message_epoch};
use agenc_relay_conversations::identity::{ConversationId, Device};
use agenc_relay_conversations::limits::MAX_ONE_TIME_PACKAGES;
use agenc_relay_conversations::policy::{ConversationPolicy, Kind};
use agenc_relay_conversations::rules::Change;
use agenc_relay_conversations::service::{
    Accepted, Answer, ClaimPackages, Claimed, ClaimedPackages, Commit, Create, Created, Event,
    Failure, GroupObject, Notice, Package, PutPackages, Send,
};
use agenc_relay_conversations::stored::{
    CONVERSATION_BYTES, Member, PackageEntry, StoredConversation, StoredLastResort, StoredLog,
    StoredMembers, package_hash, row_bytes,
};
use agenc_relay_conversations::{Encoded as _, EncodingError};
use agenc_relay_storage::StorageError;
use agenc_relay_types::{AccountId, ChannelName};

use super::BUSY;
use super::rows::DataKind;
use super::state::{Conversation, memory_of};
use super::update::{Audience, Update, device_key};
use super::view::{Pick, View};
use crate::RuntimeError;

/// Why a change does not take place.
#[derive(Debug)]
pub(super) enum Refused {
    /// The client gets this answer.
    Answer(Failure),
    /// The relay cannot do it.
    Fault(RuntimeError),
}

impl Refused {
    /// What the client is told.
    pub(super) fn answer(self) -> Failure {
        match self {
            Self::Answer(failure) => failure,
            Self::Fault(
                RuntimeError::MemoryExhausted | RuntimeError::Storage(StorageError::QueueFull),
            ) => BUSY,
            Self::Fault(RuntimeError::Storage(StorageError::LimitExceeded)) => Failure::Limit,
            Self::Fault(_) => Failure::Unavailable,
        }
    }
}

impl From<Failure> for Refused {
    fn from(failure: Failure) -> Self {
        Self::Answer(failure)
    }
}

impl From<EncodingError> for Refused {
    /// The relay cannot encode its answer.
    fn from(_: EncodingError) -> Self {
        Self::Fault(RuntimeError::InvalidValue)
    }
}

impl From<RuntimeError> for Refused {
    fn from(error: RuntimeError) -> Self {
        Self::Fault(error)
    }
}

pub(super) type Changed<T> = Result<T, Refused>;

impl View<'_> {
    /// Stores a new conversation (section 6.4), perhaps in the place of another one (6.9). `new` is
    /// what the checks have found in the request.
    pub(super) fn create(
        &self,
        caller: &Device,
        request: &Create,
        new: NewConversation,
        update: &mut Update,
    ) -> Changed<Created> {
        let id = new.conversation;
        if !self.certifies(caller) {
            return Err(Failure::Forbidden.into());
        }
        if let Some(known) = self.known.get(id) {
            // The answer to the same request may have been lost.
            return if known.member(caller).is_some() {
                Ok(Created { conversation: id })
            } else {
                Err(Failure::Conflict.into())
            };
        }
        let principals = new.policy.principals();
        let is_direct = matches!(new.policy.kind, Kind::Direct(_));
        if is_direct && !principals.iter().all(|one| self.is_current(one)) {
            return Err(Failure::invalid("the root key of an account has changed").into());
        }
        if self.known.is_closing(id) {
            // The rows of an earlier conversation with this ID are being deleted.
            return Err(BUSY.into());
        }
        if self.is_plain_channel(&new.policy) {
            return Err(Failure::Conflict.into());
        }
        let own = caller.principal.account;
        let holder = self.known.holder(&new.policy);
        if let Some((holder, old)) = holder {
            if !self.has_to_be_replaced(old) {
                return if is_direct {
                    Ok(Created {
                        conversation: holder,
                    })
                } else {
                    Err(Failure::Conflict.into())
                };
            }
            if !old.policy().may_be_replaced_by(own) {
                return Err(Failure::Conflict.into());
            }
        }
        let replaced = holder.map(|(_, old)| &old.record);
        let record = StoredConversation::new(new.policy, own, replaced);
        let accepts =
            |account: &AccountId| self.accepts(*account, own) || record.before.contains(account);
        if !new.newcomers.iter().all(accepts) {
            return Err(Failure::Forbidden.into());
        }
        let group = GroupObject {
            sequence: 0,
            group_info: request.group_info.clone(),
            ratchet_tree: request.ratchet_tree.clone(),
        };
        let group = group.encode().map_err(Failure::from)?;
        let accounts = record.accounts();
        let is_in_old = |account| replaced.is_some_and(|old| old.has(account));
        let has_room =
            |account: &AccountId| is_in_old(*account) || self.known.has_room_for(*account);
        let length = CONVERSATION_BYTES + row_bytes(group.len());
        if !accounts.iter().all(has_room)
            || !self.known.has_room(length)
            || !self.known.has_memory(memory_of(&record, 1))
        {
            return Err(Failure::Limit.into());
        }
        if let Some((holder, old)) = holder {
            let readers = old.readers(self.domain).map(|(device, _)| device);
            let readers = Audience::default().with_devices(readers).except(caller);
            update.tell(readers, &Notice::Changed)?;
            update.replace(self.known, holder)?;
        }
        let mut members = StoredMembers::default();
        members.devices.insert(*caller, Member::new(0));
        let log = StoredLog::new(self.now.get(), group.len());
        let accounts = Audience::accounts(accounts).except(caller);
        update.tell(accounts, &Notice::Changed)?;
        let left = record.left.clone();
        update.create(id, record, members, log);
        update.put_data(id, DataKind::Group, 0, group)?;
        // The creator may not know yet who has left the old conversation.
        for account in left {
            self.append_left(id, account, update)?;
        }
        Ok(Created { conversation: id })
    }

    /// Whether everybody can join a channel of this name in the plain chat.
    fn is_plain_channel(&self, policy: &ConversationPolicy) -> bool {
        let Kind::Channel(channel) = &policy.kind else {
            return false;
        };
        ChannelName::parse(&channel.name)
            .is_ok_and(|name| self.domain.resolve_channel(&name).is_some())
    }

    /// Whether another conversation may take the place of this one.
    fn has_to_be_replaced(&self, conversation: &Conversation) -> bool {
        let policy = conversation.policy();
        !conversation.is_open() || !policy.can_go_on(|principal| self.is_current(principal))
    }

    /// What the checks of a commit leave to the relay (section 6.5). The committer has read the
    /// entries up to `after`.
    fn judge(&self, conversation: &Conversation, change: &Change, after: u64) -> Answer<()> {
        let record = &conversation.record;
        let has_left = |device: &Device| record.left.contains(&device.principal.account);
        let committer = &change.committer;
        let may_commit = if change.joined {
            self.certifies(committer)
        } else {
            conversation.reads(self.domain, committer)
        };
        if !may_commit {
            return Err(Failure::Forbidden);
        }
        let knows_who_left = change.joined || after >= record.left_at;
        if !knows_who_left || !change.added.iter().all(|device| self.certifies(device)) {
            return Err(conversation.stale());
        }
        let has_to_go = |device: &Device| !self.certifies(device) || has_left(device);
        if !change.expelled.iter().all(has_to_go) {
            return Err(Failure::invalid(
                "the commit removes a device that may stay",
            ));
        }
        let accepts = |account: AccountId| self.accepts(account, committer.principal.account);
        let is_in = |account| record.present.contains(account) && !record.left.contains(account);
        let mut newcomers = change.newcomers.iter();
        let mut returned = change.added.iter().filter(|device| has_left(device));
        if newcomers.all(|one| accepts(*one) || is_in(one) || record.before.contains(one))
            && returned.all(|device| accepts(device.principal.account))
        {
            Ok(())
        } else {
            Err(Failure::Forbidden)
        }
    }

    /// Stores a commit (section 6.5). `next` is what the checks have found in the request. Only one
    /// commit of a conversation is checked at a time, so the group is still the same.
    pub(super) fn commit(
        &self,
        caller: &Device,
        request: &Commit,
        next: NewEpoch,
        update: &mut Update,
    ) -> Changed<Accepted> {
        let id = request.conversation;
        let conversation = self.known.get(id).ok_or(Failure::NotFound)?;
        let log = conversation.open_log().ok_or(Failure::Frozen)?;
        let change = next.change;
        self.judge(conversation, &change, request.after)?;
        let group = GroupObject {
            sequence: log.head() + 1,
            group_info: request.group_info.clone(),
            ratchet_tree: next.ratchet_tree,
        };
        let group = group.encode().map_err(Failure::from)?;
        let joined = change.joined.then_some(change.committer);
        let comers = change.added.iter().chain(&joined);
        let accounts = comers.clone().map(|device| device.principal.account);
        let accounts: BTreeSet<_> = accounts.chain(change.newcomers.iter().copied()).collect();
        let is_in = |account| conversation.record.has(account);
        let mut new = accounts.iter().filter(|account| !is_in(**account));
        let reads = |account| {
            let mut devices = conversation.members_of(account);
            devices.any(|device| conversation.reads(self.domain, device))
        };
        // Their devices may join from now on, or read again.
        let arriving = accounts.iter().copied().filter(|account| !reads(*account));
        let arriving: Vec<_> = arriving.collect();
        let length = row_bytes(request.commit.len())
            + row_bytes(group.len())
            + row_bytes(request.welcome.len());
        if !new.all(|account| self.known.has_room_for(*account)) || !self.known.has_room(length) {
            return Err(Failure::Limit.into());
        }

        // Those whom the commit removes get it too.
        let readers = conversation.readers(self.domain).map(|(device, _)| device);
        let readers = Audience::default().with_devices(readers).except(caller);
        let event = Event::Commit(request.commit.clone());
        let now = self.now.get();
        let accepted = update.append(self.known, id, now, event, readers)?;

        let members = update.members_mut(self.known, id)?;
        for device in &change.removed {
            members.devices.remove(device);
        }
        for device in comers {
            members
                .devices
                .insert(*device, Member::new(accepted.sequence));
        }
        let (present, devices) = (members.accounts(), members.devices.len());

        let old = conversation.policy().principals();
        let record = update.record_mut(self.known, id)?;
        record.go_on(change.policy, present, accounts);
        let memory = memory_of(record, devices);
        if !self
            .known
            .has_memory(memory.saturating_sub(conversation.memory()))
        {
            return Err(Failure::Limit.into());
        }
        let gone = old.iter().map(|principal| principal.account);
        let gone = gone.filter(|account| record.policy.named(*account).is_none());
        let touched = Audience::accounts(arriving.into_iter().chain(gone))
            .with_devices(change.added.iter().chain(&change.removed))
            .except(caller);

        let log = update.log_mut(self.known, id)?;
        log.advance(next.epoch, group.len(), request.welcome.len());
        update.put_data(id, DataKind::Group, accepted.sequence, group)?;
        if !request.welcome.is_empty() {
            let welcome = request.welcome.clone();
            update.put_data(id, DataKind::Welcome, accepted.sequence, welcome)?;
        }
        update.tell(touched, &Notice::Changed)?;
        Ok(accepted)
    }

    /// Stores a message that [may be sent](Self::may_send).
    pub(super) fn send(
        &self,
        caller: &Device,
        request: &Send,
        update: &mut Update,
    ) -> Result<Accepted, RuntimeError> {
        let id = request.conversation;
        let readers = Audience::readers(id).except(caller);
        let event = Event::Message(request.message.clone());
        let now = self.now.get();
        update.append(self.known, id, now, event, readers)
    }

    /// Whether a message can be stored (section 8.2).
    pub(super) fn may_send(&self, caller: &Device, request: &Send) -> Answer<()> {
        let conversation = self.known_to(request.conversation, &caller.principal)?;
        let log = conversation.open_log().ok_or(Failure::Frozen)?;
        let epoch =
            message_epoch(request).map_err(|refusal| refusal.answer(log.epoch(), log.head()))?;
        if !conversation.reads(self.domain, caller)
            || !conversation.policy().may_post(&caller.principal)
        {
            return Err(Failure::Forbidden);
        }
        if epoch != log.epoch() {
            return Err(conversation.stale());
        }
        Ok(())
    }

    /// The account of the caller leaves a channel (section 6.7).
    pub(super) fn leave(
        &self,
        caller: &Device,
        id: ConversationId,
        update: &mut Update,
    ) -> Changed<()> {
        let account = caller.principal.account;
        let conversation = self.known.get(id);
        let conversation = conversation.filter(|conversation| conversation.record.has(account));
        let conversation = conversation.ok_or(Failure::NotFound)?;
        if conversation.channel().is_none() {
            return Err(Failure::invalid("a direct conversation is closed").into());
        }
        if conversation.policy().is_admin(&caller.principal)
            && !self.has_another_admin(conversation, account)
        {
            return Err(Failure::Forbidden.into());
        }
        if conversation.is_open() {
            self.append_left(id, account, update)?;
        } else {
            update.record_mut(self.known, id)?.leave(account, None);
        }
        let own = Audience::accounts([account]).except(caller);
        update.tell(own, &Notice::Changed)?;
        Ok(())
    }

    /// Notes that an account has left, and tells those who are in the group.
    fn append_left(
        &self,
        id: ConversationId,
        account: AccountId,
        update: &mut Update,
    ) -> Result<(), RuntimeError> {
        let event = Event::Left(account);
        let now = self.now.get();
        let entry = update.append(self.known, id, now, event, Audience::readers(id))?;
        let record = update.record_mut(self.known, id)?;
        record.leave(account, Some(entry.sequence));
        Ok(())
    }

    /// Whether an admin of another account is there to lead the channel.
    fn has_another_admin(&self, conversation: &Conversation, account: AccountId) -> bool {
        let policy = conversation.policy();
        if conversation.group.is_some() {
            let mut readers = conversation.readers(self.domain);
            return readers.any(|(device, _)| {
                device.principal.account != account && policy.is_admin(&device.principal)
            });
        }
        // Which devices were in the group is not known any more.
        let record = &conversation.record;
        policy.principals().iter().any(|principal| {
            principal.account != account
                && policy.is_admin(principal)
                && record.present.contains(&principal.account)
                && record.has(principal.account)
                && self.is_current(principal)
        })
    }

    /// Ends a conversation for everybody (section 6.10).
    pub(super) fn close(
        &self,
        caller: &Device,
        id: ConversationId,
        update: &mut Update,
    ) -> Changed<()> {
        let account = caller.principal.account;
        let conversation = self.known.get(id);
        let conversation = conversation.filter(|conversation| conversation.record.has(account));
        let conversation = conversation.ok_or(Failure::NotFound)?;
        if !conversation.policy().may_be_replaced_by(account) {
            return Err(Failure::Forbidden.into());
        }
        update.close(id);
        let accounts = Audience::accounts(conversation.record.accounts()).except(caller);
        update.tell(accounts, &Notice::Changed)?;
        Ok(())
    }

    /// Stores key packages of the caller (section 7.1). `expiry` says for each of them until which
    /// Unix second it can be used: first the last resort, if there is one, then the others.
    pub(super) fn put_packages(
        &self,
        caller: &Device,
        request: &PutPackages,
        expiry: &[u64],
        update: &mut Update,
    ) -> Changed<()> {
        if !self.certifies(caller) {
            return Err(Failure::Forbidden.into());
        }
        let device = device_key(caller);
        let mut expiry = expiry.iter().copied();
        let mut packages = self.known.packages(device).cloned().unwrap_or_default();
        let old_bytes = packages.bytes();
        if !request.last_resort.is_empty() {
            let expires_at = expiry.next().ok_or(RuntimeError::InvalidValue)?;
            packages.last_resort = Some(expires_at);
            let row = StoredLastResort::new(expires_at, request.last_resort.clone());
            update.put_last_resort(device, &row)?;
        }
        let list = &mut packages.one_time.packages;
        list.retain(|package| self.is_good(package.expires_at));
        for (package, expires_at) in request.one_time.iter().zip(expiry) {
            let hash = package_hash(&package.0);
            if list.iter().any(|known| known.hash == hash) {
                continue;
            }
            if list.len() == MAX_ONE_TIME_PACKAGES {
                return Err(Failure::Limit.into());
            }
            list.push(PackageEntry { hash, expires_at });
            update.put_one_time(device, &hash, package.0.clone())?;
        }
        if !self
            .known
            .has_room(packages.bytes().saturating_sub(old_bytes))
        {
            return Err(Failure::Limit.into());
        }
        Ok(update.put_packages(self.known, device, packages)?)
    }

    /// Chooses the key packages with which an account can be added: one for each of its devices that
    /// is not in the group. `is_generous`: also those that can be used only once.
    pub(super) fn choose_packages(
        &self,
        caller: &Device,
        request: &ClaimPackages,
        is_generous: bool,
    ) -> Answer<Vec<Pick>> {
        let conversation = self.read_by(request.conversation, caller);
        let conversation = conversation.ok_or(Failure::NotFound)?;
        if !conversation.is_open() {
            return Err(Failure::Frozen);
        }
        let account = request.account;
        let is_welcome = self.accepts(account, caller.principal.account)
            || conversation.record.has(account)
            || conversation.record.before.contains(&account);
        if !is_welcome {
            return Err(Failure::Forbidden);
        }
        if self.domain.account(account).is_none() {
            return Err(Failure::NotFound);
        }
        let present: BTreeSet<_> = conversation.members_of(account).map(Device::id).collect();
        let absent = self.known.packages_of(account);
        let absent = absent.filter(|((_, device), _)| !present.contains(device));
        let picks = absent.filter_map(|(device, packages)| {
            let mut one_time = self.good_packages(packages);
            let one_time = one_time.next().filter(|_| is_generous);
            let last_resort = packages.last_resort;
            let last_resort = last_resort.filter(|expires_at| self.is_good(*expires_at));
            match one_time {
                Some(package) => Some((device, Some(package.hash))),
                None => last_resort.map(|_| (device, None)),
            }
        });
        Ok(picks.collect())
    }

    /// Hands out key packages. Those that can be used only once are deleted. A package that cannot
    /// be read is deleted too, and its device is missing in the answer: whoever asks again gets
    /// another one. `None`: one of the packages is gone, others have to be chosen.
    pub(super) fn hand_out(
        &self,
        mut chosen: Vec<(Pick, Option<Vec<u8>>)>,
        update: &mut Update,
    ) -> Result<Option<ClaimedPackages>, RuntimeError> {
        chosen.sort_by_key(|((device, _), _)| *device);
        let mut claimed = Vec::with_capacity(chosen.len());
        for ((device, one_time), package) in chosen {
            let mut packages = self.known.packages(device).cloned().unwrap_or_default();
            if let Some(hash) = one_time {
                let list = &mut packages.one_time.packages;
                let Some(index) = list.iter().position(|package| package.hash == hash) else {
                    return Ok(None);
                };
                list.remove(index);
                update.put_packages(self.known, device, packages)?;
            } else if package.is_none() && packages.last_resort.take().is_some() {
                update.delete_last_resort(device)?;
                update.put_packages(self.known, device, packages)?;
            }
            claimed.extend(package.map(|package| Claimed {
                device: device.1,
                package: Package(package),
            }));
        }
        Ok(Some(ClaimedPackages { packages: claimed }))
    }
}
