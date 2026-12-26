//! A change of conversations and key packages.
//!
//! Whoever changes something makes an [`Update`] and stages it with a plan of the domain. Storage
//! takes all of it or nothing. Only then the relay goes by it: [`Conversations::apply`] puts the
//! new parts in their places, and those concerned hear of it.

use std::collections::BTreeMap;

use agenc_relay_conversations::Encoded as _;
use agenc_relay_conversations::identity::{ConversationId, Device};
use agenc_relay_conversations::service::{Accepted, Event, Notice};
use agenc_relay_conversations::stored::{
    Phase, StoredConversation, StoredLastResort, StoredLog, StoredMembers,
};
use agenc_relay_domain::DomainState;
use agenc_relay_storage::{BulkWrite, TableId};
use agenc_relay_types::{AccountId, UserId};

use super::rows::{
    DataKind, DeviceKey, StateKey, conversation_key, data_key, data_range, encoded,
    last_resort_key, one_time_key,
};
use super::state::{Conversation, Conversations, DevicePackages, Group};
use crate::RuntimeError;
use crate::state_core::durable::RecordWrite;
use crate::sync::Arc;

/// The devices that hear of something, as they are when it has happened.
#[derive(Clone, Default)]
pub(super) struct Audience {
    /// Those to which the relay delivers this conversation.
    readers: Option<ConversationId>,
    devices: Vec<DeviceKey>,
    /// All devices of these accounts.
    accounts: Vec<AccountId>,
    /// This session, whether it is one of a device or not.
    session: Option<UserId>,
    /// Not this one, because it knows already.
    except: Option<DeviceKey>,
}

impl Audience {
    pub(super) fn readers(conversation: ConversationId) -> Self {
        Self {
            readers: Some(conversation),
            ..Self::default()
        }
    }

    pub(super) fn accounts(accounts: impl IntoIterator<Item = AccountId>) -> Self {
        Self {
            accounts: accounts.into_iter().collect(),
            ..Self::default()
        }
    }

    pub(super) fn session(user: UserId) -> Self {
        Self {
            session: Some(user),
            ..Self::default()
        }
    }

    pub(super) fn with_devices<'a>(
        mut self,
        devices: impl IntoIterator<Item = &'a Device>,
    ) -> Self {
        self.devices.extend(devices.into_iter().map(device_key));
        self
    }

    pub(super) fn except(mut self, device: &Device) -> Self {
        self.except = Some(device_key(device));
        self
    }

    /// The sessions of these devices, each once.
    pub(super) fn sessions(&self, known: &Conversations, domain: &DomainState) -> Vec<UserId> {
        let read = self.readers.and_then(|id| known.get(id));
        let readers = read.into_iter().flat_map(|read| read.readers(domain));
        let readers = readers.map(|(device, _)| device_key(device));
        let devices = readers.chain(self.devices.iter().copied());
        let devices = devices.filter(|device| self.except != Some(*device));
        let devices = devices.filter_map(|(account, device)| {
            let user = domain.session_of_device(account, device)?;
            domain.session(user).map(|_| user)
        });
        let accounts = self.accounts.iter().flat_map(|account| {
            let users = domain.users_for_account(*account).into_iter();
            users.filter(|user| {
                let session = domain.session(*user);
                let device = session.and_then(|session| session.device());
                device.is_some_and(|device| self.except != Some((*account, device)))
            })
        });
        let session = self.session.filter(|user| domain.session(*user).is_some());
        let mut users: Vec<_> = devices.chain(accounts).chain(session).collect();
        users.sort_unstable();
        users.dedup();
        users
    }
}

/// The parts of a conversation that change.
#[derive(Default)]
pub(super) struct Draft {
    /// The conversation is over. The other parts do not count then.
    pub(super) is_over: bool,
    pub(super) record: Option<StoredConversation>,
    pub(super) members: Option<StoredMembers>,
    pub(super) log: Option<StoredLog>,
}

impl Draft {
    /// The conversation with these parts. The others stay as they are. A new group gets this
    /// number.
    pub(super) fn onto(self, old: Option<Conversation>, number: u64) -> Option<Conversation> {
        let (record, group) = old.map_or((None, None), |old| (Some(old.record), old.group));
        let group = match group {
            Some(old) => Some(Group {
                number: old.number,
                has_moved: old.has_moved && self.members.is_none(),
                members: self.members.unwrap_or(old.members),
                log: self.log.unwrap_or(old.log),
            }),
            None => {
                let new = self.members.zip(self.log);
                new.map(|(members, log)| Group::new(number, members, log))
            }
        };
        Some(Conversation {
            record: self.record.or(record)?,
            group,
        })
    }
}

/// What is deleted of a conversation that is over.
#[derive(Clone, Copy)]
pub(super) enum Closing {
    /// The first of its larger rows.
    Rows { id: ConversationId, limit: u16 },
    /// The rows that say what it was, when the others are gone.
    Record(ConversationId),
}

/// A change of conversations and key packages.
#[derive(Default)]
pub(crate) struct Update {
    pub(super) drafts: BTreeMap<ConversationId, Draft>,
    /// The new lists of packages. An empty one means that the device has none any more.
    pub(super) packages: BTreeMap<DeviceKey, DevicePackages>,
    pub(super) closing: Option<Closing>,
    pub(super) notices: Vec<(Audience, Arc<[u8]>)>,
    records: Vec<RecordWrite>,
    rows: Vec<BulkWrite>,
}

impl Update {
    /// Whether this ends a conversation.
    pub(super) fn closes(&self, id: ConversationId) -> bool {
        self.drafts.get(&id).is_some_and(|draft| draft.is_over)
    }

    /// The conversations that change.
    pub(super) fn conversations(&self) -> impl Iterator<Item = ConversationId> {
        let closing = self.closing.map(|closing| match closing {
            Closing::Rows { id, .. } | Closing::Record(id) => id,
        });
        self.drafts.keys().copied().chain(closing)
    }

    /// Whether nothing changes.
    pub(crate) fn is_empty(&self) -> bool {
        self.drafts.is_empty()
            && self.packages.is_empty()
            && self.closing.is_none()
            && self.notices.is_empty()
            && self.records.is_empty()
            && self.rows.is_empty()
    }

    /// Adds a new conversation.
    pub(super) fn create(
        &mut self,
        id: ConversationId,
        record: StoredConversation,
        members: StoredMembers,
        log: StoredLog,
    ) {
        let draft = Draft {
            is_over: false,
            record: Some(record),
            members: Some(members),
            log: Some(log),
        };
        self.drafts.insert(id, draft);
    }

    /// What a conversation is, to be changed.
    pub(super) fn record_mut(
        &mut self,
        known: &Conversations,
        id: ConversationId,
    ) -> Result<&mut StoredConversation, RuntimeError> {
        let record = &mut self.drafts.entry(id).or_default().record;
        if record.is_none() {
            *record = known.get(id).map(|known| known.record.clone());
        }
        record.as_mut().ok_or(RuntimeError::InvalidValue)
    }

    /// The devices of a conversation, to be changed.
    pub(super) fn members_mut(
        &mut self,
        known: &Conversations,
        id: ConversationId,
    ) -> Result<&mut StoredMembers, RuntimeError> {
        let members = &mut self.drafts.entry(id).or_default().members;
        if members.is_none() {
            let group = known.get(id).and_then(|known| known.group.as_ref());
            *members = group.map(|group| group.members.clone());
        }
        members.as_mut().ok_or(RuntimeError::InvalidValue)
    }

    /// The log of a conversation, to be changed.
    pub(super) fn log_mut(
        &mut self,
        known: &Conversations,
        id: ConversationId,
    ) -> Result<&mut StoredLog, RuntimeError> {
        let log = &mut self.drafts.entry(id).or_default().log;
        if log.is_none() {
            *log = known.get(id).and_then(Conversation::log).cloned();
        }
        log.as_mut().ok_or(RuntimeError::InvalidValue)
    }

    /// Adds an entry to a log. `now` is the time in Unix milliseconds.
    pub(super) fn append(
        &mut self,
        known: &Conversations,
        id: ConversationId,
        now: u64,
        event: Event,
        readers: Audience,
    ) -> Result<Accepted, RuntimeError> {
        let log = self.log_mut(known, id)?;
        let (entry, row) = log
            .append(now, event, known.limits.retention)
            .map_err(|_| RuntimeError::InvalidValue)?;
        let accepted = Accepted {
            sequence: entry.sequence,
            accepted_at: entry.accepted_at,
        };
        self.put_data(id, DataKind::Entry, entry.sequence, row)?;
        self.tell(readers, &Notice::about(id, entry))?;
        Ok(accepted)
    }

    /// Stores one of the larger rows of a conversation. Groups and Welcomes that the log does not
    /// name any more are deleted without further ado.
    pub(super) fn put_data(
        &mut self,
        id: ConversationId,
        kind: DataKind,
        sequence: u64,
        row: Vec<u8>,
    ) -> Result<(), RuntimeError> {
        let key = data_key(id, kind, sequence)?;
        self.rows
            .push(BulkWrite::put(TableId::ConversationData, key, row)?);
        Ok(())
    }

    /// Stops a conversation whose group is lost. What is left of its log can still be read.
    pub(super) fn freeze(
        &mut self,
        known: &Conversations,
        id: ConversationId,
    ) -> Result<(), RuntimeError> {
        self.record_mut(known, id)?.phase = Phase::Frozen;
        self.log_mut(known, id)?.end();
        Ok(())
    }

    /// Takes the name or the pair from a conversation, because another one takes its place. What
    /// is left of its log can still be read.
    pub(super) fn replace(
        &mut self,
        known: &Conversations,
        id: ConversationId,
    ) -> Result<(), RuntimeError> {
        let log = known.get(id).and_then(Conversation::log);
        if log.is_none_or(StoredLog::is_empty) {
            self.close(id);
            return Ok(());
        }
        self.record_mut(known, id)?.phase = Phase::Replaced;
        self.log_mut(known, id)?.end();
        Ok(())
    }

    /// Ends a conversation. The larger ones of its rows are deleted little by little.
    pub(super) fn close(&mut self, id: ConversationId) {
        self.drafts.entry(id).or_default().is_over = true;
    }

    /// Deletes entries that a trimmed log does not have any more, at most `limit`. Returns how
    /// many.
    pub(super) fn delete_old_rows(
        &mut self,
        known: &Conversations,
        id: ConversationId,
        limit: u16,
    ) -> Result<u16, RuntimeError> {
        let log = self.log_mut(known, id)?;
        let old = u16::try_from(log.first() - log.oldest).unwrap_or(u16::MAX);
        let count = old.min(limit);
        if count == 0 {
            return Ok(0);
        }
        let start = log.oldest;
        let end = start + u64::from(count);
        log.oldest = end;
        self.rows.push(BulkWrite::delete_range(
            TableId::ConversationData,
            data_key(id, DataKind::Entry, start)?,
            data_key(id, DataKind::Entry, end)?,
            count,
        )?);
        Ok(count)
    }

    /// Deletes what is left of a conversation that is over.
    pub(super) fn go_on_closing(&mut self, closing: Closing) -> Result<(), RuntimeError> {
        match closing {
            Closing::Rows { id, limit } => {
                let (start, end) = data_range(id)?;
                self.rows.push(BulkWrite::delete_range(
                    TableId::ConversationData,
                    start,
                    end,
                    limit,
                )?);
            }
            Closing::Record(id) => {
                let key = conversation_key(id)?;
                self.records
                    .push(RecordWrite::delete(TableId::Conversation, key)?);
                for key in [StateKey::Log(id), StateKey::Members(id)] {
                    let row = BulkWrite::delete(StateKey::TABLE, key.stored()?)?;
                    self.rows.push(row);
                }
            }
        }
        self.closing = Some(closing);
        Ok(())
    }

    /// Replaces the list of a device's key packages. The one-time packages that are not in the new
    /// list any more are deleted.
    pub(super) fn put_packages(
        &mut self,
        known: &Conversations,
        device: DeviceKey,
        packages: DevicePackages,
    ) -> Result<(), RuntimeError> {
        let old = known.packages(device).map(|old| &old.one_time.packages);
        for package in old.into_iter().flatten() {
            let mut kept = packages.one_time.packages.iter();
            if !kept.any(|kept| kept.hash == package.hash) {
                self.delete_one_time(device, &package.hash)?;
            }
        }
        self.packages.insert(device, packages);
        Ok(())
    }

    /// Stores the last-resort package of a device.
    pub(super) fn put_last_resort(
        &mut self,
        device: DeviceKey,
        package: &StoredLastResort,
    ) -> Result<(), RuntimeError> {
        let key = last_resort_key(device)?;
        let row = encoded(package)?;
        self.records
            .push(RecordWrite::put(TableId::KeyPackage, key, row)?);
        Ok(())
    }

    /// Stores a one-time package.
    pub(super) fn put_one_time(
        &mut self,
        device: DeviceKey,
        hash: &[u8; 16],
        package: Vec<u8>,
    ) -> Result<(), RuntimeError> {
        let key = one_time_key(device, hash)?;
        self.rows
            .push(BulkWrite::put(TableId::OneTimeKeyPackage, key, package)?);
        Ok(())
    }

    /// Deletes a one-time package.
    fn delete_one_time(&mut self, device: DeviceKey, hash: &[u8; 16]) -> Result<(), RuntimeError> {
        let key = one_time_key(device, hash)?;
        self.rows
            .push(BulkWrite::delete(TableId::OneTimeKeyPackage, key)?);
        Ok(())
    }

    /// Deletes all key packages of a device.
    pub(super) fn delete_packages(
        &mut self,
        known: &Conversations,
        device: DeviceKey,
    ) -> Result<(), RuntimeError> {
        let Some(packages) = known.packages(device) else {
            return Ok(());
        };
        if packages.last_resort.is_some() {
            self.delete_last_resort(device)?;
        }
        self.put_packages(known, device, DevicePackages::default())
    }

    /// Deletes the last-resort package of a device.
    pub(super) fn delete_last_resort(&mut self, device: DeviceKey) -> Result<(), RuntimeError> {
        let key = last_resort_key(device)?;
        self.records
            .push(RecordWrite::delete(TableId::KeyPackage, key)?);
        Ok(())
    }

    /// Stores a row that belongs to the change but not to a conversation.
    pub(super) fn put_record(&mut self, row: RecordWrite) {
        self.records.push(row);
    }

    /// Adds a write as it is, so that a test can damage or delete something.
    #[cfg(test)]
    pub(crate) fn put_row(&mut self, row: BulkWrite) {
        self.rows.push(row);
    }

    /// Tells devices something once the change is stored.
    pub(super) fn tell(&mut self, audience: Audience, notice: &Notice) -> Result<(), RuntimeError> {
        let notice = notice.encode().map_err(|_| RuntimeError::InvalidValue)?;
        self.notices.push((audience, notice.into()));
        Ok(())
    }

    /// Takes out the rows for storage: those that were added, and those of the changed parts.
    pub(crate) fn take_rows(
        &mut self,
        known: &Conversations,
    ) -> Result<(Vec<RecordWrite>, Vec<BulkWrite>), RuntimeError> {
        for (id, draft) in &self.drafts {
            let record = match &draft.record {
                // An empty row says that the others can be deleted.
                _ if draft.is_over => Some(Vec::new()),
                Some(record) => Some(encoded(record)?),
                None => None,
            };
            if let Some(record) = record {
                let key = conversation_key(*id)?;
                self.records
                    .push(RecordWrite::put(TableId::Conversation, key, record)?);
            }
            if draft.is_over {
                continue;
            }
            if let Some(members) = &draft.members {
                put_state(&mut self.rows, StateKey::Members(*id), encoded(members)?)?;
            }
            if let Some(log) = &draft.log {
                put_state(&mut self.rows, StateKey::Log(*id), encoded(log)?)?;
                if let Some(old) = known.get(*id).and_then(Conversation::log) {
                    delete_epochs(&mut self.rows, *id, old, log)?;
                }
            }
        }
        for (device, packages) in &self.packages {
            let key = StateKey::Packages(*device);
            let old = known.packages(*device);
            if packages.one_time.packages.is_empty() {
                self.rows
                    .push(BulkWrite::delete(StateKey::TABLE, key.stored()?)?);
            } else if old.is_none_or(|old| old.one_time != packages.one_time) {
                put_state(&mut self.rows, key, encoded(&packages.one_time)?)?;
            }
        }
        Ok((
            std::mem::take(&mut self.records),
            std::mem::take(&mut self.rows),
        ))
    }
}

pub(super) fn device_key(device: &Device) -> DeviceKey {
    (device.principal.account, device.id())
}

fn put_state(rows: &mut Vec<BulkWrite>, key: StateKey, row: Vec<u8>) -> Result<(), RuntimeError> {
    rows.push(BulkWrite::put(StateKey::TABLE, key.stored()?, row)?);
    Ok(())
}

/// Deletes the groups and the Welcomes that the old log names and the new one does not.
fn delete_epochs(
    rows: &mut Vec<BulkWrite>,
    id: ConversationId,
    old: &StoredLog,
    new: &StoredLog,
) -> Result<(), RuntimeError> {
    let mut delete = |kind, sequence| -> Result<(), RuntimeError> {
        let key = data_key(id, kind, sequence)?;
        rows.push(BulkWrite::delete(TableId::ConversationData, key)?);
        Ok(())
    };
    for epoch in old.epochs() {
        let kept = new.epochs().find(|kept| kept.sequence == epoch.sequence);
        if kept.is_none() {
            delete(DataKind::Group, epoch.sequence)?;
        }
        if epoch.welcome > 0 && kept.is_none_or(|kept| kept.welcome == 0) {
            delete(DataKind::Welcome, epoch.sequence)?;
        }
    }
    Ok(())
}
