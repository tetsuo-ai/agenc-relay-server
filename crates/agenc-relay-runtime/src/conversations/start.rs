//! Reads conversations and key packages at the start of the relay.
//!
//! A backup contains what each conversation is and the last-resort packages, but no log and no
//! group. After a restore every conversation is therefore without its group, and its members have
//! to replace it (section 8.4). A row that cannot be read any more has the same effect on its
//! conversation, and on no other.

use std::collections::BTreeMap;

use agenc_relay_conversations::Encoded;
use agenc_relay_conversations::identity::ConversationId;
use agenc_relay_conversations::stored::{
    StoredConversation, StoredLastResort, StoredLog, StoredMembers, StoredPackages,
};
use agenc_relay_storage::{StorageError, StoredKey};

use super::rows::{DeviceKey, StateKey, parse_device};
use super::state::{Conversation, Conversations, DevicePackages, Group, KeepLimits};
use crate::RuntimeError;

/// The rows that were found.
#[derive(Default)]
pub(crate) struct FoundRows {
    /// `None`: the conversation is over.
    conversations: BTreeMap<ConversationId, Option<StoredConversation>>,
    logs: BTreeMap<ConversationId, StoredLog>,
    members: BTreeMap<ConversationId, StoredMembers>,
    packages: BTreeMap<DeviceKey, DevicePackages>,
    /// Rows of the state that could not be read.
    damaged: u64,
}

impl FoundRows {
    /// Takes a row that says what a conversation is. An empty one says that it is over.
    pub(crate) fn conversation(&mut self, key: &StoredKey, row: &[u8]) -> Result<(), RuntimeError> {
        let id = key.as_bytes().try_into().map_err(|_| invalid())?;
        let record = if row.is_empty() {
            None
        } else {
            Some(StoredConversation::decode(row).map_err(|_| invalid())?)
        };
        self.conversations
            .insert(ConversationId::from_bytes(id), record);
        Ok(())
    }

    /// Takes the row of a last-resort key package.
    pub(crate) fn last_resort(&mut self, key: &StoredKey, row: &[u8]) -> Result<(), RuntimeError> {
        let device = parse_device(key).ok_or_else(invalid)?;
        let row = StoredLastResort::decode(row).map_err(|_| invalid())?;
        self.packages.entry(device).or_default().last_resort = Some(row.expires_at);
        Ok(())
    }

    /// Takes a row of the state. `None`: its seal is broken.
    pub(crate) fn state(&mut self, key: &StoredKey, row: Option<&[u8]>) {
        if self.read_state(key, row).is_none() {
            self.damaged += 1;
        }
    }

    fn read_state(&mut self, key: &StoredKey, row: Option<&[u8]>) -> Option<()> {
        let row = row?;
        match StateKey::parse(key)? {
            StateKey::Log(id) => {
                self.logs.insert(id, decoded(row)?);
            }
            StateKey::Members(id) => {
                self.members.insert(id, decoded(row)?);
            }
            StateKey::Packages(device) => {
                let packages: StoredPackages = decoded(row)?;
                self.packages.entry(device).or_default().one_time = packages;
            }
        }
        Some(())
    }

    /// Puts everything together.
    pub(crate) fn finish(mut self, limits: KeepLimits) -> Conversations {
        let mut known = Conversations::new(limits);
        known.damaged_rows = self.damaged;
        for (id, record) in self.conversations {
            let members = self.members.remove(&id);
            let group = members.zip(self.logs.remove(&id));
            let conversation = record.map(|record| {
                // Older members that somebody has put back are as good as none.
                let group = group.filter(|(members, _)| members.accounts() == record.present);
                let group =
                    group.map(|(members, log)| Group::new(known.next_group(), members, log));
                Conversation { record, group }
            });
            known.restore(id, conversation);
        }
        for (device, packages) in self.packages {
            known.put_packages(device, packages);
        }
        known
    }
}

fn decoded<T: Encoded>(row: &[u8]) -> Option<T> {
    T::decode(row).ok()
}

const fn invalid() -> RuntimeError {
    RuntimeError::Storage(StorageError::InvalidEncoding)
}
