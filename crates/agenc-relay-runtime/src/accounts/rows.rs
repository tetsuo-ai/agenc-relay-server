//! The rows that storage takes together with a change of an account.

use agenc_relay_auth::{AccountCreationInvite, OpaqueRecord};
use agenc_relay_storage::{
    LIVE_RECORD_KIND, PersistentRecordValue, RecordReference, StoredKey, TableId,
};
use agenc_relay_types::{AccountId, Generation, Revision};

use super::index::IndexEffect;
use crate::RuntimeError;
use crate::state_core::durable::{DurableIndex, KeyDeriver, RecordWrite};

/// How long the ID of a used invitation is kept after the invitation has expired. A relay whose
/// clock is set back does not take the invitation again.
const SPENT_INVITATION_SECONDS: u64 = 7 * 24 * 60 * 60;

/// A row that is needed until a certain second.
#[derive(Clone, Eq, Ord, PartialEq, PartialOrd)]
pub(crate) struct RowEnd {
    /// The second in Unix time.
    pub(crate) second: u64,
    /// The table of the row.
    pub(crate) table: TableId,
    /// Its key.
    pub(crate) key: StoredKey,
}

/// What the service remembers differently once the rows are stored.
pub(super) enum Effect {
    /// The login index changed.
    Index(IndexEffect),
    /// A row is kept for a while.
    Kept(RowEnd),
    /// A row is deleted because its time was over.
    Expired(RowEnd),
}

/// Rows, and what they change in memory.
#[derive(Default)]
pub(super) struct Rows {
    pub(super) writes: Vec<RecordWrite>,
    pub(super) effects: Vec<Effect>,
}

impl Rows {
    pub(super) fn put(
        &mut self,
        table: TableId,
        key: StoredKey,
        value: Vec<u8>,
    ) -> Result<(), RuntimeError> {
        self.writes.push(RecordWrite::put(table, key, value)?);
        Ok(())
    }

    pub(super) fn delete(&mut self, table: TableId, key: StoredKey) -> Result<(), RuntimeError> {
        self.writes.push(RecordWrite::delete(table, key)?);
        Ok(())
    }

    /// Stores what the password is checked with. `revision` and `generation` are those that the
    /// account gets with this change.
    pub(super) fn put_password(
        &mut self,
        account: AccountId,
        revision: Revision,
        generation: Generation,
        record: &OpaqueRecord,
    ) -> Result<(), RuntimeError> {
        let key = KeyDeriver::account_key(account)?;
        let owner = RecordReference::new(TableId::Account, key.clone())?;
        let value = PersistentRecordValue::new(
            TableId::OpaqueRecord,
            LIVE_RECORD_KIND,
            revision.get(),
            generation.get(),
            None,
            vec![owner],
            record.to_bytes().to_vec(),
        )?;
        self.put(TableId::OpaqueRecord, key, value.encode()?)
    }

    /// Deletes what a table holds for an account, if it holds anything.
    pub(super) fn delete_of_account(
        &mut self,
        table: TableId,
        account: AccountId,
        stored: &DurableIndex,
    ) -> Result<(), RuntimeError> {
        let key = KeyDeriver::account_key(account)?;
        if stored.holds(table, &key) {
            self.delete(table, key)?;
        }
        Ok(())
    }

    /// Notes that an invitation is used.
    pub(super) fn spend_invitation(
        &mut self,
        invitation: &AccountCreationInvite,
        revision: Revision,
    ) -> Result<(), RuntimeError> {
        let end = RowEnd {
            second: invitation
                .expires_at()
                .get()
                .checked_add(SPENT_INVITATION_SECONDS)
                .ok_or(RuntimeError::Overflow)?,
            table: TableId::SpentInvite,
            key: invitation_key(invitation)?,
        };
        let value = PersistentRecordValue::new(
            end.table,
            LIVE_RECORD_KIND,
            revision.get(),
            0,
            Some(end.second),
            Vec::new(),
            Vec::new(),
        )?;
        self.put(end.table, end.key.clone(), value.encode()?)?;
        self.effects.push(Effect::Kept(end));
        Ok(())
    }
}

/// The row that says that an invitation is used.
pub(super) fn invitation_key(
    invitation: &AccountCreationInvite,
) -> Result<StoredKey, RuntimeError> {
    Ok(StoredKey::new(invitation.invite_id().as_bytes().to_vec())?)
}
