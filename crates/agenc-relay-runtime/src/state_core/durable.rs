//! Turns a plan of the domain into the batch of rows that storage commits.
//!
//! The domain says what has changed, and storage knows how a row is written. Only here is known under
//! which key a row lies and what it was before. Storage refuses a batch that is wrong about it.

use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;

use agenc_relay_admin::{AdminAuditCheckpoint, AdminAuditEvent, AuditEvent};
use agenc_relay_conversations::identity::ConversationId;
use agenc_relay_crypto::{
    DatabaseBinding, OpenedStoragePlaintext, StorageMasterKey, StorageTable, derive_storage_index,
};
use agenc_relay_domain::{
    DurableAccount, DurableChannel, DurableSession, DurableWrite, MutationPlan,
};
use agenc_relay_storage::{
    AccountRecordBody, BULK_RECORD_SCHEMA, BulkWrite, ChannelNameRecordBody, ChannelRecordBody,
    CommitReceipt, CommittedRecord, ExistingRecord, LIVE_RECORD_KIND, PersistentRecordValue,
    RecordCodecKind, RecordMutation, RecordReference, RecoveredStorageState, SealedRecord,
    SessionRecordBody, StorageAccountingLimits, StorageError, StorageMutationBatch,
    StorageMutationHead, StoredKey, TableId, table_schema, validate_record_plaintext,
};
use agenc_relay_types::{
    AccountId, ChannelInstanceId, ChannelName, Nickname, SessionId, TransactionId,
};
use zeroize::Zeroizing;

use crate::RuntimeError;
use crate::conversations::conversation_key;

/// The version of the format of all rows.
pub const DOMAIN_RECORD_SCHEMA: u32 = BULK_RECORD_SCHEMA;
/// Most events that one checkpoint replaces. Even the longest ones fit into one batch.
pub(crate) const MAX_AUDIT_RETENTION_EVENTS: usize = 2_048;

/// Knows under which key each row lies, and opens the rows. It has the key of the database.
pub struct KeyDeriver {
    master_key: StorageMasterKey,
    binding: DatabaseBinding,
    key_generation: u32,
}

impl KeyDeriver {
    /// Works for one database, whose rows are sealed with this generation of keys.
    pub fn new(
        master_key: StorageMasterKey,
        binding: DatabaseBinding,
        key_generation: u32,
    ) -> Result<Self, RuntimeError> {
        if key_generation == 0 {
            return Err(RuntimeError::InvalidValue);
        }
        Ok(Self {
            master_key,
            binding,
            key_generation,
        })
    }

    /// An account lies under its identifier, written as text.
    pub fn account_key(account_id: AccountId) -> Result<StoredKey, RuntimeError> {
        Ok(StoredKey::new(account_id.to_text().into_bytes())?)
    }

    /// A channel lies under its identifier.
    pub fn channel_key(channel_id: ChannelInstanceId) -> Result<StoredKey, RuntimeError> {
        Ok(StoredKey::new(channel_id.as_bytes().to_vec())?)
    }

    /// A session lies under its identifier.
    pub fn session_key(session_id: SessionId) -> Result<StoredKey, RuntimeError> {
        Ok(StoredKey::new(session_id.as_bytes().to_vec())?)
    }

    /// The name of a channel lies under a hash of it, made with a secret key.
    pub fn channel_name_key(&self, name: &ChannelName) -> Result<StoredKey, RuntimeError> {
        self.keyed(TableId::ChannelName, name.canonical().as_bytes())
    }

    /// The nickname of an account lies under a hash of it, made with a secret key.
    pub fn nickname_key(&self, nickname: &Nickname) -> Result<StoredKey, RuntimeError> {
        self.keyed(
            TableId::NicknameReservation,
            nickname.canonical().as_bytes(),
        )
    }

    /// Checks and opens a row.
    pub fn open(
        &self,
        table: TableId,
        key: &StoredKey,
        sealed: &SealedRecord<'_>,
    ) -> Result<OpenedStoragePlaintext, RuntimeError> {
        Ok(sealed.open(
            &self.master_key,
            self.binding,
            table,
            DOMAIN_RECORD_SCHEMA,
            self.key_generation,
            key,
        )?)
    }

    fn keyed(&self, table: TableId, semantic: &[u8]) -> Result<StoredKey, RuntimeError> {
        let crypto_table =
            StorageTable::new(table.as_u16()).map_err(|_| RuntimeError::InvalidValue)?;
        let index = derive_storage_index(
            &self.master_key,
            self.binding,
            crypto_table,
            self.key_generation,
            semantic,
        )
        .map_err(|_| RuntimeError::InvalidValue)?;
        Ok(StoredKey::new(index.expose_for_storage_key().to_vec())?)
    }
}

/// What storage has counted so far. The next batch says it, and is refused if it is wrong.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HeadCounters {
    /// The batches that have changed the state.
    pub state_generation: u64,
    /// All batches.
    pub storage_commit_sequence: u64,
    /// The bytes of all tracked rows.
    pub logical_database_bytes: u64,
    /// The bytes of all bulk rows.
    pub bulk_database_bytes: u64,
    /// The bytes of a backup.
    pub backup_stream_bytes: u64,
}

impl HeadCounters {
    /// What storage has found at the start.
    #[must_use]
    pub const fn from_recovered(recovered: &RecoveredStorageState) -> Self {
        Self {
            state_generation: recovered.state_generation(),
            storage_commit_sequence: recovered.storage_commit_sequence(),
            logical_database_bytes: recovered.logical_database_bytes(),
            bulk_database_bytes: recovered.bulk_database_bytes(),
            backup_stream_bytes: recovered.backup_stream_bytes(),
        }
    }

    /// What storage says after a batch.
    #[must_use]
    pub const fn from_receipt(receipt: &CommitReceipt) -> Self {
        Self {
            state_generation: receipt.state_generation,
            storage_commit_sequence: receipt.storage_commit_sequence,
            logical_database_bytes: receipt.logical_database_bytes,
            bulk_database_bytes: receipt.bulk_database_bytes,
            backup_stream_bytes: receipt.backup_stream_bytes,
        }
    }

    pub(crate) const fn accounting(self, ceilings: AccountingCeilings) -> StorageAccountingLimits {
        StorageAccountingLimits {
            current_logical_database_bytes: self.logical_database_bytes,
            current_bulk_database_bytes: self.bulk_database_bytes,
            current_backup_stream_bytes: self.backup_stream_bytes,
            database_max_bytes: ceilings.database_max_bytes,
            backup_max_bytes: ceilings.backup_max_bytes,
        }
    }
}

/// How large the database and a backup may become.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AccountingCeilings {
    /// `storage.database_max_bytes`.
    pub database_max_bytes: u64,
    /// `storage.backup_max_bytes`.
    pub backup_max_bytes: u64,
}

/// What an operator has changed, as it is afterwards.
pub(crate) enum AdminMutationAfterImage {
    Account(DurableAccount),
    Channel(DurableChannel),
    /// This conversation is over. An empty row says that.
    NoConversation(ConversationId),
    /// The rows of a history are all that has changed.
    OnlyHistory,
}

/// The row of a name that comes or goes with a batch.
#[derive(Clone, Eq, PartialEq)]
pub enum IndexUpdate {
    /// An account has one more nickname.
    NicknameOwned {
        /// The account.
        account_id: AccountId,
        /// The nickname in the form in which nicknames are compared.
        canonical: String,
        /// Where its row lies.
        key: StoredKey,
    },
    /// An account does not have this nickname any more.
    NicknameReleased {
        /// The account.
        account_id: AccountId,
        /// The nickname in the form in which nicknames are compared.
        canonical: String,
    },
    /// A channel is new.
    ChannelNamed {
        /// The channel.
        channel_id: ChannelInstanceId,
        /// Where the row of its name lies.
        key: StoredKey,
    },
    /// A channel is gone.
    ChannelUnnamed {
        /// The channel.
        channel_id: ChannelInstanceId,
    },
}

/// The versions of all tracked rows, and which of them belong to a name.
#[derive(Default)]
pub struct DurableIndex {
    rows: BTreeMap<(TableId, StoredKey), ExistingRecord>,
    nicknames: BTreeMap<AccountId, BTreeMap<String, StoredKey>>,
    channel_names: BTreeMap<ChannelInstanceId, StoredKey>,
}

impl DurableIndex {
    /// Storage has this row.
    pub fn record_known(&mut self, table: TableId, key: StoredKey, existing: ExistingRecord) {
        self.rows.insert((table, key), existing);
    }

    /// The row under this key belongs to a nickname of the account.
    pub fn record_nickname(&mut self, account_id: AccountId, canonical: String, key: StoredKey) {
        self.nicknames
            .entry(account_id)
            .or_default()
            .insert(canonical, key);
    }

    /// The row under this key belongs to the name of the channel.
    pub fn record_channel_name(&mut self, channel_id: ChannelInstanceId, key: StoredKey) {
        self.channel_names.insert(channel_id, key);
    }

    /// Whether there is such a row.
    #[must_use]
    pub fn holds(&self, table: TableId, key: &StoredKey) -> bool {
        self.existing(table, key).is_some()
    }

    /// The version of a row, if it is there.
    #[must_use]
    pub fn existing(&self, table: TableId, key: &StoredKey) -> Option<ExistingRecord> {
        self.rows.get(&(table, key.clone())).copied()
    }

    /// The keys of the rows of a table within a range, in their order.
    pub(crate) fn keys_in(
        &self,
        table: TableId,
        keys: Range<StoredKey>,
    ) -> impl Iterator<Item = &StoredKey> {
        let rows = self.rows.range((table, keys.start)..(table, keys.end));
        rows.map(|((_, key), _)| key)
    }

    /// The nicknames of an account and where their rows lie.
    #[must_use]
    pub fn nickname_rows(&self, account_id: AccountId) -> BTreeMap<String, StoredKey> {
        self.nicknames.get(&account_id).cloned().unwrap_or_default()
    }

    /// Where the row of the name of a channel lies.
    #[must_use]
    pub fn channel_name_row(&self, channel_id: ChannelInstanceId) -> Option<&StoredKey> {
        self.channel_names.get(&channel_id)
    }

    /// Takes over what a committed batch wrote.
    pub fn commit(&mut self, records: Vec<CommittedRecord>, updates: Vec<IndexUpdate>) {
        for CommittedRecord { table, key, record } in records {
            match record {
                Some(existing) => self.record_known(table, key, existing),
                None => {
                    self.rows.remove(&(table, key));
                }
            }
        }
        for update in updates {
            self.apply(update);
        }
    }

    fn apply(&mut self, update: IndexUpdate) {
        match update {
            IndexUpdate::NicknameOwned {
                account_id,
                canonical,
                key,
            } => self.record_nickname(account_id, canonical, key),
            IndexUpdate::NicknameReleased {
                account_id,
                canonical,
            } => self.release_nickname(account_id, &canonical),
            IndexUpdate::ChannelNamed { channel_id, key } => {
                self.record_channel_name(channel_id, key);
            }
            IndexUpdate::ChannelUnnamed { channel_id } => {
                self.channel_names.remove(&channel_id);
            }
        }
    }

    fn release_nickname(&mut self, account_id: AccountId, canonical: &str) {
        let Some(rows) = self.nicknames.get_mut(&account_id) else {
            return;
        };
        rows.remove(canonical);
        if rows.is_empty() {
            self.nicknames.remove(&account_id);
        }
    }

    /// How many rows a table has.
    #[cfg(test)]
    pub(crate) fn rows_of(&self, table: TableId) -> usize {
        self.rows.keys().filter(|(held, _)| *held == table).count()
    }

    /// How many rows there are.
    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.rows.len()
    }
}

/// A row that belongs to a plan although the domain does not know it, for example what an edge is to
/// hear about it. It is checked when it is made, and erased from memory when storage has it.
pub(crate) enum RecordWrite {
    Put {
        table: TableId,
        key: StoredKey,
        plaintext: Zeroizing<Vec<u8>>,
    },
    Delete {
        table: TableId,
        key: StoredKey,
    },
}

impl RecordWrite {
    pub(crate) fn put(
        table: TableId,
        key: StoredKey,
        plaintext: Vec<u8>,
    ) -> Result<Self, RuntimeError> {
        if !may_be_encoded(table) {
            return Err(RuntimeError::InvalidValue);
        }
        validate_record_plaintext(table, &key, DOMAIN_RECORD_SCHEMA, &plaintext)?;
        Ok(Self::Put {
            table,
            key,
            plaintext: Zeroizing::new(plaintext),
        })
    }

    pub(crate) fn delete(table: TableId, key: StoredKey) -> Result<Self, RuntimeError> {
        if !may_be_encoded(table) {
            return Err(RuntimeError::InvalidValue);
        }
        table_schema(table).validate_key(key.as_bytes())?;
        Ok(Self::Delete { table, key })
    }
}

/// The tables for which there are such rows: those of the accounts, of the encrypted conversations,
/// of the links to other relays and of the message history. The others belong to the domain alone.
const fn may_be_encoded(table: TableId) -> bool {
    matches!(
        table,
        TableId::Account
            | TableId::LoginIndex
            | TableId::OpaqueRecord
            | TableId::Roster
            | TableId::Conversation
            | TableId::KeyPackage
            | TableId::SpentInvite
            | TableId::Session
            | TableId::RequestResult
            | TableId::LoginIndexKeyState
            | TableId::FederationPeer
            | TableId::FederationOrigin
            | TableId::EdgeOutbox
            | TableId::EdgeProjection
            | TableId::History
    )
}

/// A plan with everything that is stored together with it.
pub struct PlanProjection<'a> {
    /// The plan.
    pub plan: &'a MutationPlan,
    /// The rows that belong to it.
    pub(crate) record_writes: &'a [RecordWrite],
    /// Rows of bulk tables. They replace whatever is there.
    pub(crate) bulk_writes: Vec<BulkWrite>,
}

/// A batch for storage, and the names that come and go with it.
pub struct ProjectedBatch {
    pub(crate) batch: StorageMutationBatch,
    pub(crate) updates: Vec<IndexUpdate>,
}

/// A batch that is being put together.
struct Projection<'a> {
    index: &'a DurableIndex,
    keys: &'a KeyDeriver,
    mutations: Vec<RecordMutation>,
    updates: Vec<IndexUpdate>,
    touched: BTreeSet<(TableId, StoredKey)>,
}

impl<'a> Projection<'a> {
    const fn new(index: &'a DurableIndex, keys: &'a KeyDeriver) -> Self {
        Self {
            index,
            keys,
            mutations: Vec::new(),
            updates: Vec::new(),
            touched: BTreeSet::new(),
        }
    }

    /// The batch that storage commits.
    fn into_batch(
        self,
        transaction_id: TransactionId,
        head: HeadCounters,
        ceilings: AccountingCeilings,
        advances_state: bool,
        bulk_writes: Vec<BulkWrite>,
    ) -> Result<ProjectedBatch, RuntimeError> {
        let batch = StorageMutationBatch::new(
            StorageMutationHead {
                transaction_id,
                expected_storage_commit_sequence: head.storage_commit_sequence,
                expected_state_generation: head.state_generation,
                advances_state,
            },
            head.accounting(ceilings),
            self.mutations,
            bulk_writes,
        )?;
        Ok(ProjectedBatch {
            batch,
            updates: self.updates,
        })
    }
}

/// Whether storage can take these rows together. An edge asks before it stages them.
pub(super) fn preflight_checkpoint(
    writes: &[RecordWrite],
    revision: u64,
    index: &DurableIndex,
    keys: &KeyDeriver,
    head: HeadCounters,
    ceilings: AccountingCeilings,
) -> Result<(), RuntimeError> {
    let mut projection = Projection::new(index, keys);
    for write in writes {
        projection.project_encoded(write, revision)?;
    }
    StorageMutationBatch::preflight_contents(
        head.accounting(ceilings),
        &mut projection.mutations,
        &[],
    )?;
    Ok(())
}

/// Turns a plan and the rows that belong to it into the batch that storage
/// commits.
pub fn project_batch(
    transaction_id: TransactionId,
    plan: PlanProjection<'_>,
    index: &DurableIndex,
    keys: &KeyDeriver,
    head: HeadCounters,
    ceilings: AccountingCeilings,
) -> Result<ProjectedBatch, RuntimeError> {
    let mut projection = Projection::new(index, keys);
    let revision = plan.plan.resulting_revision().get();
    for write in plan.plan.durable_writes() {
        projection.project_write(write, revision)?;
    }
    for write in plan.record_writes {
        projection.project_encoded(write, revision)?;
    }
    let advances_state = !projection.mutations.is_empty();
    projection.into_batch(
        transaction_id,
        head,
        ceilings,
        advances_state,
        plan.bulk_writes,
    )
}

/// The key of an event or a checkpoint of the audit log: its number.
pub(crate) fn audit_key(sequence: u64) -> Result<StoredKey, RuntimeError> {
    Ok(StoredKey::new(sequence.to_be_bytes().to_vec())?)
}

/// The row of one event of the audit log.
pub(crate) fn audit_event_row(
    event: &AuditEvent,
) -> Result<(StoredKey, PersistentRecordValue), RuntimeError> {
    let sequence = event.link().audit_sequence;
    audit_row(TableId::Audit, event.kind(), sequence, event.encode())
}

/// The row of one checkpoint of the audit log.
pub(crate) fn audit_checkpoint_row(
    checkpoint: &AdminAuditCheckpoint,
) -> Result<(StoredKey, PersistentRecordValue), RuntimeError> {
    audit_row(
        TableId::AuditCheckpoint,
        LIVE_RECORD_KIND,
        checkpoint.tbs().checkpoint_sequence,
        checkpoint.encode(),
    )
}

/// Events and checkpoints are numbered from zero, revisions from one.
fn audit_row(
    table: TableId,
    kind: u16,
    sequence: u64,
    body: Vec<u8>,
) -> Result<(StoredKey, PersistentRecordValue), RuntimeError> {
    let revision = sequence.checked_add(1).ok_or(RuntimeError::Overflow)?;
    let value = PersistentRecordValue::new(table, kind, revision, 0, None, Vec::new(), body)?;
    Ok((audit_key(sequence)?, value))
}

/// The batch for one event of the audit log, together with what the operator has changed. Without a
/// change the state keeps its number.
pub(crate) fn project_admin_event(
    transaction_id: TransactionId,
    event: &AdminAuditEvent,
    after_image: Option<(&AdminMutationAfterImage, &[RecordWrite])>,
    index: &DurableIndex,
    keys: &KeyDeriver,
    head: HeadCounters,
    ceilings: AccountingCeilings,
) -> Result<ProjectedBatch, RuntimeError> {
    let (key, value) = audit_event_row(&AuditEvent::Admin(event.clone()))?;
    let mut projection = Projection::new(index, keys);
    projection.project_after_image(after_image)?;
    projection.put(TableId::Audit, key, value)?;
    projection.into_batch(
        transaction_id,
        head,
        ceilings,
        after_image.is_some(),
        Vec::new(),
    )
}

/// The batch that replaces the oldest events of the audit log with a signed checkpoint.
pub(crate) fn project_admin_audit_retention(
    transaction_id: TransactionId,
    checkpoint: &AdminAuditCheckpoint,
    index: &DurableIndex,
    keys: &KeyDeriver,
    head: HeadCounters,
    ceilings: AccountingCeilings,
) -> Result<ProjectedBatch, RuntimeError> {
    let tbs = checkpoint.tbs();
    let deleted_count = usize::try_from(tbs.deleted_count).map_err(|_| RuntimeError::Overflow)?;
    if deleted_count == 0 || deleted_count > MAX_AUDIT_RETENTION_EVENTS {
        return Err(RuntimeError::LimitExceeded);
    }
    let mut projection = Projection::new(index, keys);
    for sequence in tbs.deleted_first_sequence..=tbs.deleted_last_sequence {
        projection.delete(TableId::Audit, audit_key(sequence)?)?;
    }
    let (key, value) = audit_checkpoint_row(checkpoint)?;
    projection.put(TableId::AuditCheckpoint, key, value)?;
    projection.into_batch(transaction_id, head, ceilings, false, Vec::new())
}

impl Projection<'_> {
    /// Adds what the operator has changed.
    fn project_after_image(
        &mut self,
        after_image: Option<(&AdminMutationAfterImage, &[RecordWrite])>,
    ) -> Result<(), RuntimeError> {
        let Some((after_image, writes)) = after_image else {
            return Ok(());
        };
        match after_image {
            AdminMutationAfterImage::Account(account) => {
                self.put_account(account, account.revision.get())?;
            }
            AdminMutationAfterImage::Channel(channel) => {
                self.put_channel(channel, channel.revision.get())?;
            }
            AdminMutationAfterImage::NoConversation(id) => {
                let key = conversation_key(*id)?;
                self.put_plaintext(TableId::Conversation, key, Vec::new())?;
            }
            AdminMutationAfterImage::OnlyHistory => {}
        }
        for write in writes {
            self.put_encoded(write)?;
        }
        Ok(())
    }

    /// Adds a row that belongs to a plan, and so has the revision of the plan.
    fn project_encoded(&mut self, write: &RecordWrite, revision: u64) -> Result<(), RuntimeError> {
        // The other codecs know no revision.
        if let RecordWrite::Put {
            table, plaintext, ..
        } = write
            && table_schema(*table).codec() == RecordCodecKind::Domain
            && PersistentRecordValue::decode(*table, plaintext)?.revision() != revision
        {
            return Err(RuntimeError::Storage(StorageError::StaleState));
        }
        self.put_encoded(write)
    }

    fn put_encoded(&mut self, write: &RecordWrite) -> Result<(), RuntimeError> {
        match write {
            RecordWrite::Put {
                table,
                key,
                plaintext,
            } => self.put_plaintext(*table, key.clone(), plaintext.as_slice().to_vec()),
            RecordWrite::Delete { table, key } => self.delete(*table, key.clone()),
        }
    }

    fn project_write(&mut self, write: &DurableWrite, revision: u64) -> Result<(), RuntimeError> {
        match write {
            DurableWrite::PutAccount(account) => self.put_account(account, revision),
            DurableWrite::DeleteAccount(account_id) => self.delete_account(*account_id),
            DurableWrite::PutSession(session) => self.put_session(session, revision),
            DurableWrite::DeleteSession(session_id) => {
                self.delete(TableId::Session, KeyDeriver::session_key(*session_id)?)
            }
            DurableWrite::PutChannel(channel) => self.put_channel(channel, revision),
            DurableWrite::DeleteChannel { channel_id, name } => {
                self.delete_channel(*channel_id, name)
            }
        }
    }

    fn put_account(&mut self, account: &DurableAccount, revision: u64) -> Result<(), RuntimeError> {
        let key = KeyDeriver::account_key(account.account_id)?;
        let value = PersistentRecordValue::new(
            TableId::Account,
            LIVE_RECORD_KIND,
            revision,
            account.session_generation.get(),
            None,
            Vec::new(),
            AccountRecordBody::encode(account)?,
        )?;
        self.put(TableId::Account, key.clone(), value)?;
        let owned = self.index.nickname_rows(account.account_id);
        let mut wanted = BTreeMap::new();
        for nickname in &account.reserved_nicknames {
            wanted.insert(nickname.canonical().to_owned(), nickname);
        }
        for (canonical, nickname) in &wanted {
            if owned.contains_key(canonical) {
                continue;
            }
            self.reserve_nickname(account.account_id, &key, nickname, revision)?;
        }
        for (canonical, row_key) in &owned {
            if wanted.contains_key(canonical) {
                continue;
            }
            self.delete(TableId::NicknameReservation, row_key.clone())?;
            self.updates.push(IndexUpdate::NicknameReleased {
                account_id: account.account_id,
                canonical: canonical.clone(),
            });
        }
        Ok(())
    }

    fn reserve_nickname(
        &mut self,
        account_id: AccountId,
        account_key: &StoredKey,
        nickname: &Nickname,
        revision: u64,
    ) -> Result<(), RuntimeError> {
        let row_key = self.keys.nickname_key(nickname)?;
        let value = PersistentRecordValue::new(
            TableId::NicknameReservation,
            LIVE_RECORD_KIND,
            revision,
            0,
            None,
            vec![RecordReference::new(TableId::Account, account_key.clone())?],
            nickname.presentation().as_bytes().to_vec(),
        )?;
        self.put(TableId::NicknameReservation, row_key.clone(), value)?;
        self.updates.push(IndexUpdate::NicknameOwned {
            account_id,
            canonical: nickname.canonical().to_owned(),
            key: row_key,
        });
        Ok(())
    }

    fn delete_account(&mut self, account_id: AccountId) -> Result<(), RuntimeError> {
        self.delete(TableId::Account, KeyDeriver::account_key(account_id)?)?;
        for (canonical, row_key) in self.index.nickname_rows(account_id) {
            self.delete(TableId::NicknameReservation, row_key)?;
            self.updates.push(IndexUpdate::NicknameReleased {
                account_id,
                canonical,
            });
        }
        Ok(())
    }

    fn put_session(&mut self, session: &DurableSession, revision: u64) -> Result<(), RuntimeError> {
        if session.revision.get() != revision {
            return Err(RuntimeError::Storage(StorageError::StaleState));
        }
        let key = KeyDeriver::session_key(session.session_id)?;
        let reference_count = session
            .joined_channels
            .len()
            .checked_add(usize::from(session.account_id.is_some()))
            .ok_or(RuntimeError::Overflow)?;
        let mut references = Vec::new();
        references
            .try_reserve_exact(reference_count)
            .map_err(|_| RuntimeError::MemoryExhausted)?;
        if let Some(account_id) = session.account_id {
            references.push(RecordReference::new(
                TableId::Account,
                KeyDeriver::account_key(account_id)?,
            )?);
        }
        for channel_id in &session.joined_channels {
            references.push(RecordReference::new(
                TableId::Channel,
                KeyDeriver::channel_key(*channel_id)?,
            )?);
        }
        let value = PersistentRecordValue::new(
            TableId::Session,
            LIVE_RECORD_KIND,
            revision,
            0,
            None,
            references,
            SessionRecordBody::encode(session)?,
        )?;
        self.put(TableId::Session, key, value)
    }

    fn put_channel(&mut self, channel: &DurableChannel, revision: u64) -> Result<(), RuntimeError> {
        let key = KeyDeriver::channel_key(channel.channel_id)?;
        let value = PersistentRecordValue::new(
            TableId::Channel,
            LIVE_RECORD_KIND,
            revision,
            0,
            None,
            Vec::new(),
            ChannelRecordBody::encode(channel)?,
        )?;
        self.put(TableId::Channel, key.clone(), value)?;
        if self.index.channel_name_row(channel.channel_id).is_some() {
            return Ok(());
        }
        let name_key = self.keys.channel_name_key(&channel.name)?;
        let name_value = PersistentRecordValue::new(
            TableId::ChannelName,
            LIVE_RECORD_KIND,
            revision,
            0,
            None,
            vec![RecordReference::new(TableId::Channel, key)?],
            ChannelNameRecordBody::encode(channel.channel_id, &channel.name)?,
        )?;
        self.put(TableId::ChannelName, name_key.clone(), name_value)?;
        self.updates.push(IndexUpdate::ChannelNamed {
            channel_id: channel.channel_id,
            key: name_key,
        });
        Ok(())
    }

    fn delete_channel(
        &mut self,
        channel_id: ChannelInstanceId,
        name: &ChannelName,
    ) -> Result<(), RuntimeError> {
        self.delete(TableId::Channel, KeyDeriver::channel_key(channel_id)?)?;
        let name_key = match self.index.channel_name_row(channel_id) {
            Some(key) => key.clone(),
            None => self.keys.channel_name_key(name)?,
        };
        self.delete(TableId::ChannelName, name_key)?;
        self.updates
            .push(IndexUpdate::ChannelUnnamed { channel_id });
        Ok(())
    }

    fn put(
        &mut self,
        table: TableId,
        key: StoredKey,
        value: PersistentRecordValue,
    ) -> Result<(), RuntimeError> {
        self.put_plaintext(table, key, value.encode()?)
    }

    fn put_plaintext(
        &mut self,
        table: TableId,
        key: StoredKey,
        plaintext: Vec<u8>,
    ) -> Result<(), RuntimeError> {
        self.touch(table, &key)?;
        let before = self.index.existing(table, &key);
        self.mutations.push(RecordMutation::put(
            table,
            key,
            DOMAIN_RECORD_SCHEMA,
            before,
            plaintext,
        )?);
        Ok(())
    }

    /// Deletes a row, which has to exist.
    fn delete(&mut self, table: TableId, key: StoredKey) -> Result<(), RuntimeError> {
        self.touch(table, &key)?;
        let before = self
            .index
            .existing(table, &key)
            .ok_or(RuntimeError::Storage(StorageError::StaleState))?;
        self.mutations
            .push(RecordMutation::delete(table, key, before));
        Ok(())
    }

    /// A batch says of each row what it was before, so it can have each one only once.
    fn touch(&mut self, table: TableId, key: &StoredKey) -> Result<(), RuntimeError> {
        if !self.touched.insert((table, key.clone())) {
            return Err(RuntimeError::InvalidValue);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
