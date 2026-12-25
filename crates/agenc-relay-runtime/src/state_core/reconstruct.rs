//! Rebuilds the live state from the database at startup.
//!
//! Every stored row is opened under the active key generation, decoded through the storage body
//! codecs and checked against the rows that belong to it before `DomainState::restore` sees it. The
//! scan blocks on reads and belongs on a blocking thread, never on a Tokio worker.

use std::collections::{BTreeMap, BTreeSet};
use std::ops::ControlFlow;

use agenc_relay_auth::OpaqueRecord;
use agenc_relay_domain::{DomainState, DurableAccount, DurableChannel, DurableSession};
use agenc_relay_storage::{
    AccountRecordBody, ChannelNameRecordBody, ChannelRecordBody, ExistingRecord, InspectedStorage,
    LIVE_RECORD_KIND, LOGIN_INDEX_KEY_STATE_KEY, LoginIndexKeyState, LoginIndexStoredKey,
    LoginIndexValue, LoginIndexValueKind, MAX_RANGE_READ_BYTES, MAX_STORED_KEY_BYTES,
    PersistentRecordValue, ReadPlan, ReadResult, SealedRecord, SessionRecordBody, StorageError,
    StoragePort, StoredKey, TableId,
};
use agenc_relay_types::{
    AccountId, ChannelInstanceId, MonotonicTick, Nickname, Revision, SessionId, UtcSecond,
};

use crate::RuntimeError;
use crate::StateCoreSeed;
use crate::accounts::{LoginOwner, RowEnd};
use crate::bridge::storage::read_blocking;
use crate::conversations::FoundRows;
use crate::state_core::durable::{DOMAIN_RECORD_SCHEMA, DurableIndex, HeadCounters, KeyDeriver};

/// Rows fetched per consistent range read (the storage crate's range limit).
pub const RECONSTRUCTION_PAGE_ROWS: u16 = 4_096;
/// The tables reconstruction scans, in scan order. The domain and account
/// tables are decoded here; the federation and audit tables are indexed for
/// identity and sizing so later writes carry the right before-image, and their
/// contents reload through bounded reads.
pub const RECONSTRUCTED_TABLES: [TableId; 19] = [
    TableId::Account,
    TableId::Roster,
    TableId::NicknameReservation,
    TableId::Channel,
    TableId::ChannelName,
    TableId::LoginIndex,
    TableId::OpaqueRecord,
    TableId::SpentInvite,
    TableId::Session,
    TableId::RequestResult,
    TableId::LoginIndexKeyState,
    TableId::FederationPeer,
    TableId::FederationOrigin,
    TableId::EdgeOutbox,
    TableId::EdgeProjection,
    TableId::Audit,
    TableId::AuditCheckpoint,
    TableId::Conversation,
    TableId::KeyPackage,
];

/// The tables whose rows carry the revision of the domain at which they were written.
const DOMAIN_TABLES: [TableId; 6] = [
    TableId::Account,
    TableId::OpaqueRecord,
    TableId::NicknameReservation,
    TableId::Session,
    TableId::Channel,
    TableId::ChannelName,
];

/// What the account service needs to know before the first login.
pub struct AccountServiceReconstruction {
    /// The key generations of the login index.
    pub(crate) login_index_key_state: LoginIndexKeyState,
    /// Number of login index entries under the current key.
    pub(crate) current_login_entries: u64,
    /// The login of every account, by its row in the login index.
    pub(crate) logins: BTreeMap<StoredKey, LoginOwner>,
    /// Rows that are deleted some day: the logins of deleted accounts and the used invitations.
    pub(crate) row_ends: BTreeSet<RowEnd>,
}

impl AccountServiceReconstruction {
    /// Hands everything over to the account service. Only the counters stay.
    pub(crate) fn hand_over(&mut self) -> Self {
        Self {
            login_index_key_state: self.login_index_key_state,
            current_login_entries: self.current_login_entries,
            logins: std::mem::take(&mut self.logins),
            row_ends: std::mem::take(&mut self.row_ends),
        }
    }
}

/// The live state, the before-image index, and the head counters.
pub struct Reconstruction {
    /// The validated domain state at the recovered revision.
    pub domain: DomainState,
    /// Every durable row's sealed identity plus secondary-row ownership.
    pub index: DurableIndex,
    /// The counters the first batch is fenced against.
    pub head: HeadCounters,
    /// Authenticated account-service startup state.
    pub account_service: AccountServiceReconstruction,
    /// The rows of conversations and key packages.
    pub(crate) conversations: FoundRows,
}

#[derive(Default)]
struct AccountServiceScan {
    login_index_key_state: Option<LoginIndexKeyState>,
    login_entry_counts: BTreeMap<u32, u64>,
    live_accounts: BTreeSet<AccountId>,
    logins: BTreeMap<StoredKey, LoginOwner>,
    opaque_accounts: BTreeSet<AccountId>,
    accounts_with_devices: BTreeSet<AccountId>,
    accounts_with_roster: BTreeSet<AccountId>,
    row_ends: BTreeSet<RowEnd>,
}

impl AccountServiceScan {
    /// Every account has exactly one login and one password record, and a signed list of its
    /// devices if it has any.
    fn finish(self) -> Result<AccountServiceReconstruction, RuntimeError> {
        let login_index_key_state = self.login_index_key_state.ok_or_else(stale_state)?;
        validate_login_index_generations(login_index_key_state, &self.login_entry_counts)?;
        let owners: BTreeSet<_> = self.logins.values().map(|owner| owner.account_id).collect();
        if owners.len() != self.logins.len()
            || owners != self.live_accounts
            || self.opaque_accounts != self.live_accounts
            || !self
                .accounts_with_devices
                .is_subset(&self.accounts_with_roster)
        {
            return Err(stale_state());
        }
        Ok(AccountServiceReconstruction {
            login_index_key_state,
            current_login_entries: self
                .login_entry_counts
                .get(&login_index_key_state.current_generation())
                .copied()
                .unwrap_or(0),
            logins: self.logins,
            row_ends: self.row_ends,
        })
    }
}

fn validate_login_index_generations(
    key_state: LoginIndexKeyState,
    entry_counts: &BTreeMap<u32, u64>,
) -> Result<(), RuntimeError> {
    let current = key_state.current_generation();
    let previous = key_state.previous();
    if entry_counts.keys().any(|generation| {
        *generation != current && previous.is_none_or(|value| *generation != value.0)
    }) {
        return Err(stale_state());
    }
    if let Some((previous_generation, expected_count)) = previous
        && entry_counts.get(&previous_generation).copied().unwrap_or(0) != expected_count
    {
        return Err(stale_state());
    }
    Ok(())
}

#[derive(Default)]
struct Scan {
    index: DurableIndex,
    accounts: BTreeMap<AccountId, DurableAccount>,
    account_keys: BTreeMap<StoredKey, AccountId>,
    sessions: BTreeMap<SessionId, DurableSession>,
    channels: BTreeMap<ChannelInstanceId, DurableChannel>,
    channel_keys: BTreeMap<StoredKey, ChannelInstanceId>,
    nickname_rows: Vec<(StoredKey, PersistentRecordValue)>,
    channel_name_rows: Vec<(StoredKey, PersistentRecordValue)>,
    account_service: AccountServiceScan,
    conversations: FoundRows,
    /// The highest revision at which the domain has written one of its rows.
    newest_revision: u64,
}

/// Reads every reconstructed table and restores the domain state.
pub fn reconstruct(
    seed: &StateCoreSeed,
    port: &StoragePort,
    keys: &KeyDeriver,
    monotonic_now: MonotonicTick,
    utc_now: UtcSecond,
) -> Result<Reconstruction, RuntimeError> {
    let mut scan = Scan::default();
    for table in RECONSTRUCTED_TABLES {
        scan_table(port, table, |key, sealed| {
            scan.admit(keys, table, key, &sealed)
        })?;
    }
    scan_table(port, TableId::ConversationState, |key, sealed| {
        let row = SealedRecord::decode(&sealed)
            .map_err(RuntimeError::from)
            .and_then(|envelope| keys.open(TableId::ConversationState, &key, &envelope));
        let row = row.as_ref().map(|row| row.expose_for_storage_codec());
        scan.conversations.state(&key, row.ok());
        Ok(())
    })?;
    scan.bind_nicknames(keys)?;
    scan.bind_channel_names(keys)?;
    let account_service = scan.account_service.finish()?;
    // The domain also counts changes that are not stored, so its rows can be ahead of the count of
    // storage. It goes on behind both: no row ever gets an older revision than it had.
    let revision = seed.storage().state_generation().max(scan.newest_revision);
    let revision = Revision::new(revision).map_err(|_| RuntimeError::InvalidValue)?;
    let domain = DomainState::restore(
        revision,
        scan.accounts.into_values().collect(),
        scan.sessions.into_values().collect(),
        scan.channels.into_values().collect(),
        monotonic_now,
        utc_now,
    )
    .map_err(|_| stale_state())?;
    Ok(Reconstruction {
        domain,
        index: scan.index,
        head: HeadCounters::from_recovered(seed.storage()),
        account_service,
        conversations: scan.conversations,
    })
}

/// Where a scan reads its rows.
pub(crate) trait RowSource {
    /// Reads the rows of a plan. This blocks.
    fn read_rows(&self, plan: ReadPlan) -> Result<ReadResult, RuntimeError>;
}

impl RowSource for StoragePort {
    fn read_rows(&self, plan: ReadPlan) -> Result<ReadResult, RuntimeError> {
        read_blocking(self, plan)
    }
}

/// The database of a stopped relay.
impl RowSource for InspectedStorage {
    fn read_rows(&self, plan: ReadPlan) -> Result<ReadResult, RuntimeError> {
        Ok(self.read(&plan)?)
    }
}

/// Visits every row of one table in key order through bounded pages.
pub(crate) fn scan_table(
    port: &impl RowSource,
    table: TableId,
    mut visit: impl FnMut(StoredKey, Vec<u8>) -> Result<(), RuntimeError>,
) -> Result<(), RuntimeError> {
    let start = StoredKey::new(vec![0])?;
    scan_table_from(
        port,
        table,
        start,
        RECONSTRUCTION_PAGE_ROWS,
        |key, sealed| visit(key, sealed).map(ControlFlow::Continue),
    )
}

/// Opens and decodes every row of one table in key order.
pub(crate) fn scan_values(
    port: &StoragePort,
    keys: &KeyDeriver,
    table: TableId,
    mut visit: impl FnMut(StoredKey, PersistentRecordValue) -> Result<(), RuntimeError>,
) -> Result<(), RuntimeError> {
    scan_table(port, table, |key, sealed| {
        let envelope = SealedRecord::decode(&sealed)?;
        let opened = keys.open(table, &key, &envelope)?;
        let value = PersistentRecordValue::decode(table, opened.expose_for_storage_codec())?;
        visit(key, value)
    })
}

/// Visits the rows of one table in key order, from `start` on, until `visit` breaks off.
pub(crate) fn scan_table_from(
    port: &impl RowSource,
    table: TableId,
    mut start: StoredKey,
    page_rows: u16,
    mut visit: impl FnMut(StoredKey, Vec<u8>) -> Result<ControlFlow<()>, RuntimeError>,
) -> Result<(), RuntimeError> {
    let end = StoredKey::new(vec![0xff; MAX_STORED_KEY_BYTES])?;
    loop {
        let plan = ReadPlan::range(
            table,
            start.clone(),
            end.clone(),
            page_rows,
            MAX_RANGE_READ_BYTES,
        )?;
        let result = port.read_rows(plan)?;
        let truncated = result.truncated;
        let mut last: Option<StoredKey> = None;
        for record in result.records {
            if record.table != table {
                return Err(stale_state());
            }
            last = Some(record.key.clone());
            if visit(record.key, record.sealed_record)?.is_break() {
                return Ok(());
            }
        }
        // A page may stop short of the row limit at the storage byte budget,
        // so the store's own truncation flag decides whether rows remain.
        let Some(last) = last else {
            return Ok(());
        };
        if !truncated {
            return Ok(());
        }
        start = successor(&last)?;
    }
}

/// The smallest key strictly greater than `key`.
fn successor(key: &StoredKey) -> Result<StoredKey, RuntimeError> {
    let mut bytes = key.as_bytes().to_vec();
    bytes
        .try_reserve_exact(1)
        .map_err(|_| RuntimeError::MemoryExhausted)?;
    bytes.push(0);
    Ok(StoredKey::new(bytes)?)
}

fn session_id_from_key(key: &StoredKey) -> Result<SessionId, RuntimeError> {
    Ok(SessionId::from_bytes(
        key.as_bytes().try_into().map_err(|_| invalid_encoding())?,
    ))
}

/// Two stored rows contradict each other, or a row contradicts itself.
pub(crate) const fn stale_state() -> RuntimeError {
    RuntimeError::Storage(StorageError::StaleState)
}

pub(crate) const fn invalid_encoding() -> RuntimeError {
    RuntimeError::Storage(StorageError::InvalidEncoding)
}

impl Scan {
    /// Records one row's identity and decodes its live body.
    fn admit(
        &mut self,
        keys: &KeyDeriver,
        table: TableId,
        key: StoredKey,
        sealed: &[u8],
    ) -> Result<(), RuntimeError> {
        let envelope = SealedRecord::decode(sealed)?;
        let existing = ExistingRecord::new(
            envelope.record_schema(),
            envelope.record_id()?,
            sealed.len(),
        )?;
        if envelope.record_schema() != DOMAIN_RECORD_SCHEMA {
            return Err(RuntimeError::Storage(StorageError::UnsupportedVersion));
        }
        let opened = keys.open(table, &key, &envelope)?;
        let row = opened.expose_for_storage_codec();
        self.index.record_known(table, key.clone(), existing);
        match table {
            TableId::LoginIndex => return self.admit_login_index(&key, row),
            TableId::LoginIndexKeyState => return self.admit_login_index_key_state(&key, row),
            TableId::Roster => return self.admit_roster(&key, row),
            TableId::Conversation => return self.conversations.conversation(&key, row),
            TableId::KeyPackage => return self.conversations.last_resort(&key, row),
            _ => {}
        }
        let value = PersistentRecordValue::decode(table, row)?;
        if DOMAIN_TABLES.contains(&table) {
            self.newest_revision = self.newest_revision.max(value.revision());
        }
        match (table, value.record_kind()) {
            (TableId::Account, LIVE_RECORD_KIND) => self.admit_account(key, &value),
            (TableId::Session, LIVE_RECORD_KIND) => self.admit_session(key, &value),
            (TableId::Channel, LIVE_RECORD_KIND) => self.admit_channel(key, &value),
            (TableId::NicknameReservation, LIVE_RECORD_KIND) => {
                self.nickname_rows.push((key, value));
                Ok(())
            }
            (TableId::ChannelName, LIVE_RECORD_KIND) => {
                self.channel_name_rows.push((key, value));
                Ok(())
            }
            (TableId::OpaqueRecord, LIVE_RECORD_KIND) => self.admit_opaque_record(&key, &value),
            (TableId::SpentInvite, LIVE_RECORD_KIND) => self.admit_spent_invite(key, &value),
            // Federation and audit rows are indexed for identity and
            // sizing here. Their owners authenticate and reconstruct their
            // contents through bounded reads before listener admission.
            (
                TableId::RequestResult
                | TableId::FederationPeer
                | TableId::FederationOrigin
                | TableId::EdgeOutbox
                | TableId::EdgeProjection
                | TableId::Audit
                | TableId::AuditCheckpoint,
                _,
            ) => Ok(()),
            _ => Err(invalid_encoding()),
        }
    }

    fn admit_login_index_key_state(
        &mut self,
        key: &StoredKey,
        row: &[u8],
    ) -> Result<(), RuntimeError> {
        let known = &mut self.account_service.login_index_key_state;
        if key.as_bytes() != LOGIN_INDEX_KEY_STATE_KEY || known.is_some() {
            return Err(stale_state());
        }
        *known = Some(LoginIndexKeyState::decode(row)?);
        Ok(())
    }

    fn admit_login_index(&mut self, key: &StoredKey, opened: &[u8]) -> Result<(), RuntimeError> {
        let stored_key = LoginIndexStoredKey::decode(key.as_bytes())?;
        let value = LoginIndexValue::decode(opened, &stored_key)?;
        let count = self
            .account_service
            .login_entry_counts
            .entry(value.generation())
            .or_insert(0);
        *count = count.checked_add(1).ok_or(RuntimeError::Overflow)?;
        let scan = &mut self.account_service;
        match value.kind() {
            LoginIndexValueKind::Live {
                account_id,
                opaque_credential_id,
            } => {
                let owner = LoginOwner {
                    account_id: *account_id,
                    credential_id: opaque_credential_id.clone(),
                };
                scan.logins.insert(key.clone(), owner);
            }
            LoginIndexValueKind::Deleted { expires_at } => {
                scan.row_ends.insert(RowEnd {
                    second: *expires_at,
                    table: TableId::LoginIndex,
                    key: key.clone(),
                });
            }
        }
        Ok(())
    }

    /// A spent invitation is its ID and the end of its row.
    fn admit_spent_invite(
        &mut self,
        key: StoredKey,
        value: &PersistentRecordValue,
    ) -> Result<(), RuntimeError> {
        let expires_at = value.expires_at().ok_or_else(stale_state)?;
        if value.generation() != 0 || !value.references().is_empty() || !value.body().is_empty() {
            return Err(stale_state());
        }
        self.account_service.row_ends.insert(RowEnd {
            second: expires_at,
            table: TableId::SpentInvite,
            key,
        });
        Ok(())
    }

    /// The row carries the counters of the change that set the password. Later changes of the
    /// account advance only the counters of the account.
    fn admit_opaque_record(
        &mut self,
        key: &StoredKey,
        value: &PersistentRecordValue,
    ) -> Result<(), RuntimeError> {
        let record = value.body().try_into().map_err(|_| invalid_encoding())?;
        OpaqueRecord::from_bytes(record).map_err(|_| invalid_encoding())?;
        let account_id =
            AccountId::parse_wire_bytes(key.as_bytes()).map_err(|_| invalid_encoding())?;
        let account = self.accounts.get(&account_id).ok_or_else(stale_state)?;
        let set_at = (value.generation(), value.revision());
        let account_at = (account.session_generation.get(), account.revision.get());
        let names_account = matches!(
            value.references(),
            [reference] if reference.table() == TableId::Account && reference.key() == key
        );
        if !names_account
            || value.generation() == 0
            || set_at > account_at
            || value.expires_at().is_some()
            || !self.account_service.opaque_accounts.insert(account_id)
        {
            return Err(stale_state());
        }
        Ok(())
    }

    /// The signed list of an account's devices. Clients check the signature.
    fn admit_roster(&mut self, key: &StoredKey, signed: &[u8]) -> Result<(), RuntimeError> {
        let account_id =
            AccountId::parse_wire_bytes(key.as_bytes()).map_err(|_| invalid_encoding())?;
        let account = self.accounts.get(&account_id).ok_or_else(stale_state)?;
        if account.roster_number == 0 || signed.is_empty() {
            return Err(stale_state());
        }
        self.account_service.accounts_with_roster.insert(account_id);
        Ok(())
    }

    fn admit_account(
        &mut self,
        key: StoredKey,
        value: &PersistentRecordValue,
    ) -> Result<(), RuntimeError> {
        let account = AccountRecordBody::decode(value.body())?;
        if KeyDeriver::account_key(account.account_id)? != key
            || account.session_generation.get() != value.generation()
            || account.revision.get() != value.revision()
        {
            return Err(stale_state());
        }
        self.account_keys.insert(key, account.account_id);
        let scan = &mut self.account_service;
        if !account.devices.as_slice().is_empty() {
            scan.accounts_with_devices.insert(account.account_id);
        }
        if !scan.live_accounts.insert(account.account_id)
            || self.accounts.insert(account.account_id, account).is_some()
        {
            return Err(stale_state());
        }
        Ok(())
    }

    fn admit_channel(
        &mut self,
        key: StoredKey,
        value: &PersistentRecordValue,
    ) -> Result<(), RuntimeError> {
        let channel = ChannelRecordBody::decode(value.body())?;
        if KeyDeriver::channel_key(channel.channel_id)? != key
            || channel.revision.get() != value.revision()
        {
            return Err(stale_state());
        }
        self.channel_keys.insert(key, channel.channel_id);
        if self.channels.insert(channel.channel_id, channel).is_some() {
            return Err(stale_state());
        }
        Ok(())
    }

    fn admit_session(
        &mut self,
        key: StoredKey,
        value: &PersistentRecordValue,
    ) -> Result<(), RuntimeError> {
        let keyed_session_id = session_id_from_key(&key)?;
        let session = SessionRecordBody::decode(value.body())?;
        if session.session_id != keyed_session_id
            || KeyDeriver::session_key(session.session_id)? != key
            || value.generation() != 0
            || session.revision.get() != value.revision()
            || value.expires_at().is_some()
        {
            return Err(stale_state());
        }
        self.validate_session_references(&session, value)?;
        if self.sessions.insert(session.session_id, session).is_some() {
            return Err(stale_state());
        }
        Ok(())
    }

    fn validate_session_references(
        &self,
        session: &DurableSession,
        value: &PersistentRecordValue,
    ) -> Result<(), RuntimeError> {
        let mut references = value.references().iter();
        if let Some(account_id) = session.account_id {
            let reference = references.next().ok_or_else(stale_state)?;
            if reference.table() != TableId::Account
                || self.account_keys.get(reference.key()) != Some(&account_id)
            {
                return Err(stale_state());
            }
        }
        for channel_id in &session.joined_channels {
            let reference = references.next().ok_or_else(stale_state)?;
            if reference.table() != TableId::Channel
                || self.channel_keys.get(reference.key()) != Some(channel_id)
            {
                return Err(stale_state());
            }
        }
        if references.next().is_some() {
            return Err(stale_state());
        }
        Ok(())
    }

    /// Every reservation row must name an account that reserves that
    /// nickname, and every reserved nickname must have exactly one row.
    fn bind_nicknames(&mut self, keys: &KeyDeriver) -> Result<(), RuntimeError> {
        let mut seen: BTreeMap<AccountId, BTreeSet<String>> = BTreeMap::new();
        for (row_key, value) in &self.nickname_rows {
            let spelling = std::str::from_utf8(value.body()).map_err(|_| invalid_encoding())?;
            let nickname = Nickname::parse(spelling).map_err(|_| invalid_encoding())?;
            let canonical = nickname.canonical().to_owned();
            let nickname_value = agenc_relay_domain::NicknameValue::parse(nickname.presentation())
                .map_err(|_| invalid_encoding())?;
            if keys.nickname_key(&nickname_value)? != *row_key {
                return Err(stale_state());
            }
            let [reference] = value.references() else {
                return Err(stale_state());
            };
            let account_id = *self
                .account_keys
                .get(reference.key())
                .filter(|_| reference.table() == TableId::Account)
                .ok_or_else(stale_state)?;
            let account = self.accounts.get(&account_id).ok_or_else(stale_state)?;
            if !account
                .reserved_nicknames
                .iter()
                .any(|reserved| reserved.canonical() == canonical)
                || !seen
                    .entry(account_id)
                    .or_default()
                    .insert(canonical.clone())
            {
                return Err(stale_state());
            }
            self.index
                .record_nickname(account_id, canonical, row_key.clone());
        }
        for account in self.accounts.values() {
            let rows = seen.get(&account.account_id).map_or(0, BTreeSet::len);
            if rows != account.reserved_nicknames.len() {
                return Err(stale_state());
            }
        }
        Ok(())
    }

    /// Every name row must reference a live channel of that name, and every
    /// live channel must own exactly one name row.
    fn bind_channel_names(&mut self, keys: &KeyDeriver) -> Result<(), RuntimeError> {
        let mut named = BTreeSet::new();
        for (row_key, value) in &self.channel_name_rows {
            let binding = ChannelNameRecordBody::decode(value.body())?;
            if keys.channel_name_key(&binding.name)? != *row_key {
                return Err(stale_state());
            }
            let [reference] = value.references() else {
                return Err(stale_state());
            };
            let channel_id = *self
                .channel_keys
                .get(reference.key())
                .filter(|_| reference.table() == TableId::Channel)
                .ok_or_else(stale_state)?;
            let channel = self.channels.get(&channel_id).ok_or_else(stale_state)?;
            if binding.channel_id != channel_id
                || channel.name != binding.name
                || !named.insert(channel_id)
            {
                return Err(stale_state());
            }
            self.index.record_channel_name(channel_id, row_key.clone());
        }
        if named.len() != self.channels.len() {
            return Err(stale_state());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
