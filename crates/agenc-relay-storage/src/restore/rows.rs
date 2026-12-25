//! What a restore keeps of each row of a backup.

use agenc_relay_domain::PersistencePolicy;
use agenc_relay_types::{Generation, Revision};

use crate::{
    AccountRecordBody, ChannelRecordBody, LIVE_RECORD_KIND, PersistentRecordValue, StorageError,
    StoredKey, TableId, validate_record_plaintext,
};

/// Returns what a restored database holds for one row of a backup, or `None` for a row that is
/// left out.
///
/// The restored server has no connections, sessions or unfinished work, so the rows of all of
/// these are left out, and with them temporary channels. An account and a channel get the next
/// revision, and the account also the next session generation, so that nothing issued before the
/// restore stays valid. A channel comes back without members and invitations. Every other row
/// stays as it is.
///
/// The row of a channel name does not say whether its channel is kept: whoever writes the rows
/// leaves out the names of the channels that are left out.
pub fn restored_record(
    table: TableId,
    key: &StoredKey,
    plaintext: &[u8],
) -> Result<Option<Vec<u8>>, StorageError> {
    let restored = match table {
        TableId::Account => Some(restored_account(plaintext)?),
        TableId::Channel => restored_channel(key, plaintext)?,
        TableId::LoginIndex
        | TableId::OpaqueRecord
        | TableId::NicknameReservation
        | TableId::SpentInvite
        | TableId::ChannelName
        | TableId::History
        | TableId::Audit
        | TableId::AuditCheckpoint
        | TableId::LoginIndexKeyState
        | TableId::StorageOperation
        | TableId::Roster
        | TableId::Conversation
        | TableId::KeyPackage => Some(plaintext.to_vec()),
        TableId::KeyCheck
        | TableId::Session
        | TableId::FederationPeer
        | TableId::FederationOrigin
        | TableId::RequestResult
        | TableId::StateMeta
        | TableId::IntegrityManifest
        | TableId::IntegrityCheckpoint
        | TableId::EdgeOutbox
        | TableId::EdgeProjection
        | TableId::StorageConstruction
        | TableId::ConversationState
        | TableId::ConversationData
        | TableId::OneTimeKeyPackage => None,
    };
    if let Some(plaintext) = &restored {
        validate_record_plaintext(table, key, 1, plaintext)?;
    }
    Ok(restored)
}

fn restored_account(plaintext: &[u8]) -> Result<Vec<u8>, StorageError> {
    let value = PersistentRecordValue::decode(TableId::Account, plaintext)?;
    let revision = successor(value.revision())?;
    let generation = successor(value.generation())?;
    let mut account = AccountRecordBody::decode(value.body())?;
    account.revision = Revision::new(revision).map_err(|_| StorageError::Overflow)?;
    account.session_generation = Generation::new(generation).map_err(|_| StorageError::Overflow)?;
    PersistentRecordValue::new(
        TableId::Account,
        LIVE_RECORD_KIND,
        revision,
        generation,
        value.expires_at(),
        value.references().to_vec(),
        AccountRecordBody::encode(&account)?,
    )?
    .encode()
}

fn restored_channel(key: &StoredKey, plaintext: &[u8]) -> Result<Option<Vec<u8>>, StorageError> {
    let value = PersistentRecordValue::decode(TableId::Channel, plaintext)?;
    let mut channel = ChannelRecordBody::decode(value.body())?;
    if channel.channel_id.as_bytes() != key.as_bytes() || channel.revision.get() != value.revision()
    {
        return Err(StorageError::StaleState);
    }
    if channel.persistence == PersistencePolicy::Ephemeral {
        return Ok(None);
    }
    let revision = successor(value.revision())?;
    channel.revision = Revision::new(revision).map_err(|_| StorageError::Overflow)?;
    channel.memberships.clear();
    channel.invites.clear();
    let references = value
        .references()
        .iter()
        .filter(|reference| reference.table() != TableId::Session)
        .cloned()
        .collect();
    PersistentRecordValue::new(
        TableId::Channel,
        LIVE_RECORD_KIND,
        revision,
        value.generation(),
        value.expires_at(),
        references,
        ChannelRecordBody::encode(&channel)?,
    )?
    .encode()
    .map(Some)
}

fn successor(value: u64) -> Result<u64, StorageError> {
    value.checked_add(1).ok_or(StorageError::Overflow)
}
