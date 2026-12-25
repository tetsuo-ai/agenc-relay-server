//! The keys under which conversations and key packages are stored.

use agenc_relay_conversations::Encoded;
use agenc_relay_conversations::identity::{ConversationId, DeviceId};
use agenc_relay_storage::{StoredKey, TableId};
use agenc_relay_types::{AccountId, AccountRandomId};

use crate::RuntimeError;

/// Names a device: its account and its ID.
pub(crate) type DeviceKey = (AccountId, DeviceId);

/// Length of the ID of a conversation, and of an account ID with a device ID.
const ID_BYTES: usize = 32;

/// The rows of one conversation that are read when somebody needs them.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
#[repr(u8)]
pub(crate) enum DataKind {
    /// An entry of the log, by its number.
    Entry = 0,
    /// A group, by the number of the commit that made it.
    Group = 1,
    /// A Welcome, by the number of its commit.
    Welcome = 2,
}

/// The rows that are read completely at the start.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum StateKey {
    /// The log of a conversation.
    Log(ConversationId),
    /// The devices in its group.
    Members(ConversationId),
    /// The list of the one-time key packages of a device.
    Packages(DeviceKey),
}

impl StateKey {
    pub(crate) const TABLE: TableId = TableId::ConversationState;

    const LOG: u8 = 0;
    const MEMBERS: u8 = 1;
    const PACKAGES: u8 = 2;

    pub(crate) fn stored(self) -> Result<StoredKey, RuntimeError> {
        let (id, kind) = match self {
            Self::Log(id) => (*id.as_bytes(), Self::LOG),
            Self::Members(id) => (*id.as_bytes(), Self::MEMBERS),
            Self::Packages(device) => (device_bytes(device), Self::PACKAGES),
        };
        key(&[&id, &[kind]])
    }

    /// Reads the key of a stored row.
    pub(crate) fn parse(key: &StoredKey) -> Option<Self> {
        let (id, kind) = key.as_bytes().split_first_chunk()?;
        match *kind {
            [Self::LOG] => Some(Self::Log(ConversationId::from_bytes(*id))),
            [Self::MEMBERS] => Some(Self::Members(ConversationId::from_bytes(*id))),
            [Self::PACKAGES] => Some(Self::Packages(device_key(id)?)),
            _ => None,
        }
    }
}

/// The key of the row that says what a conversation is.
pub(crate) fn conversation_key(id: ConversationId) -> Result<StoredKey, RuntimeError> {
    key(&[id.as_bytes()])
}

/// The key of one of the larger rows of a conversation.
pub(crate) fn data_key(
    id: ConversationId,
    kind: DataKind,
    sequence: u64,
) -> Result<StoredKey, RuntimeError> {
    key(&[id.as_bytes(), &[kind as u8], &sequence.to_be_bytes()])
}

/// The keys before and behind all larger rows of a conversation.
pub(crate) fn data_range(id: ConversationId) -> Result<(StoredKey, StoredKey), RuntimeError> {
    Ok((
        data_key(id, DataKind::Entry, 0)?,
        key(&[id.as_bytes(), &[u8::MAX]])?,
    ))
}

/// The key of the last-resort key package of a device.
pub(crate) fn last_resort_key(device: DeviceKey) -> Result<StoredKey, RuntimeError> {
    key(&[&device_bytes(device)])
}

/// The key of a one-time key package.
pub(crate) fn one_time_key(device: DeviceKey, hash: &[u8; 16]) -> Result<StoredKey, RuntimeError> {
    key(&[&device_bytes(device), hash])
}

/// Reads the account and the device at the front of a key.
pub(crate) fn parse_device(key: &StoredKey) -> Option<DeviceKey> {
    device_key(key.as_bytes().try_into().ok()?)
}

/// Encodes a row.
pub(crate) fn encoded(row: &impl Encoded) -> Result<Vec<u8>, RuntimeError> {
    row.encode().map_err(|_| RuntimeError::InvalidValue)
}

fn device_bytes((account, device): DeviceKey) -> [u8; ID_BYTES] {
    let mut bytes = [0; ID_BYTES];
    let (front, back) = bytes.split_at_mut(ID_BYTES / 2);
    front.copy_from_slice(account.random().as_bytes());
    back.copy_from_slice(device.as_bytes());
    bytes
}

fn device_key(bytes: &[u8; ID_BYTES]) -> Option<DeviceKey> {
    let (account, device) = bytes.split_first_chunk::<16>()?;
    let account = AccountRandomId::from_bytes(*account);
    Some((
        account.to_account_id(),
        DeviceId::from_bytes(device.try_into().ok()?),
    ))
}

fn key(parts: &[&[u8]]) -> Result<StoredKey, RuntimeError> {
    Ok(StoredKey::new(parts.concat())?)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn device() -> DeviceKey {
        let account = AccountRandomId::from_bytes([1; 16]);
        (account.to_account_id(), DeviceId::from_bytes([2; 16]))
    }

    #[test]
    fn rows_have_these_keys() -> Result<(), RuntimeError> {
        let id = ConversationId::from_bytes([7; 32]);
        let of_device = [[1; 16], [2; 16]].concat();
        let state = [
            (StateKey::Log(id), [&[7; 32][..], &[0]].concat()),
            (StateKey::Members(id), [&[7; 32][..], &[1]].concat()),
            (
                StateKey::Packages(device()),
                [&of_device[..], &[2]].concat(),
            ),
        ];
        for (key, bytes) in state {
            let stored = key.stored()?;
            assert_eq!(stored.as_bytes(), bytes);
            assert_eq!(StateKey::parse(&stored), Some(key));
        }
        for wrong in [vec![7; 32], [&[7; 32][..], &[3]].concat(), vec![0; 34]] {
            assert_eq!(StateKey::parse(&StoredKey::new(wrong)?), None);
        }
        let number = [0, 0, 0, 0, 0, 0, 1, 2];
        for (kind, byte) in [
            (DataKind::Entry, 0),
            (DataKind::Group, 1),
            (DataKind::Welcome, 2),
        ] {
            let key = data_key(id, kind, 0x0102)?;
            assert_eq!(key.as_bytes(), [&[7; 32][..], &[byte], &number].concat());
            let (start, end) = data_range(id)?;
            assert!(start <= data_key(id, kind, 0)? && data_key(id, kind, u64::MAX)? < end);
        }
        assert_eq!(conversation_key(id)?.as_bytes(), [7; 32]);
        assert_eq!(last_resort_key(device())?.as_bytes(), of_device);
        assert_eq!(parse_device(&last_resort_key(device())?), Some(device()));
        assert_eq!(parse_device(&StoredKey::new(vec![1; 33])?), None);
        let package = one_time_key(device(), &[9; 16])?;
        assert_eq!(package.as_bytes(), [&of_device[..], &[9; 16]].concat());
        Ok(())
    }
}
