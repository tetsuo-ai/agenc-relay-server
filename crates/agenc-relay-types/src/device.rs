//! The devices of an account, as a relay knows them.
//!
//! A relay keeps two fingerprints per device and never a key. The keys
//! themselves arrive with the messages that they authenticate.

use std::fmt;

use crate::{DeviceId, ValidationError};

/// The number of devices that one account may have.
pub const MAX_DEVICES_PER_ACCOUNT: usize = 16;

/// One device of an account, known by the fingerprints of its two public keys.
///
/// A device never changes its keys: new keys make a new device.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct AccountDevice {
    /// Fingerprint of the key that signs for the device in encrypted groups.
    pub leaf_hash: [u8; 32],
    /// Fingerprint of the key with which the device logs in.
    pub login_hash: [u8; 32],
}

impl AccountDevice {
    /// The identity of the device, taken from its leaf key.
    #[must_use]
    pub fn id(&self) -> DeviceId {
        let mut id = [0; 16];
        for (target, source) in id.iter_mut().zip(self.leaf_hash) {
            *target = source;
        }
        DeviceId::from_bytes(id)
    }
}

impl fmt::Debug for AccountDevice {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("AccountDevice([redacted])")
    }
}

/// The devices of one account.
///
/// There are at most 16 of them. They are sorted by `leaf_hash`, and no two
/// have the same identity.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct DeviceList(Vec<AccountDevice>);

impl DeviceList {
    /// Accepts a list that has the size and the order described above.
    pub fn new(devices: Vec<AccountDevice>) -> Result<Self, ValidationError> {
        if devices.len() > MAX_DEVICES_PER_ACCOUNT {
            return Err(ValidationError::TooLong);
        }
        // The identity is the front of `leaf_hash`. Identities that ascend
        // strictly are therefore distinct and sorted by `leaf_hash` as well.
        if devices.is_sorted_by(|first, second| first.id() < second.id()) {
            Ok(Self(devices))
        } else {
            Err(ValidationError::NonCanonical)
        }
    }

    /// The devices in their order.
    #[must_use]
    pub fn as_slice(&self) -> &[AccountDevice] {
        &self.0
    }

    /// The device with this identity.
    #[must_use]
    pub fn get(&self, id: DeviceId) -> Option<&AccountDevice> {
        self.0.iter().find(|device| device.id() == id)
    }
}
