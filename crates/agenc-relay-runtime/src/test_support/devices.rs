//! Accounts with devices, for tests that log in with a device's key.
#![forbid(unsafe_code)]

use agenc_relay_conversations::Encoded as _;
use agenc_relay_conversations::identity::{Roster, RosterDevice};
use agenc_relay_conversations::login::{DeviceLogin, DeviceLoginChallenge, DeviceLoginStart};
use agenc_relay_crypto::SigningKey;
use agenc_relay_testkit::chats::Phone;
use agenc_relay_types::{AccountId, DeviceId, NetworkId};

use super::TestResult;

/// Somebody with the root key of an account.
pub(crate) struct AccountOwner {
    network: NetworkId,
    root: SigningKey,
}

impl AccountOwner {
    pub(crate) fn new(network: NetworkId, seed: u8) -> Self {
        Self {
            network,
            root: SigningKey::from_seed(&[seed; 64]),
        }
    }

    /// The fingerprint of the root key.
    pub(crate) fn root(&self) -> [u8; 32] {
        self.root.public_key().fingerprint()
    }

    /// Signs a list of the account's devices.
    pub(crate) fn roster(
        &self,
        account: AccountId,
        number: u64,
        devices: &[&TestDevice],
    ) -> TestResult<Roster> {
        let devices = devices.iter().map(|device| device.entry()).collect();
        let roster = Roster::sign(&self.root, self.network, account, number, 1, devices);
        Ok(roster?)
    }
}

/// A device that can log in.
pub(crate) trait LoginDevice {
    fn id(&self) -> DeviceId;

    fn login_key(&self) -> &SigningKey;

    /// The first message of a login to the account of `roster`.
    fn start_login(&self, roster: &Roster) -> DeviceLoginStart {
        DeviceLoginStart::new(roster.network(), roster.principal().account, self.id())
    }

    /// The second message. `binding` names the TLS connection.
    fn finish_login(
        &self,
        start: &DeviceLoginStart,
        challenge: &DeviceLoginChallenge,
        binding: &[u8; 32],
        roster: &Roster,
    ) -> TestResult<Vec<u8>> {
        let login = DeviceLogin {
            start,
            challenge,
            channel_binding: binding,
        };
        Ok(login.finish(self.login_key(), roster)?.encode()?)
    }
}

impl LoginDevice for Phone {
    fn id(&self) -> DeviceId {
        self.device().id()
    }

    fn login_key(&self) -> &SigningKey {
        Phone::login_key(self)
    }
}

impl LoginDevice for TestDevice {
    fn id(&self) -> DeviceId {
        self.entry().id()
    }

    fn login_key(&self) -> &SigningKey {
        &self.login_key
    }
}

/// A device with its login key, which takes part in no conversation.
pub(crate) struct TestDevice {
    /// Stands for the key that the device uses in conversations.
    leaf_key: [u8; 1],
    login_key: SigningKey,
}

impl TestDevice {
    pub(crate) fn new(seed: u8) -> Self {
        Self {
            leaf_key: [seed],
            login_key: SigningKey::from_seed(&[seed; 64]),
        }
    }

    fn entry(&self) -> RosterDevice {
        let name = String::from("a device");
        RosterDevice::new(&self.leaf_key, &self.login_key.public_key(), name, 1)
    }
}
