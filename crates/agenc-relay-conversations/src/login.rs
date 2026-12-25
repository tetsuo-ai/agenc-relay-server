//! Login of a device (section 4).
//!
//! The device signs, with its login key, what it asked for, what the relay sent and the TLS
//! connection that carried both. A signature is therefore of no use on another connection.

use agenc_relay_crypto::{
    CryptoError, PublicKey, Signature, SignatureDomain, SigningKey, sign, verify,
};
use agenc_relay_types::{AccountId, NetworkId, RecoveryEpoch, ServerId};
use tls_codec::{Serialize as _, TlsDeserialize, TlsSerialize, TlsSize};

use crate::encoding::{Bytes, Encoded, Version, opaque};
use crate::identity::{DeviceId, Fingerprint, Roster};
use crate::limits::MAX_ROSTER_BYTES;

/// The label with which both ends export the channel binding from the TLS connection. The context
/// is empty.
pub const CHANNEL_BINDING_LABEL: &str = "EXPORTER-ARC-device-login";

/// The 32 bytes that the TLS exporter returns for one connection.
pub type ChannelBinding = [u8; 32];

/// Says which device wants to log in.
#[derive(Clone, Debug, Eq, PartialEq, TlsDeserialize, TlsSerialize, TlsSize)]
pub struct DeviceLoginStart {
    version: Version<2>,
    /// The network.
    #[tls_codec(with = "opaque")]
    pub network: NetworkId,
    /// The account of the device.
    #[tls_codec(with = "opaque")]
    pub account: AccountId,
    /// The device.
    #[tls_codec(with = "opaque")]
    pub device: DeviceId,
}

impl Encoded for DeviceLoginStart {
    const MAX_BYTES: usize = 66;
}

impl DeviceLoginStart {
    /// The first message of a device.
    #[must_use]
    pub const fn new(network: NetworkId, account: AccountId, device: DeviceId) -> Self {
        Self {
            version: Version,
            network,
            account,
            device,
        }
    }
}

/// What the device has to sign.
#[derive(Clone, Debug, Eq, PartialEq, TlsDeserialize, TlsSerialize, TlsSize)]
pub struct DeviceLoginChallenge {
    /// The relay that holds the connection.
    #[tls_codec(with = "opaque")]
    pub server: ServerId,
    /// The recovery epoch of the coordinator. A new one tells the client that the coordinator was
    /// restored from a backup.
    #[tls_codec(with = "opaque")]
    pub recovery_epoch: RecoveryEpoch,
    /// The clock of the server in Unix milliseconds. Clients use it for rosters and key packages.
    pub time: u64,
    /// Random bytes that the coordinator accepts once.
    pub challenge: [u8; 32],
}

impl Encoded for DeviceLoginChallenge {
    const MAX_BYTES: usize = 72;
}

/// The proof of the device.
#[derive(Clone, Debug, Eq, PartialEq, TlsDeserialize, TlsSerialize, TlsSize)]
pub struct DeviceLoginFinish {
    #[tls_codec(with = "opaque")]
    login_key: PublicKey,
    #[tls_codec(with = "opaque")]
    signature: Signature,
    /// The newest roster of the account that the device knows.
    #[tls_codec(with = "Bytes::<1, MAX_ROSTER_BYTES>")]
    pub roster: Vec<u8>,
}

impl Encoded for DeviceLoginFinish {
    const MAX_BYTES: usize = 5_359 + MAX_ROSTER_BYTES;
}

/// The content of the signature.
#[derive(TlsSerialize, TlsSize)]
struct DeviceLoginContent<'a> {
    start: &'a DeviceLoginStart,
    challenge: &'a DeviceLoginChallenge,
    channel_binding: ChannelBinding,
}

/// One login. Each side fills in what it sent and received, and the channel binding of its own end
/// of the connection.
#[derive(Clone, Copy, Debug)]
pub struct DeviceLogin<'a> {
    /// The first message of the device.
    pub start: &'a DeviceLoginStart,
    /// The answer of the relay.
    pub challenge: &'a DeviceLoginChallenge,
    /// The channel binding.
    pub channel_binding: &'a ChannelBinding,
}

impl DeviceLogin<'_> {
    /// The last message of the device.
    ///
    /// The relay installs `roster` if it is newer than its own, and does not ask from which one it
    /// was made. A device therefore sends one that the relay has installed or handed out before. It
    /// sends a new one only as the first or the only device of the account (section 5). Otherwise
    /// the login could undo what another device has changed.
    pub fn finish(
        &self,
        login_key: &SigningKey,
        roster: &Roster,
    ) -> Result<DeviceLoginFinish, CryptoError> {
        Ok(DeviceLoginFinish {
            login_key: login_key.public_key(),
            signature: sign(login_key, SignatureDomain::DeviceLogin, &self.content()?)?,
            roster: roster.as_bytes().to_vec(),
        })
    }

    /// Checks the signature in the last message of a device and returns the fingerprint of the login
    /// key that made it. `network` is the relay's own network.
    ///
    /// Anybody can make a key and sign with it. The device is logged in only if the roster of the
    /// account lists this fingerprint for it.
    pub fn signer(
        &self,
        finish: &DeviceLoginFinish,
        network: NetworkId,
    ) -> Result<Fingerprint, CryptoError> {
        if self.start.network != network {
            return Err(CryptoError::AuthenticationFailed);
        }
        verify(
            &finish.login_key,
            SignatureDomain::DeviceLogin,
            &self.content()?,
            &finish.signature,
        )?;
        Ok(finish.login_key.fingerprint())
    }

    fn content(&self) -> Result<Vec<u8>, CryptoError> {
        DeviceLoginContent {
            start: self.start,
            challenge: self.challenge,
            channel_binding: *self.channel_binding,
        }
        .tls_serialize_detached()
        .map_err(|_| CryptoError::InvalidEncoding)
    }
}
