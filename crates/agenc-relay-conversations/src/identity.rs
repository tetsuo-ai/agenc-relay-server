//! Accounts, devices and rosters (section 3).
//!
//! A [`Principal`] is an account together with the root key that speaks for it, and a [`Device`] is
//! a member of a group that belongs to a principal. The root key signs two things. The
//! [`Credential`] of a device proves that the device was accepted into the account. The [`Roster`]
//! is the list of the devices that the account has now, and [certifies](Roster::certifies) them.

use std::cmp::Ordering;
use std::error::Error;
use std::fmt;

use agenc_relay_crypto::{
    CryptoError, OsEntropy, PUBLIC_KEY_BYTES, PublicKey, SIGNATURE_BYTES, Signature,
    SignatureDomain, SigningKey, sign, verify,
};
pub use agenc_relay_types::DeviceId;
use agenc_relay_types::{AccountId, NetworkId};
use sha2::{Digest as _, Sha512};
use tls_codec::{Serialize as _, TlsDeserialize, TlsSerialize, TlsSize};

use crate::encoding::{Encoded, EncodingError, List, Text, Version, ascending, opaque};
use crate::hash::{first_half, hash, label_length};
use crate::limits::{
    MAX_ACCOUNT_DEVICES, MAX_DEVICE_NAME_BYTES, MAX_ROSTER_BYTES, ROSTER_LEAD_MILLIS,
};

/// The fingerprint of a composite public key, as [`PublicKey::fingerprint`] returns it.
pub type Fingerprint = [u8; 32];

macro_rules! identifier {
    ($(#[$documentation:meta])* $name:ident, $bytes:literal) => {
        $(#[$documentation])*
        #[derive(
            Clone, Copy, Eq, Hash, Ord, PartialEq, PartialOrd, TlsDeserialize, TlsSerialize, TlsSize,
        )]
        pub struct $name([u8; $bytes]);

        impl $name {
            /// Takes the complete identifier.
            #[must_use]
            pub const fn from_bytes(bytes: [u8; $bytes]) -> Self {
                Self(bytes)
            }

            /// The complete identifier.
            #[must_use]
            pub const fn as_bytes(&self) -> &[u8; $bytes] {
                &self.0
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str(concat!(stringify!($name), "([redacted])"))
            }
        }
    };
}

pub(crate) use identifier;

identifier!(
    /// Names a conversation. It is also the ID of the MLS group.
    ConversationId,
    32
);

impl ConversationId {
    /// Chooses the ID of a new conversation.
    pub fn generate() -> Result<Self, CryptoError> {
        let mut bytes = [0; 32];
        OsEntropy::fill(&mut bytes)?;
        Ok(Self(bytes))
    }
}

/// The [`hash`](Roster::hash) of an encoded roster that has been checked before.
#[must_use]
pub fn roster_hash(encoded: &[u8]) -> [u8; 32] {
    hash("roster", &[encoded])
}

/// The hash by which a roster names the leaf key of a device.
#[must_use]
pub fn leaf_hash(leaf_key: &[u8]) -> [u8; 32] {
    hash("leaf key", &[leaf_key])
}

/// An account together with the root key that speaks for it. Principals are ordered like their
/// encodings.
#[derive(
    Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, TlsDeserialize, TlsSerialize, TlsSize,
)]
pub struct Principal {
    /// The account.
    #[tls_codec(with = "opaque")]
    pub account: AccountId,
    /// The fingerprint of the account's root key.
    pub root: Fingerprint,
}

impl Principal {
    pub(crate) fn to_bytes(self) -> [u8; 48] {
        let mut bytes = [0; 48];
        let (account, root) = bytes.split_at_mut(16);
        account.copy_from_slice(self.account.random().as_bytes());
        root.copy_from_slice(&self.root);
        bytes
    }
}

/// A device as its leaf in a group presents it.
#[derive(
    Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, TlsDeserialize, TlsSerialize, TlsSize,
)]
pub struct Device {
    /// The person to whom the device belongs.
    pub principal: Principal,
    /// The hash of the device's leaf key.
    pub leaf_hash: [u8; 32],
}

impl Device {
    /// The device of `principal` with this leaf key.
    #[must_use]
    pub fn new(principal: Principal, leaf_key: &[u8]) -> Self {
        Self {
            principal,
            leaf_hash: leaf_hash(leaf_key),
        }
    }

    /// Names the device within its account.
    #[must_use]
    pub fn id(&self) -> DeviceId {
        DeviceId::from_bytes(first_half(&self.leaf_hash))
    }
}

/// What a device shows in every group: the root key of its account has signed its leaf key.
///
/// Its encoding is the identity in the MLS credential of the device. It proves that the device was
/// accepted into the account once. Whether the device still belongs to it is for the newest
/// [`Roster`] to say.
#[derive(Clone, Debug, Eq, PartialEq, TlsDeserialize, TlsSerialize, TlsSize)]
pub struct Credential {
    #[tls_codec(with = "opaque")]
    account: AccountId,
    #[tls_codec(with = "opaque")]
    root_key: PublicKey,
    #[tls_codec(with = "opaque")]
    signature: Signature,
}

impl Encoded for Credential {
    const MAX_BYTES: usize = 16 + PUBLIC_KEY_BYTES + SIGNATURE_BYTES;
}

impl Credential {
    /// Accepts the device with this leaf key into the account.
    pub fn sign(
        root: &SigningKey,
        network: NetworkId,
        account: AccountId,
        leaf_key: &[u8],
    ) -> Result<Self, CryptoError> {
        let root_key = root.public_key();
        let principal = Principal {
            account,
            root: root_key.fingerprint(),
        };
        let content = credential_content(network, &Device::new(principal, leaf_key));
        Ok(Self {
            account,
            root_key,
            signature: sign(root, SignatureDomain::DeviceCredential, &content)?,
        })
    }

    /// The device that shows this credential for its leaf key. Only [`verify`](Self::verify) tells
    /// whether that is true.
    #[must_use]
    pub fn device(&self, leaf_key: &[u8]) -> Device {
        let principal = Principal {
            account: self.account,
            root: self.root_key.fingerprint(),
        };
        Device::new(principal, leaf_key)
    }

    /// Checks that the root key has signed this leaf key for this network. Returns the device.
    pub fn verify(&self, network: NetworkId, leaf_key: &[u8]) -> Result<Device, CryptoError> {
        let device = self.device(leaf_key);
        verify(
            &self.root_key,
            SignatureDomain::DeviceCredential,
            &credential_content(network, &device),
            &self.signature,
        )?;
        Ok(device)
    }
}

/// What the root key signs for a device.
fn credential_content(network: NetworkId, device: &Device) -> Vec<u8> {
    [
        network.as_bytes().as_slice(),
        &device.principal.to_bytes(),
        &device.leaf_hash,
    ]
    .concat()
}

/// A device as the roster of its account lists it.
#[derive(Clone, Debug, Eq, PartialEq, TlsDeserialize, TlsSerialize, TlsSize)]
pub struct RosterDevice {
    /// The hash of the device's leaf key.
    pub leaf_hash: [u8; 32],
    /// The fingerprint of the device's login key.
    pub login_hash: Fingerprint,
    /// A name that the person chose. Everybody who may read the roster sees it.
    #[tls_codec(with = "Text::<0, MAX_DEVICE_NAME_BYTES>")]
    pub name: String,
    /// When the device was added, in Unix seconds.
    pub added_at: u64,
}

impl RosterDevice {
    /// The entry for a device with these keys.
    #[must_use]
    pub fn new(leaf_key: &[u8], login_key: &PublicKey, name: String, added_at: u64) -> Self {
        Self {
            leaf_hash: leaf_hash(leaf_key),
            login_hash: login_key.fingerprint(),
            name,
            added_at,
        }
    }

    /// Names the device within its account.
    #[must_use]
    pub fn id(&self) -> DeviceId {
        DeviceId::from_bytes(first_half(&self.leaf_hash))
    }
}

#[derive(TlsDeserialize, TlsSerialize, TlsSize)]
struct RosterBody {
    version: Version<2>,
    #[tls_codec(with = "opaque")]
    network: NetworkId,
    #[tls_codec(with = "opaque")]
    account: AccountId,
    #[tls_codec(with = "opaque")]
    root_key: PublicKey,
    number: u64,
    issued_at: u64,
    #[tls_codec(with = "List::<0, MAX_ACCOUNT_DEVICES>")]
    devices: Vec<RosterDevice>,
}

#[derive(TlsDeserialize, TlsSerialize, TlsSize)]
struct SignedRoster {
    body: RosterBody,
    #[tls_codec(with = "opaque")]
    signature: Signature,
}

impl Encoded for SignedRoster {
    const MAX_BYTES: usize = MAX_ROSTER_BYTES;
}

/// The list of an account's devices, signed by the root key of the account.
///
/// A value of this type is always well formed and correctly signed. Whether it may take the place of
/// the one that is known is for [`Roster::compare_at_relay`] and [`Roster::compare_at_client`].
#[derive(Clone, Eq, PartialEq)]
pub struct Roster {
    encoding: Vec<u8>,
    network: NetworkId,
    principal: Principal,
    number: u64,
    issued_at: u64,
    devices: Vec<RosterDevice>,
}

impl Roster {
    /// Signs a new roster with the root key. The devices may be given in any order.
    ///
    /// `issued_at` is in Unix seconds. [`next_number`] says which number the roster gets.
    pub fn sign(
        root: &SigningKey,
        network: NetworkId,
        account: AccountId,
        number: u64,
        issued_at: u64,
        mut devices: Vec<RosterDevice>,
    ) -> Result<Self, RosterError> {
        devices.sort_unstable_by_key(|device| device.leaf_hash);
        let body = RosterBody {
            version: Version,
            network,
            account,
            root_key: root.public_key(),
            number,
            issued_at,
            devices,
        };
        check_devices(&body.devices)?;
        let content = signed_content(&body)?;
        let signature = sign(root, SignatureDomain::AccountRoster, &content)
            .map_err(|_| RosterError::Signature)?;
        let signed = SignedRoster { body, signature };
        Ok(Self::new(signed.encode()?, signed.body))
    }

    /// Reads a roster and checks everything that it says about itself: its form, that it belongs
    /// to this network, and that the root key it contains has signed it.
    pub fn open(bytes: &[u8], network: NetworkId) -> Result<Self, RosterError> {
        let SignedRoster { body, signature } = SignedRoster::decode(bytes)?;
        if body.network != network {
            return Err(RosterError::Network);
        }
        check_devices(&body.devices)?;
        let content = signed_content(&body)?;
        verify(
            &body.root_key,
            SignatureDomain::AccountRoster,
            &content,
            &signature,
        )
        .map_err(|_| RosterError::Signature)?;
        Ok(Self::new(bytes.to_vec(), body))
    }

    fn new(encoding: Vec<u8>, body: RosterBody) -> Self {
        Self {
            encoding,
            network: body.network,
            principal: Principal {
                account: body.account,
                root: body.root_key.fingerprint(),
            },
            number: body.number,
            issued_at: body.issued_at,
            devices: body.devices,
        }
    }

    /// The signed bytes, as they are sent and stored.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.encoding
    }

    /// The hash that identifies this roster.
    #[must_use]
    pub fn hash(&self) -> [u8; 32] {
        roster_hash(&self.encoding)
    }

    /// The network to which the roster belongs.
    #[must_use]
    pub const fn network(&self) -> NetworkId {
        self.network
    }

    /// The account, and the root key that signed the roster.
    #[must_use]
    pub const fn principal(&self) -> Principal {
        self.principal
    }

    /// Of two rosters of an account, the one with the higher number is newer.
    #[must_use]
    pub const fn number(&self) -> u64 {
        self.number
    }

    /// When the roster was signed, in Unix seconds.
    #[must_use]
    pub const fn issued_at(&self) -> u64 {
        self.issued_at
    }

    /// The devices of the account, sorted by leaf hash.
    #[must_use]
    pub fn devices(&self) -> &[RosterDevice] {
        &self.devices
    }

    /// The device with this ID.
    #[must_use]
    pub fn device(&self, id: DeviceId) -> Option<&RosterDevice> {
        self.devices.iter().find(|device| device.id() == id)
    }

    /// Whether the roster lists the device and speaks for the principal that it claims.
    #[must_use]
    pub fn certifies(&self, device: &Device) -> bool {
        self.principal == device.principal
            && self
                .devices
                .iter()
                .any(|listed| listed.leaf_hash == device.leaf_hash)
    }

    /// What to remember of this roster in order to judge the next one.
    #[must_use]
    pub fn known(&self) -> KnownRoster {
        KnownRoster {
            root: self.principal.root,
            number: self.number,
            hash: Some(self.hash()),
        }
    }

    /// Decides whether a relay installs this roster. `known` is what it remembers of the account.
    ///
    /// `replaces` is the number of the roster from which this one was made, as
    /// [`PutRoster`](crate::service::PutRoster) has it. It is 0 for a roster that is only
    /// delivered, as in a device login. `now` is the relay's time in Unix milliseconds.
    pub fn compare_at_relay(
        &self,
        known: &KnownRoster,
        replaces: u64,
        now: u64,
    ) -> Result<Delivery, RosterError> {
        if self.principal.root != known.root {
            return Err(RosterError::Root);
        }
        // Somebody repeats a request that was carried out.
        if known.hash == Some(self.hash()) {
            return Ok(Delivery::Same);
        }
        let is_held = known.hash.is_some() && replaces == known.number;
        if replaces != 0 && !is_held {
            return Err(RosterError::Overtaken);
        }
        let highest = next_number(now.saturating_add(ROSTER_LEAD_MILLIS), known.number);
        match self.number.cmp(&known.number) {
            Ordering::Greater if self.number > highest => Err(RosterError::Ahead),
            Ordering::Greater => Ok(Delivery::Newer),
            Ordering::Equal => Err(RosterError::Different),
            Ordering::Less => Err(RosterError::Older),
        }
    }

    /// Decides whether a client takes this roster from the relay. `known` is what it remembers of
    /// the account.
    ///
    /// Another root key is no reason to refuse the roster. It is a change of identity, which the
    /// client shows (section 10.6).
    pub fn compare_at_client(&self, known: &KnownRoster) -> Result<Delivery, RosterError> {
        match (self.number.cmp(&known.number), known.hash) {
            (Ordering::Greater, _) | (Ordering::Equal, None) => Ok(Delivery::Newer),
            (Ordering::Equal, Some(hash)) if hash == self.hash() => Ok(Delivery::Same),
            (Ordering::Equal, Some(_)) => Err(RosterError::Different),
            (Ordering::Less, _) => Err(RosterError::Older),
        }
    }
}

impl fmt::Debug for Roster {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Roster")
            .field("number", &self.number)
            .field("devices", &self.devices.len())
            .finish_non_exhaustive()
    }
}

/// The number of a new roster. `now` is the server's time in Unix milliseconds, and `known` the
/// highest number of any roster of the account.
#[must_use]
pub fn next_number(now: u64, known: u64) -> u64 {
    now.max(known.saturating_add(1))
}

/// What a relay or a client remembers of the newest roster of an account.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct KnownRoster {
    /// The fingerprint of the account's root key.
    pub root: Fingerprint,
    /// The highest number that any roster of the account had, also one that no longer counts, or 0.
    pub number: u64,
    /// The hash of the roster with this number. `None` if there is no roster now: the account has
    /// not signed one yet, the root key has changed, or the relay said that it has none.
    pub hash: Option<[u8; 32]>,
}

/// How a delivered roster relates to the newest known one.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Delivery {
    /// It takes the place of the known one.
    Newer,
    /// It is the known one.
    Same,
}

/// Why a roster is refused.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RosterError {
    /// The bytes are not a roster, or it is too long.
    Encoding(EncodingError),
    /// The roster belongs to another network.
    Network,
    /// The devices are out of order, or two of them have the same ID.
    Devices,
    /// The signature is wrong.
    Signature,
    /// Another root key speaks for the account.
    Root,
    /// The relay does not hold the roster from which this one was made. Another device of the
    /// account was faster.
    Overtaken,
    /// A newer roster is known.
    Older,
    /// Another roster with the same number is known.
    Different,
    /// The number is far ahead of the relay's clock. If the relay took it, nobody could sign a
    /// newer roster for a long time.
    Ahead,
}

impl fmt::Display for RosterError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Encoding(error) => return error.fmt(formatter),
            Self::Network => "the roster belongs to another network",
            Self::Devices => "the devices of the roster are not sorted or not unique",
            Self::Signature => "the signature of the roster is wrong",
            Self::Root => "another root key speaks for the account",
            Self::Overtaken => "the roster was not made from the one that is installed",
            Self::Older => "a newer roster is known",
            Self::Different => "another roster with this number is known",
            Self::Ahead => "the number of the roster is far ahead of the relay's clock",
        })
    }
}

impl Error for RosterError {}

impl From<EncodingError> for RosterError {
    fn from(error: EncodingError) -> Self {
        Self::Encoding(error)
    }
}

/// The devices are sorted by leaf hash. Their IDs, which are the first halves of the hashes, have
/// to differ too, or an ID would not name one device.
fn check_devices(devices: &[RosterDevice]) -> Result<(), RosterError> {
    if ascending(devices, RosterDevice::id) {
        Ok(())
    } else {
        Err(RosterError::Devices)
    }
}

fn signed_content(body: &RosterBody) -> Result<Vec<u8>, EncodingError> {
    Ok(body.tls_serialize_detached()?)
}

/// The number that two people compare to verify each other, for example by voice.
///
/// Both get the same number, whoever asks for it. It changes with the root key of either.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SafetyNumber([u64; 12]);

impl SafetyNumber {
    /// The safety number of two people.
    #[must_use]
    pub fn between(network: NetworkId, one: Principal, other: Principal) -> Self {
        const LABEL: &str = "safety number";
        let digest = Sha512::new()
            .chain_update([label_length(LABEL)])
            .chain_update("ARC-MLS/1 ")
            .chain_update(LABEL)
            .chain_update(network.as_bytes())
            .chain_update(one.min(other).to_bytes())
            .chain_update(one.max(other).to_bytes())
            .finalize();
        let (chunks, _) = digest.as_slice().as_chunks();
        let mut groups = [0; 12];
        for (group, &[a, b, c, d, e]) in groups.iter_mut().zip(chunks) {
            *group = u64::from_be_bytes([0, 0, 0, a, b, c, d, e]) % 100_000;
        }
        Self(groups)
    }
}

/// Twelve groups of five digits with spaces between them.
impl fmt::Display for SafetyNumber {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (index, group) in self.0.iter().enumerate() {
            let space = if index == 0 { "" } else { " " };
            write!(formatter, "{space}{group:05}")?;
        }
        Ok(())
    }
}
