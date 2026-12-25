//! Linking another device to an account (section 5).
//!
//! The new device makes a [`LinkSecret`] and shows it as a code. The person types the code into a
//! device that the account already has. Everything else goes through the relay, which never learns
//! the secret: with it, the old device recognises the keys of the new one, and the new device the
//! account that it receives.
//!
//! | New device | Relay | Old device |
//! | --- | --- | --- |
//! | [`LinkSecret::generate`], [`LinkSecret::request_mac`] | `link_open` | |
//! | shows [`LinkSecret::code`] | `link_get` | [`LinkSecret::parse`], [`LinkSecret::check_request`] |
//! | | `put_roster` | signs a roster, [`LinkSecret::approve`] |
//! | [`LinkSecret::accept`] | `link_get` | |

use std::error::Error;
use std::fmt;

use agenc_relay_crypto::{
    CryptoError, OsEntropy, PublicKey, SEALED_OVERHEAD_BYTES, SIGNING_SEED_BYTES, SealingKey,
    SealingPublicKey, SigningKey, open, seal,
};
use agenc_relay_types::NetworkId;
use hmac::{Hmac, KeyInit as _, Mac as _};
use sha2::{Digest as _, Sha256};
use tls_codec::{TlsDeserialize, TlsSerialize, TlsSize};
use zeroize::Zeroizing;

use crate::encoding::{Bytes, Encoded, EncodingError, Version, opaque};
use crate::hash::{first_half, hash};
use crate::identity::{Principal, Roster, RosterDevice, RosterError, identifier, leaf_hash};
use crate::limits::MAX_ROSTER_BYTES;

/// Length of the public leaf key of a device.
pub const LEAF_KEY_BYTES: usize = 1_312;
/// Length of the sealed private root key.
pub const SEALED_ROOT_BYTES: usize = SIGNING_SEED_BYTES + SEALED_OVERHEAD_BYTES;

/// What the private root key is sealed for.
const SEAL_CONTEXT: &[u8] = b"ARC-MLS/1 link root key";
/// Crockford's base32 digits: no I, L, O and U.
const DIGITS: &str = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// A message authentication code that only the two devices of a link can make.
pub type LinkMac = [u8; 32];

identifier!(
    /// Names a link at the relay. It is derived from the secret and does not reveal it.
    LinkId,
    16
);

/// The keys of a new device.
#[derive(Clone, Debug, Eq, PartialEq, TlsDeserialize, TlsSerialize, TlsSize)]
pub struct LinkRequest {
    version: Version<2>,
    /// The network.
    #[tls_codec(with = "opaque")]
    pub network: NetworkId,
    /// The public login key.
    #[tls_codec(with = "opaque")]
    pub login_key: PublicKey,
    /// The public leaf key.
    pub leaf_key: Box<[u8; LEAF_KEY_BYTES]>,
    /// The key to which the root key gets sealed, only for this link.
    #[tls_codec(with = "opaque")]
    pub seal_key: SealingPublicKey,
}

impl Encoded for LinkRequest {
    const MAX_BYTES: usize = 4_546;
}

impl LinkRequest {
    /// Asks an old device to add a device with these keys.
    #[must_use]
    pub fn new(
        network: NetworkId,
        login_key: PublicKey,
        leaf_key: Box<[u8; LEAF_KEY_BYTES]>,
        seal_key: SealingPublicKey,
    ) -> Self {
        Self {
            version: Version,
            network,
            login_key,
            leaf_key,
            seal_key,
        }
    }

    /// The entry that the new device gets in the roster. `added_at` is in Unix seconds.
    #[must_use]
    pub fn roster_device(&self, name: String, added_at: u64) -> RosterDevice {
        RosterDevice::new(self.leaf_key.as_slice(), &self.login_key, name, added_at)
    }

    fn is_listed(&self, roster: &Roster) -> bool {
        let leaf_hash = leaf_hash(self.leaf_key.as_slice());
        let login_hash = self.login_key.fingerprint();
        roster
            .devices()
            .iter()
            .any(|device| device.leaf_hash == leaf_hash && device.login_hash == login_hash)
    }
}

/// What the old device vouches for, and the root key for the new one.
#[derive(Clone, Debug, Eq, PartialEq, TlsDeserialize, TlsSerialize, TlsSize)]
pub struct LinkApproval {
    /// The account that the new device joins, and its root key.
    pub principal: Principal,
    /// The hash of the roster that lists the new device.
    pub roster_hash: [u8; 32],
    /// The private root key, sealed for the new device.
    pub sealed_root: Box<[u8; SEALED_ROOT_BYTES]>,
}

impl Encoded for LinkApproval {
    const MAX_BYTES: usize = 1_280;
}

/// What the old device sends along with the new roster. The relay completes it to an
/// [`ApprovedLink`].
#[derive(Clone, Debug, Eq, PartialEq, TlsDeserialize, TlsSerialize, TlsSize)]
pub struct LinkApproved {
    /// The link.
    pub link: LinkId,
    /// The private root key, sealed for the new device.
    pub sealed_root: Box<[u8; SEALED_ROOT_BYTES]>,
    /// Authenticates the approval.
    pub approval_mac: LinkMac,
}

/// What the new device receives.
#[derive(Clone, Debug, Eq, PartialEq, TlsDeserialize, TlsSerialize, TlsSize)]
pub struct ApprovedLink {
    /// The approval.
    pub approval: LinkApproval,
    /// Authenticates the approval.
    pub approval_mac: LinkMac,
    /// The roster that lists the new device.
    #[tls_codec(with = "Bytes::<1, MAX_ROSTER_BYTES>")]
    pub roster: Vec<u8>,
}

impl ApprovedLink {
    /// What the relay keeps for the new device when it has installed `roster`.
    #[must_use]
    pub fn new(roster: &Roster, approved: LinkApproved) -> Self {
        Self {
            approval: LinkApproval::new(roster, approved.sealed_root),
            approval_mac: approved.approval_mac,
            roster: roster.as_bytes().to_vec(),
        }
    }
}

impl LinkApproval {
    fn new(roster: &Roster, sealed_root: Box<[u8; SEALED_ROOT_BYTES]>) -> Self {
        Self {
            principal: roster.principal(),
            roster_hash: roster.hash(),
            sealed_root,
        }
    }
}

/// The secret that a person carries from the new device to an old one. It cannot be formatted.
///
/// ```compile_fail
/// fn require_debug<T: core::fmt::Debug>() {}
/// require_debug::<agenc_relay_conversations::link::LinkSecret>();
/// ```
pub struct LinkSecret(Zeroizing<[u8; 16]>);

impl LinkSecret {
    /// Chooses a secret.
    pub fn generate() -> Result<Self, CryptoError> {
        let mut secret = Self(Zeroizing::new([0; 16]));
        OsEntropy::fill(secret.0.as_mut_slice())?;
        Ok(secret)
    }

    /// The code to show: 28 characters in groups of four.
    ///
    /// It stands for the secret, one byte of checksum and four bits that are zero.
    #[must_use]
    pub fn code(&self) -> Zeroizing<String> {
        let secret = Zeroizing::new(u128::from_be_bytes(*self.0));
        // 25 digits hold all of the secret but its last three bits.
        let end = Zeroizing::new((*secret << 12 | u128::from(self.checksum()) << 4) & 0x7FFF);
        let start = (0..25).rev().map(|digit| *secret >> (3 + 5 * digit));
        let digits = start.chain((0..3).rev().map(|digit| *end >> (5 * digit)));
        let mut code = Zeroizing::new(String::with_capacity(34));
        for (index, digit) in digits.enumerate() {
            if index > 0 && index % 4 == 0 {
                code.push('-');
            }
            let [.., digit] = digit.to_be_bytes();
            code.extend(DIGITS.chars().nth(usize::from(digit & 31)));
        }
        code
    }

    /// Reads a code that a person typed. Case, spaces and dashes do not matter, and the letters O,
    /// I and L count as the digits that they look like.
    pub fn parse(code: &str) -> Result<Self, InvalidLinkCode> {
        let mut start = Zeroizing::new(0_u128);
        let mut end = Zeroizing::new(0_u128);
        let mut count = 0_usize;
        for character in code.chars() {
            let character = match character.to_ascii_uppercase() {
                '-' | '\u{2010}'..='\u{2015}' | '\u{2212}' => continue,
                space if space.is_whitespace() => continue,
                'O' => '0',
                'I' | 'L' => '1',
                other => other,
            };
            let digit = (0_u8..)
                .zip(DIGITS.chars())
                .find_map(|(value, digit)| (digit == character).then_some(value))
                .ok_or(InvalidLinkCode)?;
            let part = if count < 25 { &mut start } else { &mut end };
            **part = **part << 5 | u128::from(digit);
            count += 1;
        }
        let secret = Self(Zeroizing::new((*start << 3 | *end >> 12).to_be_bytes()));
        let expected = u128::from(secret.checksum()) << 4;
        if count != 28 || *end & 0xFFF != expected {
            return Err(InvalidLinkCode);
        }
        Ok(secret)
    }

    fn checksum(&self) -> u8 {
        let [first, ..]: [u8; 32] = Sha256::digest(self.0.as_slice()).into();
        first
    }

    /// The name of the link at the relay.
    #[must_use]
    pub fn id(&self) -> LinkId {
        LinkId::from_bytes(first_half(&hash("link id", &[self.0.as_slice()])))
    }

    /// Authenticates the request of the new device.
    pub fn request_mac(&self, request: &LinkRequest) -> Result<LinkMac, LinkError> {
        self.mac(REQUEST, request)
    }

    /// Checks, on the old device, that the request comes from the device that shows the code.
    pub fn check_request(
        &self,
        network: NetworkId,
        request: &LinkRequest,
        request_mac: &LinkMac,
    ) -> Result<(), LinkError> {
        self.check_mac(REQUEST, request, request_mac)?;
        if request.network != network {
            return Err(LinkError::Network);
        }
        Ok(())
    }

    /// Hands the account over to the new device. `roster` is the new roster, which lists it.
    pub fn approve(
        &self,
        request: &LinkRequest,
        root: &SigningKey,
        roster: &Roster,
    ) -> Result<LinkApproved, LinkError> {
        if !request.is_listed(roster) {
            return Err(LinkError::NotListed);
        }
        if root.public_key().fingerprint() != roster.principal().root {
            return Err(LinkError::RootKey);
        }
        let (sealed, _) = seal(
            &request.seal_key,
            SEAL_CONTEXT,
            root.expose_seed().as_slice(),
        )?;
        let sealed_root = Box::<[u8; SEALED_ROOT_BYTES]>::try_from(sealed.into_boxed_slice())
            .map_err(|_| CryptoError::InvalidEncoding)?;
        let approval = LinkApproval::new(roster, sealed_root);
        Ok(LinkApproved {
            link: self.id(),
            approval_mac: self.mac(APPROVAL, &approval)?,
            sealed_root: approval.sealed_root,
        })
    }

    /// Takes the account over on the new device, which made `request` and has the private half of
    /// its sealing key. Returns the private root key and the roster.
    pub fn accept(
        &self,
        request: &LinkRequest,
        seal_key: &SealingKey,
        link: &ApprovedLink,
    ) -> Result<(SigningKey, Roster), LinkError> {
        self.check_mac(APPROVAL, &link.approval, &link.approval_mac)?;
        let roster = Roster::open(&link.roster, request.network).map_err(LinkError::Roster)?;
        let approval = &link.approval;
        if approval.roster_hash != roster.hash() || approval.principal != roster.principal() {
            return Err(LinkError::Mac);
        }
        if !request.is_listed(&roster) {
            return Err(LinkError::NotListed);
        }
        let (seed, _) = open(seal_key, SEAL_CONTEXT, approval.sealed_root.as_slice())
            .map_err(|_| LinkError::RootKey)?;
        let seed = seed.as_slice().try_into().map_err(|_| LinkError::RootKey)?;
        let root = SigningKey::from_seed(seed);
        if root.public_key().fingerprint() != approval.principal.root {
            return Err(LinkError::RootKey);
        }
        Ok((root, roster))
    }

    fn mac(&self, label: &str, message: &impl Encoded) -> Result<LinkMac, LinkError> {
        Ok(self
            .start_mac(label, message)?
            .finalize()
            .into_bytes()
            .into())
    }

    fn check_mac(
        &self,
        label: &str,
        message: &impl Encoded,
        mac: &LinkMac,
    ) -> Result<(), LinkError> {
        self.start_mac(label, message)?
            .verify_slice(mac)
            .map_err(|_| LinkError::Mac)
    }

    fn start_mac(&self, label: &str, message: &impl Encoded) -> Result<Hmac<Sha256>, LinkError> {
        let key = Zeroizing::new(hash(label, &[self.0.as_slice()]));
        let mac = Hmac::new_from_slice(key.as_slice()).map_err(|_| CryptoError::InvalidEncoding)?;
        let message = message.encode().map_err(LinkError::Encoding)?;
        Ok(mac.chain_update(message))
    }
}

const REQUEST: &str = "link request";
const APPROVAL: &str = "link approval";

/// The text is not a link code, or a character is wrong.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct InvalidLinkCode;

impl fmt::Display for InvalidLinkCode {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("this is not a valid link code")
    }
}

impl Error for InvalidLinkCode {}

/// Why a device cannot be linked.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LinkError {
    /// The message is not from the other device of this link, or somebody changed it.
    Mac,
    /// The new device belongs to another network.
    Network,
    /// The roster is wrong.
    Roster(RosterError),
    /// The roster does not list the keys of the new device.
    NotListed,
    /// The private root key cannot be opened, or it is not that of the account.
    RootKey,
    /// A message cannot be encoded.
    Encoding(EncodingError),
    /// A cryptographic operation failed on this device.
    Crypto(CryptoError),
}

impl fmt::Display for LinkError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Mac => "the message is not from the other device of this link",
            Self::Network => "the new device belongs to another network",
            Self::Roster(error) => return error.fmt(formatter),
            Self::NotListed => "the roster does not list the new device",
            Self::RootKey => "the root key is not that of the account",
            Self::Encoding(error) => return error.fmt(formatter),
            Self::Crypto(error) => return error.fmt(formatter),
        })
    }
}

impl Error for LinkError {}

impl From<CryptoError> for LinkError {
    fn from(error: CryptoError) -> Self {
        Self::Crypto(error)
    }
}
