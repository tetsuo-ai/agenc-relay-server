//! Somebody whose client keeps to no rule but those of MLS itself.

use std::time::Duration;

use agenc_relay_conversations::Encoded as _;
use agenc_relay_conversations::identity::{Device, RosterDevice};
use agenc_relay_conversations::policy::ConversationPolicy;
use agenc_relay_interop::provider::{Failure, Receiver, SUITE, Sender, Suite};
use agenc_relay_testkit::chats::Person;
use chacha20poly1305::aead::{Aead as _, KeyInit as _, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use mls_rs::client_builder::{
    BaseConfig, PaddingMode, WithCryptoProvider, WithIdentityProvider, WithMlsRules,
};
use mls_rs::crypto::{
    HpkeCiphertext, HpkePsk, HpkePublicKey, HpkeSecretKey, SignaturePublicKey, SignatureSecretKey,
};
use mls_rs::extension::built_in::RequiredCapabilitiesExt;
use mls_rs::extension::{ExtensionType, MlsExtension as _};
use mls_rs::group::{GroupContext, Roster};
use mls_rs::identity::basic::BasicCredential;
use mls_rs::identity::{CredentialType, SigningIdentity};
use mls_rs::mls_rules::{
    CommitDirection, CommitOptions, CommitSource, EncryptionOptions, ProposalBundle,
};
use mls_rs::psk::{ExternalPskId, PreSharedKey};
use mls_rs::time::MlsTime;
use mls_rs::{
    CipherSuite, CipherSuiteProvider, Client, CryptoProvider, Extension, ExtensionList,
    IdentityProvider, MlsMessage, MlsRules, ProtocolVersion,
};
use mls_rs_core::identity::MemberValidationContext;
use zeroize::Zeroizing;

use crate::town::TestResult;

/// The extension of the group context that holds the policy.
pub(crate) const POLICY: ExtensionType = ExtensionType::new(0xF1C1);

/// The name of a key that the cheater shares with others.
pub(crate) const SHARED_KEY: &[u8] = b"shared";

/// What is wrong with everything that a cheater makes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Trick {
    /// Nothing. The test does something wrong with it.
    Nothing,
    /// Its leaves say that it understands one more extension.
    MoreCapabilities,
    /// Its leaves have a credential that nobody can read.
    UnreadableCredential,
    /// The root key has signed another leaf key than the one that it has.
    ForeignCredential,
    /// Its key packages are valid for a second too long.
    LongLifetime,
    /// Its commits and proposals are encrypted, and as long as messages.
    EncryptedCommits,
    /// Its messages are padded with this byte.
    Padding(u8),
}

pub(crate) type Config =
    WithMlsRules<NoRules, WithIdentityProvider<Anybody, WithCryptoProvider<Sloppy, BaseConfig>>>;

pub(crate) struct Cheater {
    pub(crate) client: Client<Config>,
    /// Its private leaf key.
    pub(crate) secret: SignatureSecretKey,
    pub(crate) device: Device,
}

impl Cheater {
    /// A device of this person.
    pub(crate) fn new(person: &Person, trick: Trick) -> TestResult<Self> {
        let (secret, public) = Suite.signature_key_generate()?;
        let device = Device::new(person.principal(), &public);
        let identity = match trick {
            Trick::UnreadableCredential => {
                let credential = BasicCredential::new(b"somebody".to_vec());
                SigningIdentity::new(credential.into_credential(), public)
            }
            Trick::ForeignCredential => {
                let (_, other) = Suite.signature_key_generate()?;
                SigningIdentity::new(identity(person, &other)?.credential, public)
            }
            _ => identity(person, &public)?,
        };
        let encrypts = trick == Trick::EncryptedCommits;
        let padding = match trick {
            Trick::Padding(byte) => Some(byte),
            _ => None,
        };
        let strange = (trick == Trick::MoreCapabilities).then_some(ExtensionType::new(0xF1C2));
        let more = u64::from(trick == Trick::LongLifetime);
        let shared = PreSharedKey::from(vec![7; 32]);
        let client = Client::builder()
            .crypto_provider(Sloppy { padding })
            .identity_provider(Anybody)
            .mls_rules(NoRules { encrypts })
            .protocol_version(ProtocolVersion::MLS_10)
            .extension_types([POLICY].into_iter().chain(strange))
            .key_package_lifetime(Duration::from_secs(84 * 24 * 60 * 60 + more))
            .psk(ExternalPskId::new(SHARED_KEY.to_vec()), shared)
            .signing_identity(identity, secret.clone(), SUITE)
            .build();
        Ok(Self {
            client,
            secret,
            device,
        })
    }

    /// A key package that is valid from now on, with these extensions.
    pub(crate) fn package(&self, extensions: ExtensionList, now: u64) -> TestResult<MlsMessage> {
        let none = ExtensionList::new();
        let now = MlsTime::from(now / 1_000);
        let package = self
            .client
            .generate_key_package_message(extensions, none, Some(now));
        Ok(package?)
    }

    /// How a roster lists the device. It never logs in.
    pub(crate) fn entry(&self) -> RosterDevice {
        RosterDevice {
            leaf_hash: self.device.leaf_hash,
            login_hash: self.device.principal.root,
            name: "cheater".to_owned(),
            added_at: 0,
        }
    }
}

/// What a leaf of this person says for a leaf key.
pub(crate) fn identity(person: &Person, key: &SignaturePublicKey) -> TestResult<SigningIdentity> {
    let credential = BasicCredential::new(person.credential(key).encode()?);
    Ok(SigningIdentity::new(
        credential.into_credential(),
        key.clone(),
    ))
}

/// The extensions of a group context as they have to be.
pub(crate) fn extensions(policy: &ConversationPolicy) -> TestResult<ExtensionList> {
    let required = RequiredCapabilitiesExt::new(vec![POLICY], vec![], vec![CredentialType::BASIC]);
    let policy = Extension::new(POLICY, policy.encode()?);
    Ok(vec![required.into_extension()?, policy].into())
}

/// Takes everybody.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Anybody;

impl IdentityProvider for Anybody {
    type Error = Failure;

    fn validate_member(
        &self,
        _: &SigningIdentity,
        _: Option<MlsTime>,
        _: MemberValidationContext<'_>,
    ) -> Result<(), Failure> {
        Ok(())
    }

    fn validate_external_sender(
        &self,
        _: &SigningIdentity,
        _: Option<MlsTime>,
        _: Option<&ExtensionList>,
    ) -> Result<(), Failure> {
        Ok(())
    }

    fn identity(&self, leaf: &SigningIdentity, _: &ExtensionList) -> Result<Vec<u8>, Failure> {
        Ok(leaf.signature_key.to_vec())
    }

    fn valid_successor(
        &self,
        _: &SigningIdentity,
        _: &SigningIdentity,
        _: &ExtensionList,
    ) -> Result<bool, Failure> {
        Ok(true)
    }

    fn supported_types(&self) -> Vec<CredentialType> {
        vec![CredentialType::BASIC]
    }
}

/// Allows everything.
#[derive(Clone, Copy, Debug)]
pub(crate) struct NoRules {
    /// Whether commits and proposals are sent as private messages.
    pub(crate) encrypts: bool,
}

impl MlsRules for NoRules {
    type Error = Failure;

    fn filter_proposals(
        &self,
        _: CommitDirection,
        _: CommitSource,
        _: &Roster<'_>,
        _: &GroupContext,
        proposals: ProposalBundle,
    ) -> Result<ProposalBundle, Failure> {
        Ok(proposals)
    }

    fn commit_options(
        &self,
        _: &Roster<'_>,
        _: &GroupContext,
        _: &ProposalBundle,
    ) -> Result<CommitOptions, Failure> {
        Ok(CommitOptions::new()
            .with_ratchet_tree_extension(false)
            .with_allow_external_commit(true))
    }

    fn encryption_options(
        &self,
        _: &Roster<'_>,
        _: &GroupContext,
    ) -> Result<EncryptionOptions, Failure> {
        Ok(EncryptionOptions::new(self.encrypts, PaddingMode::None))
    }
}

/// The suite of the second client, except for the padding: it always pads what is no message.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Sloppy {
    /// Messages are padded with this byte, or not at all.
    padding: Option<u8>,
}

impl CryptoProvider for Sloppy {
    type CipherSuiteProvider = Self;

    fn supported_cipher_suites(&self) -> Vec<CipherSuite> {
        vec![SUITE]
    }

    fn cipher_suite_provider(&self, suite: CipherSuite) -> Option<Self> {
        (suite == SUITE).then_some(*self)
    }
}

/// Methods that do what those of the suite do.
macro_rules! as_the_suite {
    ($($name:ident($($argument:ident: $kind:ty),*) -> $output:ty;)*) => {
        $(fn $name(&self, $($argument: $kind),*) -> $output {
            Suite.$name($($argument),*)
        })*
    };
}

impl CipherSuiteProvider for Sloppy {
    type Error = Failure;
    type HpkeContextS = Sender;
    type HpkeContextR = Receiver;

    fn aead_seal(
        &self,
        key: &[u8],
        data: &[u8],
        aad: Option<&[u8]>,
        nonce: &[u8],
    ) -> Result<Vec<u8>, Failure> {
        let cipher = ChaCha20Poly1305::new(&Key::try_from(key).expect("a key"));
        let nonce = Nonce::try_from(nonce).expect("a nonce");
        let aad = aad.unwrap_or_default();
        let mut data = data.to_vec();
        // The additional data ends with the kind of the content and an empty list.
        let padding = match aad {
            [.., 1, 0] => self.padding,
            [.., 2 | 3, 0] => Some(0),
            _ => None,
        };
        if let Some(byte) = padding {
            data.resize((data.len() + 16).next_multiple_of(256) - 16, byte);
        }
        let sealed = cipher.encrypt(&nonce, Payload { msg: &data, aad });
        Ok(sealed.expect("a ciphertext"))
    }

    as_the_suite! {
        cipher_suite() -> CipherSuite;
        hash(data: &[u8]) -> Result<Vec<u8>, Failure>;
        mac(key: &[u8], data: &[u8]) -> Result<Vec<u8>, Failure>;
        aead_open(key: &[u8], sealed: &[u8], aad: Option<&[u8]>, nonce: &[u8])
            -> Result<Zeroizing<Vec<u8>>, Failure>;
        aead_key_size() -> usize;
        aead_nonce_size() -> usize;
        kdf_extract(salt: &[u8], ikm: &[u8]) -> Result<Zeroizing<Vec<u8>>, Failure>;
        kdf_expand(prk: &[u8], info: &[u8], len: usize) -> Result<Zeroizing<Vec<u8>>, Failure>;
        kdf_extract_size() -> usize;
        hpke_seal(key: &HpkePublicKey, info: &[u8], aad: Option<&[u8]>, data: &[u8])
            -> Result<HpkeCiphertext, Failure>;
        hpke_seal_psk(
            key: &HpkePublicKey, info: &[u8], aad: Option<&[u8]>, data: &[u8], psk: HpkePsk<'_>
        ) -> Result<HpkeCiphertext, Failure>;
        hpke_open(
            sealed: &HpkeCiphertext, secret: &HpkeSecretKey, public: &HpkePublicKey, info: &[u8],
            aad: Option<&[u8]>
        ) -> Result<Zeroizing<Vec<u8>>, Failure>;
        hpke_open_psk(
            sealed: &HpkeCiphertext, secret: &HpkeSecretKey, public: &HpkePublicKey, info: &[u8],
            aad: Option<&[u8]>, psk: HpkePsk<'_>
        ) -> Result<Zeroizing<Vec<u8>>, Failure>;
        hpke_setup_s(key: &HpkePublicKey, info: &[u8]) -> Result<(Vec<u8>, Sender), Failure>;
        hpke_setup_r(
            output: &[u8], secret: &HpkeSecretKey, public: &HpkePublicKey, info: &[u8]
        ) -> Result<Receiver, Failure>;
        kem_derive(ikm: &[u8]) -> Result<(HpkeSecretKey, HpkePublicKey), Failure>;
        kem_generate() -> Result<(HpkeSecretKey, HpkePublicKey), Failure>;
        kem_public_key_validate(key: &HpkePublicKey) -> Result<(), Failure>;
        random_bytes(out: &mut [u8]) -> Result<(), Failure>;
        signature_key_generate() -> Result<(SignatureSecretKey, SignaturePublicKey), Failure>;
        signature_key_derive_public(secret: &SignatureSecretKey)
            -> Result<SignaturePublicKey, Failure>;
        sign(secret: &SignatureSecretKey, data: &[u8]) -> Result<Vec<u8>, Failure>;
        verify(key: &SignaturePublicKey, signature: &[u8], data: &[u8]) -> Result<(), Failure>;
    }
}
