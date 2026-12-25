//! Whose leaf it is: the credential of a device, as mls-rs asks for it (section 3.2).

use agenc_relay_conversations::Encoded as _;
use agenc_relay_conversations::identity::{Credential, Device};
use agenc_relay_types::NetworkId;
use mls_rs::identity::{CredentialType, SigningIdentity};
use mls_rs::time::MlsTime;
use mls_rs::{ExtensionList, IdentityProvider};
use mls_rs_core::identity::MemberValidationContext;

use crate::rules::Violation;

/// The device of a leaf whose credential was checked when the leaf came into the group.
pub(crate) fn device_of(leaf: &SigningIdentity) -> Result<Device, Violation> {
    Ok(credential_of(leaf)?.device(&leaf.signature_key))
}

fn credential_of(leaf: &SigningIdentity) -> Result<Credential, Violation> {
    let credential = leaf.credential.as_basic().ok_or(Violation::Form)?;
    Credential::decode(credential.identifier()).map_err(|_| Violation::Form)
}

/// Checks the credentials of one network.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Credentials {
    pub(crate) network: NetworkId,
}

impl IdentityProvider for Credentials {
    type Error = Violation;

    /// The root key that the credential names has signed the leaf key.
    fn validate_member(
        &self,
        leaf: &SigningIdentity,
        _: Option<MlsTime>,
        _: MemberValidationContext<'_>,
    ) -> Result<(), Violation> {
        credential_of(leaf)?
            .verify(self.network, &leaf.signature_key)
            .map_err(|_| Violation::Credential)?;
        Ok(())
    }

    /// Nobody proposes anything from the outside.
    fn validate_external_sender(
        &self,
        _: &SigningIdentity,
        _: Option<MlsTime>,
        _: Option<&ExtensionList>,
    ) -> Result<(), Violation> {
        Err(Violation::Form)
    }

    /// A device is its leaf key: a group has at most one leaf with it.
    fn identity(&self, leaf: &SigningIdentity, _: &ExtensionList) -> Result<Vec<u8>, Violation> {
        Ok(leaf.signature_key.to_vec())
    }

    /// A leaf may only be replaced by a leaf of the same device.
    fn valid_successor(
        &self,
        old: &SigningIdentity,
        new: &SigningIdentity,
        _: &ExtensionList,
    ) -> Result<bool, Violation> {
        Ok(old.signature_key == new.signature_key)
    }

    fn supported_types(&self) -> Vec<CredentialType> {
        vec![CredentialType::BASIC]
    }
}
