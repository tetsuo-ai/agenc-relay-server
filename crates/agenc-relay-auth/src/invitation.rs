//! Invitations to create an account.
//!
//! An invitation is valid once, for one network and a limited time. The coordinator that issues it
//! also checks it, so a secret key and HMAC-SHA-256 are enough.

use agenc_relay_crypto::InvitationKey;
use agenc_relay_types::{InviteId, NetworkId, UtcSecond};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use zeroize::Zeroizing;

use crate::AuthError;

const VERSION: u16 = 1;
const CONTENT_BYTES: usize = 66;
const MAX_LIFETIME_SECONDS: u64 = 30 * 24 * 60 * 60;
const FIRST_LINE: &str = "AGENC-CHAT-INVITATION/1";
const LINE_KEY: &str = "invitation=";

/// Length of an encoded invitation.
pub const ACCOUNT_CREATION_INVITE_BYTES: usize = CONTENT_BYTES + 32;

/// One invitation. Whoever holds its bytes can use it, so they are erased with it.
///
/// ```compile_fail
/// use agenc_relay_auth::AccountCreationInvite;
/// fn require_debug<T: core::fmt::Debug>() {}
/// require_debug::<AccountCreationInvite>();
/// ```
pub struct AccountCreationInvite {
    encoded: Zeroizing<[u8; ACCOUNT_CREATION_INVITE_BYTES]>,
    network_id: NetworkId,
    invite_id: InviteId,
    not_before: UtcSecond,
    expires_at: UtcSecond,
}

impl AccountCreationInvite {
    /// Issues an invitation that is valid for at most 30 days.
    pub fn issue(
        network_id: NetworkId,
        invite_id: InviteId,
        not_before: UtcSecond,
        expires_at: UtcSecond,
        key: &InvitationKey,
    ) -> Result<Self, AuthError> {
        let content = [
            VERSION.to_be_bytes().as_slice(),
            network_id.as_bytes(),
            invite_id.as_bytes(),
            &not_before.get().to_be_bytes(),
            &expires_at.get().to_be_bytes(),
        ]
        .concat();
        let code = key.authenticate(&content)?;
        let encoded = Zeroizing::new([content, code.to_vec()].concat());
        let invitation = Self::parse(encoded.as_slice())?;
        invitation.check_lifetime()?;
        Ok(invitation)
    }

    /// Reads an invitation. Only [`verify`](Self::verify) tells whether it is genuine.
    pub fn parse(encoded: &[u8]) -> Result<Self, AuthError> {
        fn take<const SIZE: usize>(input: &mut &[u8]) -> Result<[u8; SIZE], AuthError> {
            let (field, rest) = input
                .split_first_chunk()
                .ok_or(AuthError::InvalidEncoding)?;
            *input = rest;
            Ok(*field)
        }
        let encoded: [u8; ACCOUNT_CREATION_INVITE_BYTES] =
            encoded.try_into().map_err(|_| AuthError::InvalidEncoding)?;
        let encoded = Zeroizing::new(encoded);
        let input = &mut encoded.as_slice();
        if u16::from_be_bytes(take(input)?) != VERSION {
            return Err(AuthError::InvalidEncoding);
        }
        let network_id = NetworkId::from_bytes(take(input)?);
        let invite_id = InviteId::from_bytes(take(input)?);
        let not_before = UtcSecond::from_unix_seconds(u64::from_be_bytes(take(input)?));
        let expires_at = UtcSecond::from_unix_seconds(u64::from_be_bytes(take(input)?));
        Ok(Self {
            encoded,
            network_id,
            invite_id,
            not_before,
            expires_at,
        })
    }

    /// Checks network and validity. A client can do this before it sends the invitation.
    pub fn validate_scope(
        &self,
        expected_network: NetworkId,
        now: UtcSecond,
    ) -> Result<(), AuthError> {
        self.check_lifetime()?;
        if self.network_id != expected_network || now < self.not_before || now >= self.expires_at {
            return Err(AuthError::InvitationRejected);
        }
        Ok(())
    }

    /// Checks everything except that the invitation is unused, which only the database knows.
    pub fn verify(
        &self,
        key: &InvitationKey,
        expected_network: NetworkId,
        now: UtcSecond,
    ) -> Result<(), AuthError> {
        self.validate_scope(expected_network, now)?;
        let (content, code) = self
            .encoded
            .split_last_chunk()
            .ok_or(AuthError::InvalidEncoding)?;
        key.verify(content, code)
            .map_err(|_| AuthError::InvitationRejected)
    }

    fn check_lifetime(&self) -> Result<(), AuthError> {
        let lifetime = self.expires_at.get().checked_sub(self.not_before.get());
        if lifetime.is_some_and(|seconds| (1..=MAX_LIFETIME_SECONDS).contains(&seconds)) {
            Ok(())
        } else {
            Err(AuthError::InvitationRejected)
        }
    }

    /// The identity under which the coordinator remembers that the invitation was used.
    #[must_use]
    pub const fn invite_id(&self) -> InviteId {
        self.invite_id
    }

    /// The first second in which the invitation is valid.
    #[must_use]
    pub const fn not_before(&self) -> UtcSecond {
        self.not_before
    }

    /// The first second in which it no longer is.
    #[must_use]
    pub const fn expires_at(&self) -> UtcSecond {
        self.expires_at
    }

    /// The complete encoding, for the sealed account request.
    #[must_use]
    pub fn expose(&self) -> &[u8; ACCOUNT_CREATION_INVITE_BYTES] {
        &self.encoded
    }

    /// The text for the invited person. It holds all that a new user needs: the invitation and the
    /// descriptor of the relay.
    ///
    /// ```text
    /// AGENC-CHAT-INVITATION/1
    /// invitation=<131 characters>
    /// <the lines of the relay descriptor>
    /// ```
    #[must_use]
    pub fn to_text(&self, relay_descriptor: &str) -> Zeroizing<String> {
        let invitation = Zeroizing::new(URL_SAFE_NO_PAD.encode(self.encoded.as_slice()));
        Zeroizing::new(format!(
            "{FIRST_LINE}\n{LINE_KEY}{}\n{relay_descriptor}",
            *invitation
        ))
    }

    /// Reads such a text: the invitation, and the relay descriptor as it stands there.
    pub fn from_text(text: &str) -> Result<(Self, &str), AuthError> {
        let (first, rest) = text.split_once('\n').ok_or(AuthError::InvalidEncoding)?;
        let (second, relay_descriptor) = rest.split_once('\n').ok_or(AuthError::InvalidEncoding)?;
        let invitation = second
            .strip_prefix(LINE_KEY)
            .filter(|_| first == FIRST_LINE)
            .ok_or(AuthError::InvalidEncoding)?;
        let mut encoded = Zeroizing::new([0; ACCOUNT_CREATION_INVITE_BYTES]);
        match URL_SAFE_NO_PAD.decode_slice(invitation, encoded.as_mut_slice()) {
            Ok(ACCOUNT_CREATION_INVITE_BYTES) => {
                Ok((Self::parse(encoded.as_slice())?, relay_descriptor))
            }
            _ => Err(AuthError::InvalidEncoding),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NETWORK: NetworkId = NetworkId::from_bytes([37; 32]);
    const INVITE: InviteId = InviteId::from_bytes([93; 16]);

    fn issue(not_before: u64, expires_at: u64) -> Result<AccountCreationInvite, AuthError> {
        AccountCreationInvite::issue(
            NETWORK,
            INVITE,
            UtcSecond::from_unix_seconds(not_before),
            UtcSecond::from_unix_seconds(expires_at),
            &InvitationKey::from_bytes([94; 32]),
        )
    }

    #[test]
    fn an_invitation_is_valid_in_its_interval_on_its_network() -> Result<(), AuthError> {
        let key = InvitationKey::from_bytes([94; 32]);
        let invitation = issue(10, 20)?;
        for (now, valid) in [(9, false), (10, true), (19, true), (20, false)] {
            let now = UtcSecond::from_unix_seconds(now);
            assert_eq!(invitation.verify(&key, NETWORK, now).is_ok(), valid);
        }
        let now = UtcSecond::from_unix_seconds(10);
        let elsewhere = NetworkId::from_bytes([38; 32]);
        assert!(invitation.verify(&key, elsewhere, now).is_err());
        let other_key = InvitationKey::from_bytes([95; 32]);
        assert!(invitation.verify(&other_key, NETWORK, now).is_err());
        Ok(())
    }

    #[test]
    fn a_lifetime_is_between_one_second_and_thirty_days() {
        assert!(issue(1_000, 1_001).is_ok());
        assert!(issue(1_000, 1_000 + MAX_LIFETIME_SECONDS).is_ok());
        for expires_at in [999, 1_000, 1_001 + MAX_LIFETIME_SECONDS] {
            assert_eq!(
                issue(1_000, expires_at).err(),
                Some(AuthError::InvitationRejected)
            );
        }
    }

    #[test]
    fn every_byte_counts() -> Result<(), AuthError> {
        let key = InvitationKey::from_bytes([94; 32]);
        let now = UtcSecond::from_unix_seconds(15);
        let invitation = issue(10, 20)?;
        let genuine = invitation.expose();
        AccountCreationInvite::parse(genuine)?.verify(&key, NETWORK, now)?;
        for index in 0..genuine.len() {
            let mut changed = *genuine;
            if let Some(byte) = changed.get_mut(index) {
                *byte ^= 1;
            }
            let accepted = AccountCreationInvite::parse(&changed)
                .and_then(|invitation| invitation.verify(&key, NETWORK, now));
            assert!(accepted.is_err(), "{index}");
        }
        assert!(AccountCreationInvite::parse(&[]).is_err());
        assert!(AccountCreationInvite::parse(&[genuine.as_slice(), &[0]].concat()).is_err());
        Ok(())
    }

    #[test]
    fn the_text_for_the_invited_person_holds_the_relay_too() -> Result<(), AuthError> {
        let invitation = issue(10, 20)?;
        let text = invitation.to_text("AGENC-CHAT-CONNECT/1\nand so on\n");
        let (read, relay) = AccountCreationInvite::from_text(&text)?;
        assert_eq!(read.expose(), invitation.expose());
        assert_eq!(relay, "AGENC-CHAT-CONNECT/1\nand so on\n");

        let line = text.lines().nth(1).ok_or(AuthError::Internal)?;
        assert_eq!(line.len(), 11 + 131);
        for other in [
            "",
            "AGENC-CHAT-INVITATION/1",
            line,
            &format!("AGENC-CHAT-INVITATION/1\n{line}"),
            &format!("AGENC-CHAT-INVITATION/2\n{line}\n"),
            &format!("AGENC-CHAT-INVITATION/1\n{line}A\n"),
            &format!("AGENC-CHAT-INVITATION/1\n{line}=\n"),
            &format!("AGENC-CHAT-INVITATION/1\n {line}\n"),
        ] {
            assert!(AccountCreationInvite::from_text(other).is_err(), "{other}");
        }
        Ok(())
    }

    /// The bytes of an invitation, with the right code.
    fn encoded(version: u8, not_before: u64, expires_at: u64) -> Result<Vec<u8>, AuthError> {
        let mut encoded = vec![0, version];
        encoded.extend([37; 32]);
        encoded.extend([93; 16]);
        encoded.extend(not_before.to_be_bytes());
        encoded.extend(expires_at.to_be_bytes());
        let code = InvitationKey::from_bytes([94; 32]).authenticate(&encoded)?;
        encoded.extend(code);
        Ok(encoded)
    }

    #[test]
    fn the_encoding_is_fixed() -> Result<(), AuthError> {
        let invitation = issue(1_700_000_000, 1_700_000_100)?;
        let expected = encoded(1, 1_700_000_000, 1_700_000_100)?;
        assert_eq!(invitation.expose().as_slice(), expected);
        Ok(())
    }

    #[test]
    fn the_right_code_does_not_excuse_the_version_or_the_lifetime() -> Result<(), AuthError> {
        let key = InvitationKey::from_bytes([94; 32]);
        let now = UtcSecond::from_unix_seconds(15);
        let verify = |encoded: Vec<u8>| {
            AccountCreationInvite::parse(&encoded)
                .and_then(|invitation| invitation.verify(&key, NETWORK, now))
        };
        let end = 10 + MAX_LIFETIME_SECONDS;
        assert_eq!(verify(encoded(1, 10, end)?), Ok(()));
        let rejected = Err(AuthError::InvitationRejected);
        assert_eq!(verify(encoded(1, 10, end + 1)?), rejected);
        let unreadable = Err(AuthError::InvalidEncoding);
        assert_eq!(verify(encoded(2, 10, end)?), unreadable);
        Ok(())
    }
}
