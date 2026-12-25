//! A command as an operator signs it.

use agenc_relay_crypto::{PublicKey, Signature, SignatureDomain, SigningKey, sign, verify};
use agenc_relay_types::OperatorId;

use crate::encoding::Reader;
use crate::line::MAX_ADMIN_COMMAND_BYTES;
use crate::{AdminError, AdminSessionId, RelayIdentity};

/// Longest encoding of [`AdminCommandTbs`]: relay, session, counter, token hash with its mark, and
/// the command.
pub(crate) const MAX_COMMAND_TBS_BYTES: usize = 48 + 32 + 8 + 1 + 32 + MAX_ADMIN_COMMAND_BYTES;

/// What an operator signs to give a command.
///
/// Like the command itself it cannot be formatted for a log.
#[derive(Clone, Eq, PartialEq)]
pub struct AdminCommandTbs {
    /// The relay that has to carry the command out.
    pub relay: RelayIdentity,
    /// The session in which the command is given.
    pub session_id: AdminSessionId,
    /// The number of the command in the session, from zero without gaps.
    pub counter: u64,
    /// The hash of the token with which a dangerous command is repeated.
    pub confirmation_token_hash: Option<[u8; 32]>,
    /// The command in the form of [`crate::AdminCommand::to_text`].
    pub command: String,
}

impl AdminCommandTbs {
    /// Signs the command.
    pub fn sign(&self, key: &SigningKey) -> Result<Signature, AdminError> {
        sign(key, SignatureDomain::AdminCommand, &self.encode()).map_err(|_| AdminError::Entropy)
    }

    pub(crate) fn encode(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(MAX_COMMAND_TBS_BYTES);
        bytes.extend(self.relay.to_bytes());
        bytes.extend(self.session_id.as_bytes());
        bytes.extend(self.counter.to_be_bytes());
        bytes.push(u8::from(self.confirmation_token_hash.is_some()));
        bytes.extend(self.confirmation_token_hash.iter().flatten());
        bytes.extend(self.command.as_bytes());
        bytes
    }

    /// Reads a recorded command. Its text is checked for its form, not for its meaning.
    pub(crate) fn decode_exact(bytes: &[u8]) -> Result<Self, AdminError> {
        let mut reader = Reader::new(bytes);
        let relay = RelayIdentity::read(&mut reader)?;
        let session_id = AdminSessionId::from_bytes(reader.bytes()?);
        let counter = reader.u64()?;
        let confirmation_token_hash = match reader.u8()? {
            0 => None,
            1 => Some(reader.bytes()?),
            _ => return Err(AdminError::Audit),
        };
        let command = std::str::from_utf8(reader.rest()).map_err(|_| AdminError::Audit)?;
        if command.is_empty()
            || command.len() > MAX_ADMIN_COMMAND_BYTES
            || command.contains(char::is_control)
        {
            return Err(AdminError::Audit);
        }
        Ok(Self {
            relay,
            session_id,
            counter,
            confirmation_token_hash,
            command: command.to_owned(),
        })
    }
}

/// A command, the operator who gave it and the signature that proves it.
///
/// The relay keeps the one signature that it received, so two copies of a command are equal.
#[derive(Clone, Eq, PartialEq)]
pub struct SignedCommand {
    /// The operator, as the records of the relay name the owner of the key.
    pub operator_id: OperatorId,
    /// The key that made the signature.
    pub operator_key_fingerprint: [u8; 32],
    /// What was signed.
    pub tbs: AdminCommandTbs,
    /// The signature.
    pub signature: Signature,
}

impl SignedCommand {
    /// Checks that this key signed the command.
    pub fn verify(&self, key: &PublicKey) -> Result<(), AdminError> {
        if key.fingerprint() != self.operator_key_fingerprint {
            return Err(AdminError::Signature);
        }
        verify(
            key,
            SignatureDomain::AdminCommand,
            &self.tbs.encode(),
            &self.signature,
        )
        .map_err(|_| AdminError::Signature)
    }
}

#[cfg(test)]
mod tests {
    use agenc_relay_types::{NetworkId, ServerId};

    use super::*;

    fn tbs() -> AdminCommandTbs {
        AdminCommandTbs {
            relay: RelayIdentity {
                network_id: NetworkId::from_bytes([1; 32]),
                server_id: ServerId::from_bytes([2; 16]),
            },
            session_id: AdminSessionId::from_bytes([3; 32]),
            counter: 0x0405,
            confirmation_token_hash: None,
            command: "DIE :now".to_owned(),
        }
    }

    #[test]
    fn the_content_has_a_fixed_layout() {
        let head = [[1; 32].as_slice(), &[2; 16], &[3; 32], &[0; 6], &[4, 5]].concat();
        assert_eq!(tbs().encode(), [&head, &b"\0DIE :now"[..]].concat());
        let confirmed = AdminCommandTbs {
            confirmation_token_hash: Some([6; 32]),
            ..tbs()
        };
        assert_eq!(
            confirmed.encode(),
            [&head, [1].as_slice(), &[6; 32], b"DIE :now"].concat()
        );
        for tbs in [tbs(), confirmed] {
            assert!(AdminCommandTbs::decode_exact(&tbs.encode()) == Ok(tbs));
        }
    }

    #[test]
    fn a_recorded_command_is_checked() {
        let longest = AdminCommandTbs {
            confirmation_token_hash: Some([6; 32]),
            command: "A".repeat(MAX_ADMIN_COMMAND_BYTES),
            ..tbs()
        };
        let encoded = longest.encode();
        assert_eq!(encoded.len(), MAX_COMMAND_TBS_BYTES);
        assert!(AdminCommandTbs::decode_exact(&encoded) == Ok(longest));

        let shortest = tbs().encode();
        for bad in [
            [encoded.as_slice(), b"A"].concat(),
            // Every field cut short, and a content without a command.
            shortest[..40].to_vec(),
            shortest[..70].to_vec(),
            shortest[..80].to_vec(),
            shortest[..88].to_vec(),
            shortest[..89].to_vec(),
            encoded[..100].to_vec(),
            encoded[..121].to_vec(),
            // An unknown mark, a control character and broken UTF-8.
            [&shortest[..88], b"\x02DIE :now"].concat(),
            [&shortest[..89], b"DIE :n\nw"].concat(),
            [&shortest[..89], b"DIE :\xff"].concat(),
        ] {
            assert_eq!(
                AdminCommandTbs::decode_exact(&bad).err(),
                Some(AdminError::Audit),
                "{} bytes",
                bad.len()
            );
        }
    }

    #[test]
    fn a_signature_holds_for_one_command_and_key() -> Result<(), AdminError> {
        let key = SigningKey::from_seed(&[7; 64]);
        let signed = SignedCommand {
            operator_id: OperatorId::from_bytes([8; 16]),
            operator_key_fingerprint: key.public_key().fingerprint(),
            signature: tbs().sign(&key)?,
            tbs: tbs(),
        };
        signed.verify(&key.public_key())?;
        // The record has to name the key that signed.
        let named_wrongly = SignedCommand {
            operator_key_fingerprint: [9; 32],
            ..signed.clone()
        };
        assert_eq!(
            named_wrongly.verify(&key.public_key()),
            Err(AdminError::Signature)
        );
        let relay = tbs().relay;
        for changed in [
            AdminCommandTbs {
                relay: RelayIdentity {
                    network_id: NetworkId::from_bytes([9; 32]),
                    ..relay
                },
                ..tbs()
            },
            AdminCommandTbs {
                relay: RelayIdentity {
                    server_id: ServerId::from_bytes([9; 16]),
                    ..relay
                },
                ..tbs()
            },
            AdminCommandTbs {
                session_id: AdminSessionId::from_bytes([9; 32]),
                ..tbs()
            },
            AdminCommandTbs {
                counter: 0x0406,
                ..tbs()
            },
            AdminCommandTbs {
                confirmation_token_hash: Some([0; 32]),
                ..tbs()
            },
            AdminCommandTbs {
                command: "DIE :never".to_owned(),
                ..tbs()
            },
        ] {
            let changed = SignedCommand {
                tbs: changed,
                ..signed.clone()
            };
            assert_eq!(
                changed.verify(&key.public_key()),
                Err(AdminError::Signature)
            );
        }

        let stranger = SigningKey::from_seed(&[9; 64]).public_key();
        assert_eq!(signed.verify(&stranger), Err(AdminError::Signature));
        let renamed = SignedCommand {
            operator_key_fingerprint: stranger.fingerprint(),
            ..signed
        };
        assert_eq!(renamed.verify(&stranger), Err(AdminError::Signature));
        Ok(())
    }
}
