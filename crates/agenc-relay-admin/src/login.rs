//! The login: the challenge of the relay and the signed answer of the operator.

use agenc_relay_crypto::{
    PUBLIC_KEY_BYTES, PublicKey, Signature, SignatureDomain, SigningKey, sign, verify,
};
use agenc_relay_types::{NetworkId, ServerId};

use crate::AdminError;
use crate::encoding::{Reader, decode_fixed_base64url, encode_base64url};
use crate::line::{MAX_ADMIN_LINE_BYTES, MAX_ADMIN_OUTPUT_LINE_BYTES, line_text, parse_signature};

/// First word of the login line. The answer to the login names it like the verb of a command.
pub const LOGIN_VERB: &str = "OPER";
/// Label of the TLS exporter value that a login over TLS is bound to.
///
/// Both ends derive 32 bytes under it, with [`RelayIdentity::to_bytes`] as the context.
pub const ADMIN_EXPORTER_LABEL: &[u8] = b"EXPORTER-agenc-chat-admin-v1";

/// The relay that is administered. Everything that is signed names it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RelayIdentity {
    /// The network of the relay.
    pub network_id: NetworkId,
    /// The relay in its network.
    pub server_id: ServerId,
}

impl RelayIdentity {
    /// The network, then the relay.
    #[must_use]
    pub fn to_bytes(self) -> [u8; 48] {
        let mut bytes = [0; 48];
        let (network, server) = bytes.split_at_mut(32);
        network.copy_from_slice(self.network_id.as_bytes());
        server.copy_from_slice(self.server_id.as_bytes());
        bytes
    }

    pub(crate) fn read(reader: &mut Reader<'_>) -> Result<Self, AdminError> {
        Ok(Self {
            network_id: NetworkId::from_bytes(reader.bytes()?),
            server_id: ServerId::from_bytes(reader.bytes()?),
        })
    }
}

/// The name of one session: 32 random bytes that the relay draws for every connection.
///
/// The login and every command are signed together with it, so nothing that was signed in one
/// session is valid in another.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AdminSessionId([u8; 32]);

impl AdminSessionId {
    /// Takes fresh random bytes.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub(crate) const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Writes the first line of a connection: `NOTE OPER CHALLENGE <session> :<text>`.
    pub(crate) fn render_challenge(self) -> String {
        let session = encode_base64url(&self.0);
        format!("NOTE OPER CHALLENGE {session} :Sign this to log in\r\n")
    }

    /// Reads the first line of a connection.
    pub(crate) fn parse_challenge(line: &[u8]) -> Result<Self, AdminError> {
        let (session, _) = line_text(line, MAX_ADMIN_OUTPUT_LINE_BYTES)?
            .strip_prefix("NOTE OPER CHALLENGE ")
            .and_then(|rest| rest.split_once(" :"))
            .ok_or(AdminError::Line)?;
        decode_fixed_base64url(session.as_bytes()).map(Self)
    }
}

/// The connection of a login, as each end sees it for itself.
///
/// The login signature covers it, so nobody in the middle can pass a login on to another
/// connection. The exporter value is never sent.
#[derive(Clone, Copy)]
pub enum AdminTransport {
    /// The Unix socket on the machine of the relay.
    Local,
    /// A TLS connection.
    Tls {
        /// The value that this end derived under [`ADMIN_EXPORTER_LABEL`].
        exporter: [u8; 32],
    },
}

/// The login line: `OPER <public key> <signature>`.
///
/// The relay knows only the fingerprint of the key, so the operator sends the whole key.
pub(crate) struct Login {
    pub(crate) key: PublicKey,
    signature: Signature,
}

impl Login {
    pub(crate) fn sign(
        relay: RelayIdentity,
        session: AdminSessionId,
        transport: AdminTransport,
        key: &SigningKey,
    ) -> Result<Self, AdminError> {
        let content = login_content(relay, session, transport);
        Ok(Self {
            key: key.public_key(),
            signature: sign(key, SignatureDomain::AdminSession, &content)
                .map_err(|_| AdminError::Entropy)?,
        })
    }

    pub(crate) fn verify(
        &self,
        relay: RelayIdentity,
        session: AdminSessionId,
        transport: AdminTransport,
    ) -> Result<(), AdminError> {
        let content = login_content(relay, session, transport);
        verify(
            &self.key,
            SignatureDomain::AdminSession,
            &content,
            &self.signature,
        )
        .map_err(|_| AdminError::Signature)
    }

    pub(crate) fn parse(line: &[u8]) -> Result<Self, AdminError> {
        let (key, signature) = line_text(line, MAX_ADMIN_LINE_BYTES)?
            .strip_prefix("OPER ")
            .and_then(|rest| rest.split_once(' '))
            .ok_or(AdminError::Line)?;
        let key = decode_fixed_base64url::<PUBLIC_KEY_BYTES>(key.as_bytes())?;
        Ok(Self {
            key: PublicKey::from_slice(&key).map_err(|_| AdminError::Line)?,
            signature: parse_signature(signature)?,
        })
    }

    pub(crate) fn render(&self) -> String {
        format!(
            "OPER {} {}\r\n",
            encode_base64url(self.key.as_bytes()),
            encode_base64url(self.signature.as_bytes())
        )
    }
}

/// What the operator signs: relay 48 bytes, session 32, kind of the connection 1, exporter 32.
fn login_content(
    relay: RelayIdentity,
    session: AdminSessionId,
    transport: AdminTransport,
) -> Vec<u8> {
    let (kind, exporter) = match transport {
        AdminTransport::Local => (1, [0; 32]),
        AdminTransport::Tls { exporter } => (2, exporter),
    };
    [
        relay.to_bytes().as_slice(),
        session.as_bytes(),
        &[kind],
        &exporter,
    ]
    .concat()
}

#[cfg(test)]
mod tests {
    use super::*;

    const RELAY: RelayIdentity = RelayIdentity {
        network_id: NetworkId::from_bytes([1; 32]),
        server_id: ServerId::from_bytes([2; 16]),
    };
    const SESSION: AdminSessionId = AdminSessionId::from_bytes([3; 32]);
    const TLS: AdminTransport = AdminTransport::Tls { exporter: [4; 32] };

    fn login(transport: AdminTransport) -> Login {
        Login::sign(RELAY, SESSION, transport, &SigningKey::from_seed(&[5; 64])).unwrap()
    }

    #[test]
    fn a_challenge_names_the_session() {
        let line = SESSION.render_challenge();
        assert_eq!(
            line,
            "NOTE OPER CHALLENGE AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM :Sign this to log in\r\n"
        );
        assert_eq!(
            AdminSessionId::parse_challenge(line.as_bytes()),
            Ok(SESSION)
        );
        for bad in [
            line.replace("\r\n", ""),
            line.replace("NOTE", "FAIL"),
            line.replace("CHALLENGE ", "CHALLENGE  "),
            line.replace("AwM :", "Aw :"),
            line.replace("AwM :", "AwN :"),
            line.replace("AwM :", "AwMD :"),
            line.replace(" :Sign this to log in", ""),
            line.replace(" :Sign", " Sign"),
            line.replace("Sign", "Si\tgn"),
        ] {
            assert_ne!(bad, line);
            assert_eq!(
                AdminSessionId::parse_challenge(bad.as_bytes()),
                Err(AdminError::Line),
                "{bad}"
            );
        }
    }

    #[test]
    fn the_login_line_is_the_longest_line_of_an_operator() -> Result<(), AdminError> {
        let line = login(AdminTransport::Local).render();
        assert_eq!(line.len(), MAX_ADMIN_LINE_BYTES);
        let read = Login::parse(line.as_bytes())?;
        read.verify(RELAY, SESSION, AdminTransport::Local)?;
        assert_eq!(read.render(), line);
        for longer in [
            line.replace("\r\n", "A\r\n"),
            line.replace("\r\n", " \r\n"),
            line.replace("OPER ", "OPER  "),
        ] {
            assert_eq!(longer.len(), MAX_ADMIN_LINE_BYTES + 1);
            assert_eq!(
                Login::parse(longer.as_bytes()).err(),
                Some(AdminError::Line)
            );
        }
        Ok(())
    }

    #[test]
    fn malformed_logins_are_refused() {
        let line = login(AdminTransport::Local).render();
        let fields: Vec<&str> = line.trim_end().split(' ').collect();
        let (key, signature) = (fields[1], fields[2]);
        // The Ed25519 half ends the key. Zeros are a point of low order, which nobody can own.
        let weak = format!("{}{}", &key[..key.len() - 44], "A".repeat(44));
        for bad in [
            String::new(),
            "\r\n".to_owned(),
            "OPER\r\n".to_owned(),
            "OPER \r\n".to_owned(),
            line.replace("\r\n", ""),
            line.replace("\r\n", "\n"),
            line.replace("OPER", "oper"),
            line.replace("OPER", "OPEN"),
            format!("OPER {key}\r\n"),
            format!("OPER {signature} {key}\r\n"),
            format!("OPER {} {signature}\r\n", &key[1..]),
            format!("OPER {key} {}\r\n", &signature[1..]),
            format!("OPER {weak} {signature}\r\n"),
        ] {
            assert_eq!(
                Login::parse(bad.as_bytes()).err(),
                Some(AdminError::Line),
                "{} bytes",
                bad.len()
            );
        }
    }

    #[test]
    fn a_login_holds_for_one_relay_session_and_connection() {
        let other_network = RelayIdentity {
            network_id: NetworkId::from_bytes([9; 32]),
            ..RELAY
        };
        let other_server = RelayIdentity {
            server_id: ServerId::from_bytes([9; 16]),
            ..RELAY
        };
        let other_session = AdminSessionId::from_bytes([9; 32]);
        let other_tls = AdminTransport::Tls { exporter: [9; 32] };
        let zero_tls = AdminTransport::Tls { exporter: [0; 32] };
        let local = login(AdminTransport::Local);
        let tls = login(TLS);
        assert_eq!(local.verify(RELAY, SESSION, AdminTransport::Local), Ok(()));
        assert_eq!(tls.verify(RELAY, SESSION, TLS), Ok(()));
        for (login, relay, session, transport) in [
            (&local, other_network, SESSION, AdminTransport::Local),
            (&local, other_server, SESSION, AdminTransport::Local),
            (&local, RELAY, other_session, AdminTransport::Local),
            (&local, RELAY, SESSION, zero_tls),
            (&tls, RELAY, SESSION, other_tls),
            (&tls, RELAY, SESSION, AdminTransport::Local),
        ] {
            assert_eq!(
                login.verify(relay, session, transport),
                Err(AdminError::Signature)
            );
        }
    }

    #[test]
    fn a_login_is_no_command() -> Result<(), AdminError> {
        // The same bytes signed for another purpose do not open a session.
        let key = SigningKey::from_seed(&[5; 64]);
        let content = login_content(RELAY, SESSION, AdminTransport::Local);
        assert_eq!(content.len(), 113);
        let forged = Login {
            key: key.public_key(),
            signature: sign(&key, SignatureDomain::AdminCommand, &content)
                .map_err(|_| AdminError::Entropy)?,
        };
        assert_eq!(
            forged.verify(RELAY, SESSION, AdminTransport::Local),
            Err(AdminError::Signature)
        );
        Ok(())
    }
}
