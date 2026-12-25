//! The lines that an operator sends after the login, and the exact size of every line.

use agenc_relay_crypto::{
    PUBLIC_KEY_BYTES, SIGNATURE_BYTES, Signature, admin_confirmation_token_hash,
};
use agenc_relay_types::MAX_CHANNEL_NAME_BYTES;
use subtle::ConstantTimeEq as _;
use zeroize::Zeroize as _;

use crate::AdminError;
use crate::audit::{MAX_AUDIT_EVENT_BYTES, MAX_AUDIT_EXPORT_RECORDS};
use crate::command::{MAX_ADMIN_REASON_BYTES, parse_number};
use crate::encoding::{decode_fixed_base64url, encode_base64url, text_length};

const ADMIN_TAG: &str = "@+agenc.ag/admin=";
const CONFIRM_TAG: &str = ";+agenc.ag/confirm=";
const LINE_END: &str = "\r\n";
const CONFIRMATION_TOKEN_BYTES: usize = 16;

/// Longest command without its tag and line end: the end of a channel with the longest name and a
/// full reason.
pub const MAX_ADMIN_COMMAND_BYTES: usize =
    "CHANNEL CLOSE ".len() + MAX_CHANNEL_NAME_BYTES + " :".len() + MAX_ADMIN_REASON_BYTES;
/// Longest tag of a command, with the space behind it: counter, signature and confirmation token.
pub const MAX_ADMIN_TAG_PREFIX_BYTES: usize = ADMIN_TAG.len()
    + "18446744073709551615.".len()
    + text_length(SIGNATURE_BYTES)
    + CONFIRM_TAG.len()
    + text_length(CONFIRMATION_TOKEN_BYTES)
    + " ".len();
/// Longest line of an operator: the login, which carries the whole public key.
pub const MAX_ADMIN_LINE_BYTES: usize = "OPER ".len()
    + text_length(PUBLIC_KEY_BYTES)
    + " ".len()
    + text_length(SIGNATURE_BYTES)
    + LINE_END.len();
/// Longest line of a relay: one event of an audit export.
pub const MAX_ADMIN_OUTPUT_LINE_BYTES: usize =
    "NOTE AUDIT EVENT ".len() + text_length(MAX_AUDIT_EVENT_BYTES) + LINE_END.len();
/// Most bytes of one audit export: every record is a line, and one line ends the answer.
pub const MAX_AUDIT_EXPORT_BYTES: u64 =
    (MAX_AUDIT_EXPORT_RECORDS as u64 + 1) * MAX_ADMIN_OUTPUT_LINE_BYTES as u64;

/// Longest signed command line.
const MAX_COMMAND_LINE_BYTES: usize =
    MAX_ADMIN_TAG_PREFIX_BYTES + MAX_ADMIN_COMMAND_BYTES + LINE_END.len();

/// Checks what all lines have in common and takes the line end off.
///
/// A line ends with CRLF, is no longer than `maximum`, is UTF-8 and holds no control character.
pub(crate) fn line_text(line: &[u8], maximum: usize) -> Result<&str, AdminError> {
    if line.len() > maximum {
        return Err(AdminError::Line);
    }
    std::str::from_utf8(line)
        .ok()
        .and_then(|line| line.strip_suffix(LINE_END))
        .filter(|text| !text.contains(char::is_control))
        .ok_or(AdminError::Line)
}

/// Reads the base64url form of a signature.
pub(crate) fn parse_signature(text: &str) -> Result<Signature, AdminError> {
    let bytes = decode_fixed_base64url::<SIGNATURE_BYTES>(text.as_bytes())?;
    Signature::from_slice(&bytes).map_err(|_| AdminError::Line)
}

/// The token that a relay gives out for one command that it wants repeated.
///
/// It cannot be formatted, and its bytes are erased when it is dropped.
///
/// ```compile_fail
/// fn require_debug<T: core::fmt::Debug>() {}
/// require_debug::<agenc_relay_admin::ConfirmationToken>();
/// ```
pub struct ConfirmationToken([u8; CONFIRMATION_TOKEN_BYTES]);

impl ConfirmationToken {
    /// Takes fresh random bytes.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; CONFIRMATION_TOKEN_BYTES]) -> Self {
        Self(bytes)
    }

    pub(crate) fn parse(text: &str) -> Result<Self, AdminError> {
        decode_fixed_base64url(text.as_bytes()).map(Self)
    }

    pub(crate) fn to_base64url(&self) -> String {
        encode_base64url(&self.0)
    }

    /// The hash that the operator signs in place of the token.
    pub(crate) fn hash(&self) -> Result<[u8; 32], AdminError> {
        admin_confirmation_token_hash(&self.0)
            .map(|digest| *digest.as_bytes())
            .map_err(|_| AdminError::Line)
    }

    /// Compares two tokens in constant time.
    pub(crate) fn matches(&self, other: &Self) -> bool {
        bool::from(self.0.ct_eq(&other.0))
    }
}

impl Drop for ConfirmationToken {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

/// One command of an operator who is logged in:
/// `@+agenc.ag/admin=<counter>.<signature>[;+agenc.ag/confirm=<token>] <command>`.
///
/// Every field has one text form, so a line that is read and written again has the same bytes.
pub struct AdminLine<'a> {
    /// The number of the command in the session, from zero without gaps.
    pub counter: u64,
    /// The signature over the command and everything that it is bound to.
    pub signature: Signature,
    /// The token of a command that the relay wanted repeated.
    pub confirmation: Option<ConfirmationToken>,
    /// The command.
    pub command: &'a str,
}

impl<'a> AdminLine<'a> {
    /// Reads a line. The signature is not verified and the command is not understood yet.
    pub fn parse(line: &'a [u8]) -> Result<Self, AdminError> {
        let (tag, command) = line_text(line, MAX_COMMAND_LINE_BYTES)?
            .strip_prefix(ADMIN_TAG)
            .and_then(|rest| rest.split_once(' '))
            .ok_or(AdminError::Line)?;
        if command.is_empty() || command.len() > MAX_ADMIN_COMMAND_BYTES {
            return Err(AdminError::Line);
        }
        let (signed, confirmation) = match tag.split_once(CONFIRM_TAG) {
            Some((signed, token)) => (signed, Some(ConfirmationToken::parse(token)?)),
            None => (tag, None),
        };
        let (counter, signature) = signed.split_once('.').ok_or(AdminError::Line)?;
        Ok(Self {
            counter: parse_number(counter).ok_or(AdminError::Line)?,
            signature: parse_signature(signature)?,
            confirmation,
            command,
        })
    }

    /// Writes the line.
    #[must_use]
    pub fn render(&self) -> String {
        let signature = encode_base64url(self.signature.as_bytes());
        let mut line = format!("{ADMIN_TAG}{}.{signature}", self.counter);
        if let Some(token) = &self.confirmation {
            line.push_str(CONFIRM_TAG);
            line.push_str(&token.to_base64url());
        }
        line.push(' ');
        line.push_str(self.command);
        line.push_str(LINE_END);
        line
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn line(counter: u64, confirmed: bool, command: &str) -> String {
        AdminLine {
            counter,
            signature: Signature::from_slice(&[0x41; SIGNATURE_BYTES]).unwrap(),
            confirmation: confirmed.then(|| ConfirmationToken::from_bytes([5; 16])),
            command,
        }
        .render()
    }

    #[test]
    fn sizes() {
        assert_eq!(text_length(PUBLIC_KEY_BYTES), 2_646);
        assert_eq!(text_length(SIGNATURE_BYTES), 4_498);
        assert_eq!(MAX_ADMIN_COMMAND_BYTES, 592);
        assert_eq!(MAX_ADMIN_TAG_PREFIX_BYTES, 4_578);
        assert_eq!(MAX_COMMAND_LINE_BYTES, 5_172);
        assert_eq!(MAX_ADMIN_LINE_BYTES, 7_152);
        assert_eq!(MAX_ADMIN_OUTPUT_LINE_BYTES, 10_139);
        assert_eq!(MAX_AUDIT_EXPORT_BYTES, 60_844_139);
    }

    #[test]
    fn a_line_is_read_and_written_byte_for_byte() -> Result<(), AdminError> {
        for (counter, confirmed, command) in [
            (0, false, "MOTD"),
            (7, false, "DIE :a  b @;=.: c"),
            (u64::MAX, true, "DIE :Grüße"),
        ] {
            let text = line(counter, confirmed, command);
            let read = AdminLine::parse(text.as_bytes())?;
            assert_eq!(read.counter, counter);
            assert_eq!(read.signature.as_bytes(), &[0x41; SIGNATURE_BYTES]);
            assert_eq!(read.confirmation.is_some(), confirmed);
            assert_eq!(read.command, command);
            assert_eq!(read.render(), text);
        }
        Ok(())
    }

    #[test]
    fn the_longest_line_fits_and_one_byte_more_does_not() {
        let longest = line(u64::MAX, true, &"A".repeat(MAX_ADMIN_COMMAND_BYTES));
        assert_eq!(longest.len(), MAX_COMMAND_LINE_BYTES);
        assert!(AdminLine::parse(longest.as_bytes()).is_ok());
        assert_eq!(longest.find(' '), Some(MAX_ADMIN_TAG_PREFIX_BYTES - 1));
        // A command that is too long is refused whether or not the tag leaves room for it.
        for counter in [0, u64::MAX] {
            let longer = line(counter, true, &"A".repeat(MAX_ADMIN_COMMAND_BYTES + 1));
            assert_eq!(
                AdminLine::parse(longer.as_bytes()).err(),
                Some(AdminError::Line)
            );
        }
    }

    #[test]
    fn malformed_lines_are_refused() {
        let good = line(1, true, "DIE :now");
        let signature = encode_base64url(&[0x41; SIGNATURE_BYTES]);
        let token = encode_base64url(&[5; 16]);
        assert!(AdminLine::parse(good.as_bytes()).is_ok());
        for bad in [
            "DIE :now\r\n".to_owned(),
            good.replace("\r\n", ""),
            good.replace("\r\n", "\n"),
            good.replace("\r\n", "\r"),
            good.replace("\r\n", "\r\r\n"),
            good.replace("\r\n", "\r\n\r\n"),
            good.replace("now", "n\0w"),
            good.replace("now", "n\tw"),
            good.replace("now", "n\u{85}w"),
            good.replace(" DIE :now", ""),
            good.replace("DIE :now", ""),
            good.replace("@+agenc.ag/admin=", "@agenc.ag/admin="),
            good.replace("@+agenc.ag/admin=", "@+agenc.ag/admin=v1."),
            good.replace("@+agenc.ag/admin=", "@+agenc.ag/other="),
            good.replace("=1.", "=01."),
            good.replace("=1.", "=+1."),
            good.replace("=1.", "=."),
            good.replace("=1.", "=1"),
            good.replace("=1.", "=18446744073709551616."),
            good.replace(&signature, &signature[1..]),
            good.replace(&signature, &format!("{signature}A")),
            good.replace(&signature, &format!("{}B", &signature[1..])),
            good.replace(&token, &token[1..]),
            good.replace(&token, ""),
            good.replace(&token, &format!("{}B", &token[1..])),
            good.replace(&token, &format!("{token};+agenc.ag/confirm={token}")),
            good.replace(";+agenc.ag/confirm=", ";+agenc.ag/other="),
            good.replace(";+agenc.ag/confirm=", ";+agenc.ag/confirm"),
        ] {
            assert_ne!(bad, good);
            assert_eq!(
                AdminLine::parse(bad.as_bytes()).err(),
                Some(AdminError::Line),
                "{}",
                bad.replace(&signature, "<signature>")
            );
        }
        let mut broken = good.into_bytes();
        let end = broken.len() - 3;
        broken[end] = 0xff;
        assert_eq!(AdminLine::parse(&broken).err(), Some(AdminError::Line));
    }

    #[test]
    fn tokens_are_compared_and_hashed_by_value() -> Result<(), AdminError> {
        let token = ConfirmationToken::from_bytes([9; 16]);
        assert!(token.matches(&ConfirmationToken::parse(&token.to_base64url())?));
        let other = ConfirmationToken::from_bytes([8; 16]);
        assert!(!token.matches(&other));
        assert_ne!(token.hash()?, other.hash()?);
        assert_ne!(token.hash()?, [0; 32]);
        Ok(())
    }
}
