//! Account deletion as its client sees it.

use std::io::{self, BufRead, BufReader, Read as _};

use agenc_relay_admin::decode_fixed_base64url;
use agenc_relay_auth::Completion;
use agenc_relay_auth::client::OpaqueClientError;
use agenc_relay_types::{AccountId, AccountRandomId, TransactionId};

use super::{ArcClient, NodeFixture, TestResult, committed_account, failure};

impl ArcClient {
    /// Asks for a deletion and returns the token that confirms it.
    pub(crate) fn deletion_challenge(&mut self, fixture: &NodeFixture) -> TestResult<String> {
        self.send("ACCT DELETE START")?;
        let line = self.read_reply("deletion challenge")?;
        let token = line
            .strip_prefix(&format!(":{} NOTE ACCT DELETE_CHALLENGE ", fixture.name))
            .and_then(|line| line.strip_suffix(" :Confirm account deletion"))
            .ok_or_else(|| failure(format!("unexpected deletion challenge: {line:?}")))?;
        let _validated = decode_fixed_base64url::<16>(token.as_bytes())?;
        Ok(token.to_owned())
    }
}

/// Requires the NOTE of a committed deletion from `server` and then a clean
/// end of the stream.
pub(crate) fn expect_committed_deletion(reader: &mut impl BufRead, server: &str) -> TestResult {
    let mut line = String::new();
    reader.read_line(&mut line)?;
    if line != format!(":{server} NOTE ACCT UPDATED :Account setting updated\r\n") {
        return Err(failure(format!(
            "deletion omitted its committed NOTE: {line:?}"
        )));
    }
    let mut extra = [0_u8; 1];
    if reader.read(&mut extra)? != 0 {
        return Err(failure(
            "account deletion returned output after its final NOTE",
        ));
    }
    Ok(())
}

/// Requires that a login was refused by a completed OPAQUE exchange; any
/// other failure proves nothing about the account.
pub(crate) fn require_deleted_login_refusal(result: TestResult) -> TestResult {
    match result {
        Err(error)
            if matches!(
                error.downcast_ref::<OpaqueClientError>(),
                Some(OpaqueClientError::InvalidLogin)
            ) =>
        {
            Ok(())
        }
        Err(error) => Err(error),
        Ok(()) => Err(failure("deleted account authenticated successfully")),
    }
}

struct EndFault(io::ErrorKind);

impl io::Read for EndFault {
    fn read(&mut self, _bytes: &mut [u8]) -> io::Result<usize> {
        Err(self.0.into())
    }
}

#[test]
fn a_deletion_needs_its_final_note_and_a_clean_end() -> TestResult {
    let note = ":node.test NOTE ACCT UPDATED :Account setting updated\r\n";
    for transcript in [
        ":node.test FAIL ACCT BAD_STATE :Command is not valid in the current state\r\n",
        ":node.test ERROR :Connection closed\r\n",
        ":peer.test NOTICE delete-me : NOTE ACCT UPDATED :Account setting updated\r\n",
        &format!("{note}:node.test ERROR :Connection closed\r\n"),
        "",
    ] {
        assert!(expect_committed_deletion(&mut io::Cursor::new(transcript), "node.test").is_err());
    }
    expect_committed_deletion(&mut io::Cursor::new(note), "node.test")?;
    for kind in [
        io::ErrorKind::ConnectionReset,
        io::ErrorKind::BrokenPipe,
        io::ErrorKind::UnexpectedEof,
        io::ErrorKind::TimedOut,
        io::ErrorKind::WouldBlock,
    ] {
        let mut stream = BufReader::new(io::Cursor::new(note).chain(EndFault(kind)));
        assert!(expect_committed_deletion(&mut stream, "node.test").is_err());
    }
    Ok(())
}

#[test]
fn only_a_completed_exchange_proves_a_deleted_login() -> TestResult {
    assert!(require_deleted_login_refusal(Ok(())).is_err());
    assert!(
        require_deleted_login_refusal(Err(failure(" 904 SASL authentication failed"))).is_err()
    );
    let reset = io::Error::from(io::ErrorKind::ConnectionReset);
    assert!(require_deleted_login_refusal(Err(Box::new(reset))).is_err());
    let live = AccountId::from_random(AccountRandomId::from_bytes([181; 16]));
    let other = AccountId::from_random(AccountRandomId::from_bytes([182; 16]));
    let completion = Completion::committed(TransactionId::from_bytes([183; 16]), live, 1);
    let mismatched = committed_account(completion, Some(other)).map(|_| ());
    assert!(require_deleted_login_refusal(mismatched).is_err());
    require_deleted_login_refusal(Err(OpaqueClientError::InvalidLogin.into()))
}
