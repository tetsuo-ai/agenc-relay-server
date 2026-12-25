//! Registered sessions with an exact capability set, and what they read.

use super::{ArcClient, NodeFixture, TestResult, assert_contains, failure};

/// The PING whose PONG marks that everything sent before it was read.
const BARRIER: &str = "session-sync";

/// The command or numeric of one server line.
pub(crate) fn command(line: &str) -> &str {
    line.split(' ').nth(1).unwrap_or_default()
}

/// A fresh connection to `fixture` that negotiated exactly `capabilities`.
pub(crate) fn negotiated(fixture: &NodeFixture, capabilities: &str) -> TestResult<ArcClient> {
    let mut client = ArcClient::connect(fixture)?;
    client.capabilities()?;
    let answer = client.send_until(&format!("CAP REQ :{capabilities}"), " CAP * ")?;
    assert_contains(&answer, &format!(" CAP * ACK :{capabilities}"))?;
    Ok(client)
}

/// A client registered as `nickname` with exactly `capabilities`.
pub(crate) fn user(
    fixture: &NodeFixture,
    nickname: &str,
    capabilities: &str,
) -> TestResult<ArcClient> {
    let mut client = negotiated(fixture, capabilities)?;
    client.complete_registration(nickname)?;
    Ok(client)
}

/// A client registered as `nickname` with exactly `capabilities`, in `channel`, and its own prefix.
pub(crate) fn joined(
    fixture: &NodeFixture,
    nickname: &str,
    capabilities: &str,
    channel: &str,
) -> TestResult<(ArcClient, String)> {
    let mut client = user(fixture, nickname, capabilities)?;
    let prefix = client.join(channel)?;
    Ok((client, prefix))
}

impl ArcClient {
    /// Joins `channel` and returns this session's own prefix as the JOIN
    /// echo shows it.
    pub(crate) fn join(&mut self, channel: &str) -> TestResult<String> {
        let echo = self.send_until(&format!("JOIN {channel}"), " 366 ")?;
        echo.iter()
            .find(|line| {
                line.ends_with(&format!(" JOIN {channel}"))
                    || line.ends_with(&format!(" JOIN :{channel}"))
            })
            .and_then(|line| line.split(' ').next())
            .and_then(|prefix| prefix.strip_prefix(':'))
            .map(str::to_owned)
            .ok_or_else(|| failure(format!("no JOIN echo in {echo:?}")))
    }

    /// Every line the client received before the PONG of a fresh PING.
    pub(crate) fn drain(&mut self) -> TestResult<Vec<String>> {
        self.send(&format!("PING :{BARRIER}"))?;
        let mut lines = self.read_until(|line| line.ends_with(&format!("PONG :{BARRIER}")))?;
        lines.pop();
        Ok(lines)
    }
}
