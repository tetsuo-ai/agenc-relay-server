//! Registered sessions with an exact capability set, and what they read.

use agenc_relay_types::AccountId;

use super::{
    ACCOUNT_LOGIN, ACCOUNT_PASSWORD, ArcClient, NodeFixture, TestResult, assert_contains,
    authenticate, failure,
};

/// The PING whose PONG marks that everything sent before it was read.
const BARRIER: &str = "session-sync";

/// The command or numeric of one server line.
pub(crate) fn command(line: &str) -> &str {
    line.split(' ').nth(1).unwrap_or_default()
}

/// A fresh connection to `fixture` that negotiated exactly `request`, and
/// the advertisement it read.
fn negotiate(fixture: &NodeFixture, request: &str) -> TestResult<(ArcClient, Vec<String>)> {
    let mut client = ArcClient::connect(fixture)?;
    let advertised = client.capabilities()?;
    let acknowledged = client.send_until(&format!("CAP REQ :{request}"), " CAP * ")?;
    assert_contains(&acknowledged, &format!(" CAP * ACK :{request}"))?;
    Ok((client, advertised))
}

/// A fresh connection to `fixture` that negotiated exactly `request`.
pub(crate) fn negotiated(fixture: &NodeFixture, request: &str) -> TestResult<ArcClient> {
    negotiate(fixture, request).map(|(client, _)| client)
}

/// A client registered as `nickname` after negotiating `request`, in
/// `channel`, and its own prefix.
pub(crate) fn joined(
    fixture: &NodeFixture,
    nickname: &str,
    request: &str,
    channel: &str,
) -> TestResult<(ArcClient, String)> {
    let mut client = negotiated(fixture, request)?;
    client.complete_registration(nickname)?;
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

/// One registration: the advertised capability lines, every line from
/// `RPL_WELCOME` to the end of the welcome burst, the session's own prefix,
/// and the registered connection.
pub(crate) struct Welcomed {
    pub(crate) advertised: Vec<String>,
    pub(crate) burst: Vec<String>,
    pub(crate) prefix: String,
    pub(crate) client: ArcClient,
}

impl Welcomed {
    /// The commands of the burst, in order.
    pub(crate) fn codes(&self) -> Vec<&str> {
        self.burst.iter().map(|line| command(line)).collect()
    }

    /// The prefix of the server's own lines.
    pub(crate) fn server(&self) -> &str {
        self.burst
            .first()
            .and_then(|line| line.split(' ').next())
            .unwrap_or_default()
    }

    /// The recovery epoch the connection's advertisement pinned.
    pub(crate) fn advertised_epoch(&self) -> TestResult<&str> {
        self.advertised
            .iter()
            .flat_map(|line| line.split([' ', ':']))
            .find_map(|token| token.strip_prefix("agenc.ag/recovery=v1."))
            .ok_or_else(|| failure(format!("no recovery epoch in {:?}", self.advertised)))
    }
}

/// Registers `nickname` on a fresh connection after negotiating `request`
/// (`None` never starts CAP) and, when `login` names an account of
/// `ACCOUNT_LOGIN`, after authenticating to it with SASL before
/// registration.
///
/// Input that arrives behind the registration commit runs after the
/// welcome, so the PONG of a PING sent last proves that nothing of the burst
/// is still in flight.
pub(crate) fn welcomed(
    fixture: &NodeFixture,
    nickname: &str,
    request: Option<&str>,
    login: Option<AccountId>,
) -> TestResult<Welcomed> {
    let (mut client, advertised) = match request {
        Some(request) => negotiate(fixture, request)?,
        None => (ArcClient::connect(fixture)?, Vec::new()),
    };
    if let Some(account_id) = login {
        authenticate(
            &mut client,
            fixture,
            ACCOUNT_LOGIN,
            ACCOUNT_PASSWORD,
            account_id,
        )?;
    }
    client.send(&format!("NICK {nickname}"))?;
    client.send(&format!("USER {nickname} 0 * :Welcome Burst"))?;
    if request.is_some() {
        client.send("CAP END")?;
    }
    let mut lines = client.drain()?;
    let first = lines
        .iter()
        .position(|line| command(line) == "001")
        .ok_or_else(|| failure(format!("no welcome in {lines:?}")))?;
    let burst = lines.split_off(first);
    let prefix = client.join(&format!("#{nickname}"))?;
    Ok(Welcomed {
        advertised,
        burst,
        prefix,
        client,
    })
}
