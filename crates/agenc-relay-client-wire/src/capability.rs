//! Which capabilities the relay offers, and which of them a client has enabled.

use std::error::Error;
use std::fmt;

use agenc_relay_types::{CAPABILITIES, LoginMechanism};

use crate::{MAX_NICKNAME_BYTES, MAX_SERVER_NAME_BYTES, MAX_TRADITIONAL_LINE_BYTES};

/// The longest list of names in one line. With the longest names of the relay and the client in
/// front of it, `CAP LIST` has 512 bytes. `ACK` and `NAK` are shorter.
const MAX_LIST_BYTES: usize = MAX_TRADITIONAL_LINE_BYTES
    - ":".len()
    - MAX_SERVER_NAME_BYTES
    - " CAP ".len()
    - MAX_NICKNAME_BYTES
    - " LIST :\r\n".len();
// A line has room for the names of all capabilities, so no list of enabled ones is too long.
const _: () = assert!(joined_bytes(CAPABILITIES) <= MAX_LIST_BYTES);

/// The bytes of these names with a space between them.
const fn joined_bytes(mut names: &[&str]) -> usize {
    let mut bytes = names.len().saturating_sub(1);
    while let [name, others @ ..] = names {
        bytes += name.len();
        names = others;
    }
    bytes
}

/// A capability that the relay offers.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CapabilitySpec {
    name: &'static str,
    value: Option<String>,
}

impl CapabilitySpec {
    /// A capability of the protocol with the value that belongs to it, if it has one.
    pub fn new(name: &str, value: Option<&str>) -> Result<Self, CapError> {
        let name = known(name).ok_or(CapError::UnknownCapability)?;
        let is_valid = match name {
            "agenc.ag/privacy" | "agenc.ag/account-controls" | "agenc.ag/channel-controls" => {
                value == Some("v1")
            }
            "agenc.ag/e2ee" => value == Some("1"),
            "sasl" => value.is_some_and(is_mechanism_list),
            "sts" => value == Some("duration=31536000"),
            _ => value.is_none(),
        };
        if !is_valid {
            return Err(CapError::InvalidValue);
        }
        let value = value.map(str::to_owned);
        Ok(Self { name, value })
    }

    /// The name, without the value.
    #[must_use]
    pub const fn name(&self) -> &'static str {
        self.name
    }

    /// The value. Only `CAP LS 302` shows it.
    #[must_use]
    pub fn value(&self) -> Option<&str> {
        self.value.as_deref()
    }

    fn token(&self, with_value: bool) -> String {
        match &self.value {
            Some(value) if with_value => format!("{}={value}", self.name),
            _ => self.name.to_owned(),
        }
    }
}

/// Everything that the relay offers a client.
#[derive(Debug, Eq, PartialEq)]
pub struct CapabilityProfile {
    capabilities: Vec<CapabilitySpec>,
}

impl CapabilityProfile {
    /// An offer has every capability once, and with it all others that it needs.
    pub fn new(capabilities: Vec<CapabilitySpec>) -> Result<Self, CapError> {
        let names: Vec<_> = capabilities.iter().map(CapabilitySpec::name).collect();
        let is_repeated = |name| names.iter().filter(|other| **other == name).count() > 1;
        if names.iter().any(|name| is_repeated(*name)) || !are_complete(&names) {
            return Err(CapError::InvalidAdvertisement);
        }
        Ok(Self { capabilities })
    }

    /// What is offered, in the order in which the client is told.
    #[must_use]
    pub fn capabilities(&self) -> &[CapabilitySpec] {
        &self.capabilities
    }

    /// Whether a capability is offered.
    #[must_use]
    pub fn contains(&self, name: &str) -> bool {
        self.offered(name).is_some()
    }

    fn offered(&self, name: &str) -> Option<&'static str> {
        let mut names = self.capabilities.iter().map(CapabilitySpec::name);
        names.find(|offered| *offered == name)
    }
}

/// The answer to `CAP REQ`.
#[derive(Debug, Eq, PartialEq)]
pub enum CapRequestReply {
    /// All of it is done. It repeats the request.
    Ack(Vec<String>),
    /// Nothing has changed. It repeats the request, or the beginning of a very long one.
    Nak(Vec<String>),
}

/// One line of an answer to `CAP LS`.
#[derive(Debug, Eq, PartialEq)]
pub struct CapLine {
    /// Whether another line follows.
    pub continuation: bool,
    /// Names, some with values, and a space between them.
    pub capabilities: String,
}

/// Why capabilities cannot be offered or enabled like that.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CapError {
    /// The protocol has no capability of this name.
    UnknownCapability,
    /// The capability has another value, or none.
    InvalidValue,
    /// An offer has a capability twice, or one without another that it needs.
    InvalidAdvertisement,
    /// A capability is enabled without another one that it needs.
    MissingDependency,
    /// The negotiation has ended before.
    InvalidState,
    /// A name with its value does not fit into a line.
    LineBudget,
}

impl fmt::Display for CapError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::UnknownCapability => "there is no such capability",
            Self::InvalidValue => "the capability has another value",
            Self::InvalidAdvertisement => "the offer repeats a capability or misses one",
            Self::MissingDependency => "another capability is needed",
            Self::InvalidState => "the negotiation has ended",
            Self::LineBudget => "a capability does not fit into a line",
        };
        formatter.write_str(message)
    }
}

impl Error for CapError {}

/// How far the negotiation of a client is.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
enum Negotiation {
    #[default]
    NotBegun,
    Open,
    Ended,
}

/// What a client has enabled, and how far its negotiation is.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct CapabilityState {
    negotiation: Negotiation,
    version_302: bool,
    enabled: Vec<&'static str>,
}

impl CapabilityState {
    /// The state of a client that has enabled the capabilities in `names`, which are separated by
    /// spaces, and nothing else.
    pub fn with_enabled(names: &str) -> Result<Self, CapError> {
        let mut state = Self::default();
        for name in names.split_ascii_whitespace() {
            enable(
                &mut state.enabled,
                known(name).ok_or(CapError::UnknownCapability)?,
            );
        }
        if are_complete(&state.enabled) {
            Ok(state)
        } else {
            Err(CapError::MissingDependency)
        }
    }

    /// Begins the negotiation with `CAP LS`. The result is the offer. Only a client that knows
    /// version 302 sees the values, and it has `cap-notify` from now on.
    pub fn ls(&mut self, knows_302: bool, offer: &CapabilityProfile) -> Vec<String> {
        self.negotiation = Negotiation::Open;
        self.version_302 |= knows_302;
        if self.version_302
            && let Some(notify) = offer.offered("cap-notify")
        {
            enable(&mut self.enabled, notify);
        }
        let offered = offer.capabilities.iter();
        offered
            .map(|capability| capability.token(knows_302))
            .collect()
    }

    /// Carries out `CAP REQ` as a whole or not at all. One line has to repeat the request, so a
    /// longer one is refused.
    pub fn request(&mut self, request: &str, offer: &CapabilityProfile) -> CapRequestReply {
        self.negotiation = Negotiation::Open;
        let end = request.floor_char_boundary(MAX_LIST_BYTES);
        let (repeated, rest) = request.split_at(end);
        let names = repeated.split_ascii_whitespace();
        let tokens = names.clone().map(str::to_owned).collect();
        let after = self.after(names, offer).filter(|_| rest.is_empty());
        let Some(enabled) = after else {
            return CapRequestReply::Nak(tokens);
        };
        self.enabled = enabled;
        CapRequestReply::Ack(tokens)
    }

    /// What is enabled after a request, if all of it is possible.
    fn after<'a>(
        &self,
        request: impl Iterator<Item = &'a str>,
        offer: &CapabilityProfile,
    ) -> Option<Vec<&'static str>> {
        let mut enabled = self.enabled.clone();
        for token in request {
            let Some(unwanted) = token.strip_prefix('-') else {
                enable(&mut enabled, offer.offered(token)?);
                continue;
            };
            let unwanted = offer.offered(unwanted)?;
            if unwanted == "cap-notify" && self.version_302 {
                return None;
            }
            enabled.retain(|name| *name != unwanted);
        }
        are_complete(&enabled).then_some(enabled)
    }

    /// Ends the negotiation with `CAP END`. A client need not have begun one.
    pub fn end(&mut self) -> Result<(), CapError> {
        if self.negotiation == Negotiation::Ended {
            return Err(CapError::InvalidState);
        }
        self.negotiation = Negotiation::Ended;
        Ok(())
    }

    /// Whether the registration has to wait for `CAP END`.
    #[must_use]
    pub fn blocks_registration(&self) -> bool {
        self.negotiation == Negotiation::Open
    }

    /// Whether a capability is enabled.
    #[must_use]
    pub fn enabled(&self, name: &str) -> bool {
        self.enabled.contains(&name)
    }

    /// What is enabled, in the order in which the client has enabled it.
    #[must_use]
    pub fn enabled_names(&self) -> &[&'static str] {
        &self.enabled
    }
}

/// Spreads an offer over lines with up to `budget` bytes of names and values.
pub fn split_capability_lines(tokens: &[String], budget: usize) -> Result<Vec<CapLine>, CapError> {
    let mut lines = Vec::new();
    let mut current = String::new();
    for token in tokens {
        if token.len() > budget {
            return Err(CapError::LineBudget);
        }
        if !current.is_empty() && current.len() + " ".len() + token.len() > budget {
            lines.push(CapLine {
                continuation: true,
                capabilities: std::mem::take(&mut current),
            });
        }
        if !current.is_empty() {
            current.push(' ');
        }
        current.push_str(token);
    }
    lines.push(CapLine {
        continuation: false,
        capabilities: current,
    });
    Ok(lines)
}

/// The capability of this name.
fn known(name: &str) -> Option<&'static str> {
    CAPABILITIES.iter().copied().find(|known| *known == name)
}

fn enable(enabled: &mut Vec<&'static str>, name: &'static str) {
    if !enabled.contains(&name) {
        enabled.push(name);
    }
}

/// Whether every one of these capabilities has the others with it that it needs.
fn are_complete(names: &[&str]) -> bool {
    let mut needed = names.iter().flat_map(|name| dependencies(name));
    needed.all(|name| names.contains(name))
}

fn dependencies(capability: &str) -> &'static [&'static str] {
    match capability {
        "labeled-response" => &["batch"],
        "draft/chathistory" => &["batch", "server-time", "message-ids"],
        _ => &[],
    }
}

/// Whether `value` offers logins that the relay knows.
pub(crate) fn is_mechanism_list(value: &str) -> bool {
    let mut names = value.split(',');
    names.all(|name| LoginMechanism::parse(name).is_some())
}

#[cfg(test)]
mod tests {
    use super::*;

    type TestResult = Result<(), CapError>;

    fn offer(names: &[&str]) -> Result<CapabilityProfile, CapError> {
        let capabilities = names.iter().map(|name| CapabilitySpec::new(name, None));
        CapabilityProfile::new(capabilities.collect::<Result<_, _>>()?)
    }

    fn is_done(reply: &CapRequestReply) -> bool {
        matches!(reply, CapRequestReply::Ack(_))
    }

    #[test]
    fn only_capabilities_of_the_protocol_can_be_offered_and_only_with_their_values() {
        for (name, value) in [
            ("batch", None),
            ("agenc.ag/privacy", Some("v1")),
            ("agenc.ag/e2ee", Some("1")),
            ("sasl", Some("AGENC-PASSWORD,AGENC-DEVICE")),
            ("sts", Some("duration=31536000")),
        ] {
            let capability = CapabilitySpec::new(name, value);
            assert!(capability.is_ok_and(|it| it.name() == name && it.value() == value));
        }
        for (name, value) in [
            ("batch", Some("v1")),
            ("agenc.ag/privacy", None),
            ("agenc.ag/privacy", Some("v2")),
            ("agenc.ag/e2ee", Some("2")),
            ("sasl", None),
            ("sasl", Some("PLAIN")),
            ("sasl", Some("AGENC-PASSWORD,")),
            ("sts", Some("duration=1")),
        ] {
            let capability = CapabilitySpec::new(name, value);
            assert_eq!(capability, Err(CapError::InvalidValue), "{name} {value:?}");
        }
        for name in ["Batch", "agenc.ag/unknown", ""] {
            let capability = CapabilitySpec::new(name, None);
            assert_eq!(capability, Err(CapError::UnknownCapability), "{name}");
        }
    }

    #[test]
    fn an_offer_has_every_capability_once() {
        assert!(offer(&["setname", "batch"]).is_ok());
        let twice = offer(&["setname", "batch", "setname"]);
        assert_eq!(twice, Err(CapError::InvalidAdvertisement));
    }

    #[test]
    fn values_are_only_for_clients_that_know_version_302() -> TestResult {
        let offer = CapabilityProfile::new(vec![
            CapabilitySpec::new("agenc.ag/e2ee", Some("1"))?,
            CapabilitySpec::new("batch", None)?,
        ])?;
        let mut client = CapabilityState::default();
        assert_eq!(client.ls(true, &offer), ["agenc.ag/e2ee=1", "batch"]);
        assert_eq!(client.ls(false, &offer), ["agenc.ag/e2ee", "batch"]);
        Ok(())
    }

    #[test]
    fn a_client_that_knows_version_302_always_has_cap_notify() -> TestResult {
        let offer = offer(&["cap-notify", "batch"])?;
        let mut client = CapabilityState::default();
        client.ls(false, &offer);
        assert!(!client.enabled("cap-notify"));
        assert!(is_done(&client.request("cap-notify", &offer)));
        assert!(is_done(&client.request("-cap-notify", &offer)));
        assert!(!client.enabled("cap-notify"));

        client.ls(true, &offer);
        for _ in 0..2 {
            assert!(client.enabled("cap-notify"));
            assert!(!is_done(&client.request("-cap-notify", &offer)));
            client.ls(false, &offer);
        }
        Ok(())
    }

    #[test]
    fn a_request_is_carried_out_as_a_whole_or_not_at_all() -> TestResult {
        let offer = offer(&["batch", "labeled-response", "setname"])?;
        let mut client = CapabilityState::default();
        for request in [
            "setname unknown",
            "setname Batch",
            "setname batch=value",
            "setname -",
            "setname labeled-response",
            "setname \u{1}batch",
        ] {
            let tokens = request.split(' ').map(str::to_owned).collect();
            let refused = client.request(request, &offer);
            assert_eq!(refused, CapRequestReply::Nak(tokens));
            assert!(client.enabled_names().is_empty(), "{request}");
        }
        assert!(is_done(&client.request("labeled-response batch", &offer)));
        assert!(!is_done(&client.request("setname -batch", &offer)));
        assert_eq!(client.enabled_names(), ["labeled-response", "batch"]);
        let request = "setname -labeled-response -batch setname";
        assert!(is_done(&client.request(request, &offer)));
        assert_eq!(client.enabled_names(), ["setname"]);
        Ok(())
    }

    #[test]
    fn a_registration_waits_until_the_negotiation_ends() -> TestResult {
        let offer = offer(&["batch"])?;
        let begin: [fn(&mut CapabilityState, &CapabilityProfile); 2] = [
            |client, offer| drop(client.ls(true, offer)),
            |client, offer| drop(client.request("unknown", offer)),
        ];
        for begin in begin {
            let mut client = CapabilityState::default();
            assert!(!client.blocks_registration());
            begin(&mut client, &offer);
            assert!(client.blocks_registration());
            client.end()?;
            assert!(!client.blocks_registration());
            assert_eq!(client.end(), Err(CapError::InvalidState));
            begin(&mut client, &offer);
            assert!(client.blocks_registration());
        }
        // Whoever wants no capabilities can say so.
        CapabilityState::default().end()
    }

    #[test]
    fn a_long_offer_takes_several_lines() -> TestResult {
        let tokens = ["aa", "bb", "cc"].map(str::to_owned);
        let lines = |tokens: &[String], budget| -> Result<Vec<_>, CapError> {
            let lines = split_capability_lines(tokens, budget)?.into_iter();
            Ok(lines
                .map(|line| (line.capabilities, line.continuation))
                .collect())
        };
        let line = |text: &str, continues| (text.to_owned(), continues);
        assert_eq!(lines(&[], 0)?, [line("", false)]);
        assert_eq!(lines(&tokens, 8)?, [line("aa bb cc", false)]);
        let two = [line("aa bb", true), line("cc", false)];
        assert_eq!(lines(&tokens, 7)?, two);
        assert_eq!(lines(&tokens, 5)?, two);
        let three = [line("aa", true), line("bb", true), line("cc", false)];
        assert_eq!(lines(&tokens, 4)?, three);
        assert_eq!(lines(&tokens, 2)?, three);
        assert_eq!(lines(&tokens, 1), Err(CapError::LineBudget));
        Ok(())
    }
}
