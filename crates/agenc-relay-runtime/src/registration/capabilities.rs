//! What this node offers its clients with `CAP`.

use agenc_relay_client_wire::{
    CapLine, CapabilityProfile, CapabilitySpec, MAX_NICKNAME_BYTES, MAX_SERVER_NAME_BYTES,
    MAX_TRADITIONAL_LINE_BYTES, WireMessage, split_capability_lines,
};
use agenc_relay_config::RegistrationPolicy;
use agenc_relay_types::LoginMechanism;

use super::{ConnectionState, RegistrationRouter};
use crate::RuntimeError;
use crate::purpose::ListenerPurpose;
use crate::state_core::StateCoreContext;
use crate::sync::Arc;

/// Clients that came in with TLS shall not try without it for a year.
const STS_VALUE: &str = "duration=31536000";
/// The tokens of one line. With the longest names in front of them it has 512 bytes.
const TOKEN_BYTES_PER_LINE: usize = MAX_TRADITIONAL_LINE_BYTES
    - ":".len()
    - MAX_SERVER_NAME_BYTES
    - " CAP ".len()
    - MAX_NICKNAME_BYTES
    - " LS * :\r\n".len();

/// The offers of this node. A connection keeps the one that it was opened with.
pub(super) struct ClientCapabilities {
    tls: Offers,
    onion: Offers,
}

/// A reload can change whether accounts can be created here.
struct Offers {
    with_creation: Arc<CapabilityProfile>,
    without_creation: Arc<CapabilityProfile>,
}

impl ClientCapabilities {
    pub(super) fn new(has_history: bool) -> Result<Self, RuntimeError> {
        let offers = |purpose| -> Result<Offers, RuntimeError> {
            let offer = |registration| core_capabilities(registration, purpose, has_history);
            Ok(Offers {
                with_creation: Arc::new(offer(RegistrationPolicy::Open)?),
                without_creation: Arc::new(offer(RegistrationPolicy::Closed)?),
            })
        };
        Ok(Self {
            tls: offers(ListenerPurpose::ClientTls)?,
            onion: offers(ListenerPurpose::ClientOnion)?,
        })
    }

    /// The offer for a new connection. Only listeners for clients have one.
    pub(super) fn offer(
        &self,
        purpose: ListenerPurpose,
        registration: RegistrationPolicy,
    ) -> Option<Arc<CapabilityProfile>> {
        let offers = match purpose {
            ListenerPurpose::ClientTls | ListenerPurpose::ClientWss => &self.tls,
            ListenerPurpose::ClientOnion => &self.onion,
            ListenerPurpose::Federation
            | ListenerPurpose::AdminLocal
            | ListenerPurpose::AdminTls => return None,
        };
        let offer = match registration {
            RegistrationPolicy::Open | RegistrationPolicy::Invite => &offers.with_creation,
            RegistrationPolicy::Closed => &offers.without_creation,
        };
        Some(Arc::clone(offer))
    }
}

impl RegistrationRouter {
    /// The answer to one `CAP` command. A client that asked for version 302 can read an answer of
    /// several lines.
    pub(super) fn capability_lines(
        &self,
        context: &StateCoreContext,
        state: &ConnectionState,
        subcommand: &str,
        multiline: bool,
        tokens: &[String],
    ) -> Result<Vec<WireMessage>, RuntimeError> {
        let lines = if multiline {
            split_capability_lines(tokens, TOKEN_BYTES_PER_LINE)
                .map_err(|_| RuntimeError::InvalidValue)?
        } else {
            vec![CapLine {
                continuation: false,
                capabilities: tokens.join(" "),
            }]
        };
        lines
            .iter()
            .map(|line| {
                let middle = [self.target(context, state), subcommand, "*"];
                let (middle, _) = middle.split_at(if line.continuation { 3 } else { 2 });
                let prefix = &self.config.server_prefix;
                WireMessage::new(prefix, "CAP", middle, Some(&line.capabilities))
                    .map_err(|_| RuntimeError::InvalidValue)
            })
            .collect()
    }
}

/// Everything that a listener offers its clients.
pub(crate) fn core_capabilities(
    registration: RegistrationPolicy,
    purpose: ListenerPurpose,
    has_history: bool,
) -> Result<CapabilityProfile, RuntimeError> {
    let mechanisms: Vec<&str> = LoginMechanism::ALL
        .iter()
        .filter(|mechanism| {
            **mechanism != LoginMechanism::Create || registration != RegistrationPolicy::Closed
        })
        .map(|mechanism| mechanism.name())
        .collect();
    let mechanisms = mechanisms.join(",");
    let mut offered = vec![
        ("account-notify", None),
        ("account-tag", None),
        ("away-notify", None),
        ("batch", None),
        ("cap-notify", None),
        ("echo-message", None),
        ("extended-join", None),
        ("invite-notify", None),
        ("labeled-response", None),
        ("message-ids", None),
        ("message-tags", None),
        ("multi-prefix", None),
        ("sasl", Some(mechanisms.as_str())),
        ("server-time", None),
        ("setname", None),
        ("standard-replies", None),
        ("userhost-in-names", None),
        ("utf8only", None),
        ("agenc.ag/privacy", Some("v1")),
        ("agenc.ag/account-controls", Some("v1")),
        ("agenc.ag/channel-controls", Some("v1")),
        ("agenc.ag/e2ee", Some("1")),
    ];
    match purpose {
        ListenerPurpose::ClientTls | ListenerPurpose::ClientWss => {
            offered.push(("sts", Some(STS_VALUE)));
        }
        // An onion address needs no certificate that a client could ask for next time.
        ListenerPurpose::ClientOnion => {}
        ListenerPurpose::Federation | ListenerPurpose::AdminLocal | ListenerPurpose::AdminTls => {
            return Err(RuntimeError::InvalidValue);
        }
    }
    if has_history {
        offered.push(("draft/chathistory", None));
    }
    let offered = offered
        .into_iter()
        .map(|(name, value)| CapabilitySpec::new(name, value))
        .collect::<Result<_, _>>()
        .map_err(|_| RuntimeError::InvalidValue)?;
    CapabilityProfile::new(offered).map_err(|_| RuntimeError::InvalidValue)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn value<'a>(profile: &'a CapabilityProfile, name: &str) -> Option<&'a str> {
        profile
            .capabilities()
            .iter()
            .find(|capability| capability.name() == name)
            .and_then(CapabilitySpec::value)
    }

    #[test]
    fn an_offer_depends_on_the_listener_and_on_who_may_create_an_account()
    -> Result<(), RuntimeError> {
        let offers = ClientCapabilities::new(false)?;
        for purpose in ListenerPurpose::ALL {
            let is_for_clients = matches!(
                purpose,
                ListenerPurpose::ClientTls
                    | ListenerPurpose::ClientWss
                    | ListenerPurpose::ClientOnion
            );
            for (policy, mechanisms) in [
                (
                    RegistrationPolicy::Open,
                    "AGENC-PASSWORD,AGENC-DEVICE,AGENC-CREATE",
                ),
                (
                    RegistrationPolicy::Invite,
                    "AGENC-PASSWORD,AGENC-DEVICE,AGENC-CREATE",
                ),
                (RegistrationPolicy::Closed, "AGENC-PASSWORD,AGENC-DEVICE"),
            ] {
                let offer = offers.offer(purpose, policy);
                assert_eq!(offer.is_some(), is_for_clients);
                let Some(offer) = offer else { continue };
                assert_eq!(value(&offer, "sasl"), Some(mechanisms));
                assert_eq!(value(&offer, "agenc.ag/e2ee"), Some("1"));
                let has_sts = purpose != ListenerPurpose::ClientOnion;
                assert_eq!(value(&offer, "sts"), has_sts.then_some(STS_VALUE));
            }
        }
        Ok(())
    }

    /// Not every client can read an answer of several lines.
    #[test]
    fn all_names_fit_into_one_line() -> Result<(), RuntimeError> {
        let everything =
            core_capabilities(RegistrationPolicy::Open, ListenerPurpose::ClientTls, true)?;
        let names: Vec<&str> = everything
            .capabilities()
            .iter()
            .map(CapabilitySpec::name)
            .collect();
        assert!(names.join(" ").len() <= TOKEN_BYTES_PER_LINE);
        Ok(())
    }

    #[test]
    fn history_is_offered_only_where_the_network_keeps_it() -> Result<(), RuntimeError> {
        for has_history in [false, true] {
            let offer = core_capabilities(
                RegistrationPolicy::Open,
                ListenerPurpose::ClientTls,
                has_history,
            )?;
            assert_eq!(offer.contains("draft/chathistory"), has_history);
        }
        Ok(())
    }
}
