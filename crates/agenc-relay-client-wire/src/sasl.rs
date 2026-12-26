//! Logging in with `AUTHENTICATE` (IRCv3 SASL), seen from the relay.
//!
//! There are three [mechanisms](LoginMechanism): a password is proved, a device proves itself, or
//! an account is created. Each has two messages of the client with an answer to each. What the
//! messages say is the business of the account service. This module watches the order and the
//! number of attempts, and cuts messages into lines. The time that a client has is that of its
//! registration.

use agenc_relay_types::LoginMechanism;
use zeroize::Zeroizing;

use crate::payload::{InvalidPayload, PayloadJoiner, split_payload};

/// A connection can start this many attempts.
pub const LOGIN_ATTEMPTS: u8 = 3;
/// Longest message of a client: a device that logs in with a new list of devices.
pub const MAX_LOGIN_MESSAGE_BYTES: usize = 16_384;

/// The numerics that end an attempt.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u16)]
pub enum SaslNumeric {
    /// `RPL_SASLSUCCESS`
    Success = 903,
    /// `ERR_SASLFAIL`
    Failed = 904,
    /// `ERR_SASLTOOLONG`
    TooLong = 905,
    /// `ERR_SASLABORTED`
    Aborted = 906,
    /// `ERR_SASLALREADY`
    Already = 907,
    /// `RPL_SASLMECHS`, followed by one that ends the attempt.
    Mechanisms = 908,
}

/// What the relay does next.
#[derive(Debug, Eq, PartialEq)]
pub enum SaslAction {
    /// Sends `AUTHENTICATE` with this parameter.
    Send(Zeroizing<String>),
    /// Asks the account service.
    Ask {
        /// Belongs to the answer too. An answer to an attempt that is over is dropped.
        attempt: u8,
        /// How the client logs in.
        mechanism: LoginMechanism,
        /// Whether this is the first of the two messages.
        first: bool,
        /// The message.
        message: Zeroizing<Vec<u8>>,
    },
    /// Sends `FAIL AUTHENTICATE UNAVAILABLE`: the account service cannot be reached.
    Unavailable,
    /// Sends this numeric.
    Numeric(SaslNumeric),
}

/// The answer of the account service.
#[derive(Debug, Eq, PartialEq)]
pub enum LoginAnswer {
    /// The first message is answered. The client continues.
    Continue(Vec<u8>),
    /// The client is logged in. An empty message is not sent.
    Accepted(Vec<u8>),
    /// The client is not logged in. The message says why, unless it is empty.
    Refused(Vec<u8>),
    /// The account service cannot be reached.
    Unavailable,
}

#[derive(Default)]
enum State {
    #[default]
    Idle,
    /// The client's turn.
    Receiving(Attempt, PayloadJoiner),
    /// The account service's turn.
    Asking(Attempt),
    LoggedIn,
}

#[derive(Clone, Copy)]
struct Attempt {
    mechanism: LoginMechanism,
    first: bool,
}

/// The logins of one connection.
#[derive(Default)]
pub(crate) struct SaslExchange {
    state: State,
    attempts: u8,
}

impl SaslExchange {
    /// Ends the attempt that is going on.
    pub(crate) fn abort(&mut self) -> Vec<SaslAction> {
        match self.state {
            State::Idle | State::LoggedIn => Vec::new(),
            State::Receiving(..) | State::Asking(_) => {
                self.state = State::Idle;
                vec![SaslAction::Numeric(SaslNumeric::Aborted)]
            }
        }
    }

    /// Takes the parameter of one `AUTHENTICATE`. `offered` is the value of the capability.
    pub(crate) fn receive(&mut self, parameter: &str, offered: &str) -> Vec<SaslAction> {
        match core::mem::take(&mut self.state) {
            State::LoggedIn => {
                self.state = State::LoggedIn;
                vec![SaslAction::Numeric(SaslNumeric::Already)]
            }
            State::Idle if parameter == "*" => vec![SaslAction::Numeric(SaslNumeric::Aborted)],
            State::Idle => self.start(parameter, offered),
            State::Receiving(..) | State::Asking(_) if parameter == "*" => {
                vec![SaslAction::Numeric(SaslNumeric::Aborted)]
            }
            State::Asking(_) => vec![SaslAction::Numeric(SaslNumeric::Failed)],
            State::Receiving(attempt, joiner) => self.collect(attempt, joiner, parameter),
        }
    }

    fn start(&mut self, name: &str, offered: &str) -> Vec<SaslAction> {
        let failed = SaslAction::Numeric(SaslNumeric::Failed);
        let mechanism = offered
            .split(',')
            .find(|offer| *offer == name)
            .and_then(LoginMechanism::parse);
        let Some(mechanism) = mechanism else {
            return vec![SaslAction::Numeric(SaslNumeric::Mechanisms), failed];
        };
        if self.attempts == LOGIN_ATTEMPTS {
            return vec![failed];
        }
        self.attempts += 1;
        let attempt = Attempt {
            mechanism,
            first: true,
        };
        self.state = State::Receiving(attempt, PayloadJoiner::new(MAX_LOGIN_MESSAGE_BYTES));
        vec![SaslAction::Send(Zeroizing::new("+".to_owned()))]
    }

    fn collect(
        &mut self,
        attempt: Attempt,
        mut joiner: PayloadJoiner,
        chunk: &str,
    ) -> Vec<SaslAction> {
        match joiner.push(chunk) {
            Err(InvalidPayload::TooLong) => vec![SaslAction::Numeric(SaslNumeric::TooLong)],
            Err(InvalidPayload::Malformed) => vec![SaslAction::Numeric(SaslNumeric::Failed)],
            Ok(None) => {
                self.state = State::Receiving(attempt, joiner);
                Vec::new()
            }
            Ok(Some(message)) => {
                self.state = State::Asking(attempt);
                vec![SaslAction::Ask {
                    attempt: self.attempts,
                    mechanism: attempt.mechanism,
                    first: attempt.first,
                    message,
                }]
            }
        }
    }

    /// Takes the answer to one [`SaslAction::Ask`].
    pub(crate) fn answer(&mut self, attempt: u8, answer: LoginAnswer) -> Vec<SaslAction> {
        let State::Asking(asking) = self.state else {
            return Vec::new();
        };
        if attempt != self.attempts {
            return Vec::new();
        }
        self.state = State::Idle;
        let (message, end) = match answer {
            LoginAnswer::Continue(message) if asking.first => {
                self.state = State::Receiving(
                    Attempt {
                        first: false,
                        ..asking
                    },
                    PayloadJoiner::new(MAX_LOGIN_MESSAGE_BYTES),
                );
                (message, None)
            }
            LoginAnswer::Accepted(message) if !asking.first => {
                self.state = State::LoggedIn;
                (message, Some(SaslNumeric::Success))
            }
            LoginAnswer::Refused(message) => (message, Some(SaslNumeric::Failed)),
            LoginAnswer::Continue(_) | LoginAnswer::Accepted(_) | LoginAnswer::Unavailable => {
                return vec![
                    SaslAction::Unavailable,
                    SaslAction::Numeric(SaslNumeric::Failed),
                ];
            }
        };
        let lines = if message.is_empty() && end.is_some() {
            Vec::new()
        } else {
            split_payload(&message)
        };
        lines
            .into_iter()
            .map(SaslAction::Send)
            .chain(end.map(SaslAction::Numeric))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIRST: &str = "Zmlyc3Q";
    const SECOND: &str = "c2Vjb25k";

    fn send(text: &str) -> SaslAction {
        SaslAction::Send(Zeroizing::new(text.to_owned()))
    }

    fn numeric(numeric: SaslNumeric) -> SaslAction {
        SaslAction::Numeric(numeric)
    }

    fn receive(exchange: &mut SaslExchange, parameter: &str) -> Vec<SaslAction> {
        exchange.receive(parameter, "AGENC-PASSWORD,AGENC-DEVICE,AGENC-CREATE")
    }

    /// An exchange whose first message is with the account service.
    fn asking(mechanism: LoginMechanism) -> SaslExchange {
        let mut exchange = SaslExchange::default();
        assert_eq!(receive(&mut exchange, mechanism.name()), [send("+")]);
        assert_eq!(
            receive(&mut exchange, FIRST),
            [SaslAction::Ask {
                attempt: 1,
                mechanism,
                first: true,
                message: Zeroizing::new(b"first".to_vec()),
            }]
        );
        exchange
    }

    #[test]
    fn every_mechanism_has_two_messages_and_two_answers() {
        for mechanism in LoginMechanism::ALL {
            let mut exchange = asking(mechanism);
            assert_eq!(
                exchange.answer(1, LoginAnswer::Continue(b"challenge".to_vec())),
                [send("Y2hhbGxlbmdl")]
            );
            assert_eq!(
                receive(&mut exchange, SECOND),
                [SaslAction::Ask {
                    attempt: 1,
                    mechanism,
                    first: false,
                    message: Zeroizing::new(b"second".to_vec()),
                }]
            );
            assert_eq!(
                exchange.answer(1, LoginAnswer::Accepted(b"welcome".to_vec())),
                [send("d2VsY29tZQ"), numeric(SaslNumeric::Success)]
            );
            assert_eq!(exchange.abort(), []);
            for _ in 0..2 {
                assert_eq!(
                    receive(&mut exchange, mechanism.name()),
                    [numeric(SaslNumeric::Already)]
                );
            }
        }
    }

    #[test]
    fn a_long_message_comes_in_several_lines() {
        let mut exchange = SaslExchange::default();
        receive(&mut exchange, "AGENC-CREATE");
        assert_eq!(receive(&mut exchange, &"A".repeat(8_192)), []);
        assert_eq!(
            receive(&mut exchange, "AAAA"),
            [SaslAction::Ask {
                attempt: 1,
                mechanism: LoginMechanism::Create,
                first: true,
                message: Zeroizing::new(vec![0; 6_147]),
            }]
        );
    }

    #[test]
    fn a_long_answer_is_cut_into_lines() {
        let mut exchange = asking(LoginMechanism::Device);
        let actions = exchange.answer(1, LoginAnswer::Continue(vec![0; 7_000]));
        assert_eq!(actions.len(), 2);
        assert_eq!(actions.first(), Some(&send(&"A".repeat(8_192))));
    }

    #[test]
    fn a_refusal_may_say_why() {
        for (reason, expected) in [
            ("", vec![numeric(SaslNumeric::Failed)]),
            ("why", vec![send("d2h5"), numeric(SaslNumeric::Failed)]),
        ] {
            let mut exchange = asking(LoginMechanism::Create);
            assert_eq!(
                exchange.answer(1, LoginAnswer::Refused(reason.into())),
                expected
            );
            assert_eq!(receive(&mut exchange, "AGENC-CREATE"), [send("+")]);
        }
    }

    #[test]
    fn a_device_hears_only_that_it_is_logged_in() {
        let mut exchange = asking(LoginMechanism::Device);
        exchange.answer(1, LoginAnswer::Continue(b"challenge".to_vec()));
        receive(&mut exchange, SECOND);
        assert_eq!(
            exchange.answer(1, LoginAnswer::Accepted(Vec::new())),
            [numeric(SaslNumeric::Success)]
        );
    }

    #[test]
    fn an_unreachable_account_service_is_reported() {
        let unavailable = [SaslAction::Unavailable, numeric(SaslNumeric::Failed)];
        for answer in [
            LoginAnswer::Unavailable,
            // The first message cannot log anybody in.
            LoginAnswer::Accepted(Vec::new()),
        ] {
            let mut exchange = asking(LoginMechanism::Password);
            assert_eq!(exchange.answer(1, answer), unavailable);
        }
    }

    #[test]
    fn an_answer_to_an_earlier_attempt_is_dropped() {
        let mut exchange = asking(LoginMechanism::Password);
        assert_eq!(receive(&mut exchange, "*"), [numeric(SaslNumeric::Aborted)]);
        assert_eq!(exchange.answer(1, LoginAnswer::Unavailable), []);
        receive(&mut exchange, "AGENC-PASSWORD");
        receive(&mut exchange, FIRST);
        assert_eq!(exchange.answer(1, LoginAnswer::Continue(Vec::new())), []);
        assert_eq!(
            exchange.answer(2, LoginAnswer::Continue(Vec::new())),
            [send("+")]
        );
    }

    #[test]
    fn a_connection_has_three_attempts() {
        let mut exchange = SaslExchange::default();
        for _ in 0..LOGIN_ATTEMPTS {
            assert_eq!(receive(&mut exchange, "AGENC-DEVICE"), [send("+")]);
            assert_eq!(exchange.abort(), [numeric(SaslNumeric::Aborted)]);
            assert_eq!(exchange.abort(), []);
        }
        assert_eq!(
            receive(&mut exchange, "AGENC-DEVICE"),
            [numeric(SaslNumeric::Failed)]
        );
    }

    #[test]
    fn everything_out_of_order_ends_the_attempt() {
        let mut exchange = SaslExchange::default();
        assert_eq!(
            receive(&mut exchange, "PLAIN"),
            [
                numeric(SaslNumeric::Mechanisms),
                numeric(SaslNumeric::Failed)
            ]
        );
        assert_eq!(
            exchange.receive("AGENC-CREATE", "AGENC-PASSWORD"),
            [
                numeric(SaslNumeric::Mechanisms),
                numeric(SaslNumeric::Failed)
            ]
        );
        assert_eq!(receive(&mut exchange, "*"), [numeric(SaslNumeric::Aborted)]);
        receive(&mut exchange, "AGENC-CREATE");
        assert_eq!(
            receive(&mut exchange, &"A".repeat(8_193)),
            [numeric(SaslNumeric::TooLong)]
        );
        receive(&mut exchange, "AGENC-CREATE");
        assert_eq!(
            receive(&mut exchange, "not+base64url"),
            [numeric(SaslNumeric::Failed)]
        );
        let mut exchange = asking(LoginMechanism::Create);
        assert_eq!(
            receive(&mut exchange, FIRST),
            [numeric(SaslNumeric::Failed)]
        );
        assert_eq!(exchange.answer(1, LoginAnswer::Unavailable), []);
    }
}
