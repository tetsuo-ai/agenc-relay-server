#![forbid(unsafe_code)]
#![no_main]

//! The sealed messages between a client and the account service.
//!
//! The first byte selects one of the four steps and says what the rest is: the content of a
//! request, the content of an answer, or sealed bytes of either as they stand. Contents are filled
//! up with zeros and sealed here, so that what a cheating client or relay could have sealed
//! reaches the parser. Each message has one content: what is read is written again byte for byte.

use agenc_relay_auth::{ACCOUNT_ANSWER_BYTES, ACCOUNT_REQUEST_BYTES, AccountRequest, AccountStep};
use agenc_relay_crypto::{Reply, SealingKey, open, seal};
use agenc_relay_types::NetworkId;
use libfuzzer_sys::fuzz_target;

const NETWORK: NetworkId = NetworkId::from_bytes([1; 32]);
const CONTENT_BYTES: usize = 512;
const STEPS: [(AccountStep, &str); 4] = [
    (AccountStep::CreateStart, "create start"),
    (AccountStep::CreateFinish, "create finish"),
    (AccountStep::LoginStart, "login start"),
    (AccountStep::LoginFinish, "login finish"),
];
/// An element of the group in which passwords are proved: its base point.
const ELEMENT: [u8; 32] = [
    0xe2, 0xf2, 0xae, 0x0a, 0x6a, 0xbc, 0x4e, 0x71, 0xa8, 0x84, 0xa9, 0x61, 0xc5, 0x00, 0x51, 0x5f,
    0x58, 0xe3, 0x0b, 0x6a, 0xa5, 0x82, 0xdd, 0x8d, 0xb6, 0xa6, 0x59, 0x45, 0xe0, 0x8d, 0x2d, 0x76,
];

fuzz_target!(|data: &[u8]| {
    let Some((&selector, input)) = data.split_first() else {
        return;
    };
    let (step, name) = STEPS[usize::from(selector % 4)];
    let exchange = Exchange {
        step,
        name,
        key: SealingKey::from_bytes([7; 32]),
    };
    match selector / 4 % 3 {
        0 => exchange.check_request(&filled(input, CONTENT_BYTES)),
        1 => exchange.check_answer(&filled(input, CONTENT_BYTES)),
        _ => exchange.check_sealed(input),
    }
});

fn filled(input: &[u8], length: usize) -> Vec<u8> {
    let mut bytes = input.to_vec();
    bytes.resize(length, 0);
    bytes
}

struct Exchange {
    step: AccountStep,
    name: &'static str,
    key: SealingKey,
}

impl Exchange {
    fn context(&self, direction: &str) -> Vec<u8> {
        let label = format!("agenc-chat account {} {direction} v1", self.name);
        [label.as_bytes(), NETWORK.as_bytes()].concat()
    }

    fn seal(&self, content: &[u8]) -> (Vec<u8>, Reply) {
        let recipient = self.key.public_key().expect("a public key");
        seal(&recipient, &self.context("request"), content).expect("a sealed request")
    }

    fn open(&self, sealed: &[u8]) -> (Vec<u8>, Reply) {
        let (content, reply) =
            open(&self.key, &self.context("request"), sealed).expect("the content of a request");
        (content.to_vec(), reply)
    }

    fn check_request(&self, content: &[u8]) {
        let (sealed, _) = self.seal(content);
        let Ok((request, _)) = AccountRequest::open(NETWORK, self.step, &self.key, &sealed) else {
            return;
        };
        let recipient = self.key.public_key().expect("a public key");
        let (sealed, _) = request.seal(NETWORK, &recipient).expect("a sealed request");
        assert_eq!(self.open(&sealed).0, content);
    }

    fn check_answer(&self, content: &[u8]) {
        // The client asks and gets the content as the answer.
        let (sealed, reply) = self.seal(&self.valid_request());
        let (request, responder) =
            AccountRequest::open(NETWORK, self.step, &self.key, &sealed).expect("a valid request");
        let recipient = self.key.public_key().expect("a public key");
        let (sealed, opener) = request.seal(NETWORK, &recipient).expect("a sealed request");
        let context = self.context("answer");
        let answer = self.open(&sealed).1.seal(&context, content);
        let Ok(answer) = opener.open(&answer.expect("a sealed answer")) else {
            return;
        };
        // The account service gives the same answer.
        let sealed = responder.answer(&answer).expect("a sealed answer");
        let written = reply.open(&context, &sealed).expect("an opened answer");
        assert_eq!(*written, content);
    }

    /// Nobody seals anything by chance.
    fn check_sealed(&self, input: &[u8]) {
        let request = filled(input, ACCOUNT_REQUEST_BYTES);
        assert!(AccountRequest::open(NETWORK, self.step, &self.key, &request).is_err());
        assert!(AccountRequest::open(NETWORK, self.step, &self.key, input).is_err());

        let (sealed, _) = self.seal(&self.valid_request());
        let (request, _) =
            AccountRequest::open(NETWORK, self.step, &self.key, &sealed).expect("a valid request");
        let recipient = self.key.public_key().expect("a public key");
        let (_, opener) = request.seal(NETWORK, &recipient).expect("a sealed request");
        assert!(opener.open(&filled(input, ACCOUNT_ANSWER_BYTES)).is_err());
    }

    /// The shortest content of a request of this step.
    fn valid_request(&self) -> Vec<u8> {
        let login = b"\x03abc".as_slice();
        let content = match self.step {
            AccountStep::CreateStart => [login, &ELEMENT].concat(),
            AccountStep::CreateFinish => [[2; 16].as_slice(), &ELEMENT, &[3; 192]].concat(),
            AccountStep::LoginStart => [login, &ELEMENT, &[4; 32], &ELEMENT].concat(),
            AccountStep::LoginFinish => [5; 80].to_vec(),
        };
        filled(&content, CONTENT_BYTES)
    }
}
