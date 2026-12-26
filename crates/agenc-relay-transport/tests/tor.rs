#![forbid(unsafe_code)]

//! What a program and Tor say to each other before a connection. The test plays Tor.

use std::error::Error;

use agenc_relay_transport::{TorError, connect_through_tor};
use agenc_relay_types::{EntropyError, EntropySource};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _, duplex};

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

const HOST: &str = "a.onion";
/// Tor takes the login, and there is a connection.
const YES: &[u8] = b"\x05\x02\x01\x00\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00";

/// Gives 1 for all bytes that are asked for together, then 2 and so on.
struct Counter(u8);

impl EntropySource for Counter {
    fn fill_exact(&mut self, destination: &mut [u8]) -> Result<(), EntropyError> {
        self.0 = self.0.checked_add(1).ok_or(EntropyError::Unavailable)?;
        destination.fill(self.0);
        Ok(())
    }
}

/// What becomes of a request for a connection.
struct Asked {
    result: Result<(), TorError>,
    /// What the program has said to Tor.
    said: Vec<u8>,
    /// What it has not read.
    rest: Vec<u8>,
}

/// Asks for a connection to a host. All that Tor answers is there from the start.
async fn ask(entropy: &mut Counter, host: &str, answers: &[u8]) -> TestResult<Asked> {
    let (mut program, mut tor) = duplex(1_024);
    tor.write_all(answers).await?;
    tor.shutdown().await?;
    let result = connect_through_tor(&mut program, entropy, host, 6697).await;
    let (mut said, mut rest) = (Vec::new(), Vec::new());
    program.read_to_end(&mut rest).await?;
    drop(program);
    tor.read_to_end(&mut said).await?;
    Ok(Asked { result, said, rest })
}

fn greeting() -> Vec<u8> {
    vec![5, 1, 2]
}

fn login(user: u8, password: u8) -> Vec<u8> {
    [&[1, 32][..], &[user; 32], &[32], &[password; 32]].concat()
}

fn request() -> Vec<u8> {
    b"\x05\x01\x00\x03\x07a.onion\x1a\x29".to_vec()
}

#[tokio::test]
async fn the_way_leads_to_the_host_and_every_connection_has_a_login_of_its_own() -> TestResult {
    let mut entropy = Counter(0);
    let addresses = [
        &b"\x01\x00\x00\x00\x00"[..],
        &[4; 17],
        b"\x03\x05a.b.c",
        b"\x03\x00",
    ];
    for address in addresses {
        let answers = [b"\x05\x02\x01\x00\x05\x00\x00", address, b"\x00\x00hello"].concat();
        let (user, password) = (entropy.0 + 1, entropy.0 + 2);
        let asked = ask(&mut entropy, HOST, &answers).await?;
        assert_eq!(asked.result, Ok(()));
        let expected = [greeting(), login(user, password), request()].concat();
        assert_eq!(asked.said, expected);
        assert_eq!(asked.rest, b"hello");
    }
    Ok(())
}

/// Another program learns neither the login nor the host.
#[tokio::test]
async fn a_program_that_answers_otherwise_is_not_tor() -> TestResult {
    let nothing_more = greeting();
    let and_the_login = [greeting(), login(1, 2)].concat();
    let and_the_host = [greeting(), login(1, 2), request()].concat();
    for (answers, said) in [
        (&[4, 2][..], &nothing_more),
        (&[5, 0], &nothing_more),
        (&[5, 0xff], &nothing_more),
        (&[5, 2, 1, 1], &and_the_login),
        (&[5, 2, 5, 0], &and_the_login),
        (&[5, 2, 1, 0, 4, 0, 0, 1], &and_the_host),
        (&[5, 2, 1, 0, 5, 0, 0, 2], &and_the_host),
    ] {
        let asked = ask(&mut Counter(0), HOST, answers).await?;
        assert_eq!(asked.result, Err(TorError::NotTor), "{answers:?}");
        assert_eq!(&asked.said, said, "{answers:?}");
    }
    Ok(())
}

#[tokio::test]
async fn tor_says_that_it_cannot_reach_the_host() -> TestResult {
    for reason in 1..=u8::MAX {
        let asked = ask(&mut Counter(0), HOST, &[5, 2, 1, 0, 5, reason, 0, 1]).await?;
        assert_eq!(asked.result, Err(TorError::Unreachable), "{reason}");
    }
    Ok(())
}

#[tokio::test]
async fn the_connection_to_tor_can_break_off_at_any_time() -> TestResult {
    assert_eq!(ask(&mut Counter(0), HOST, YES).await?.result, Ok(()));
    for end in 0..YES.len() {
        let asked = ask(&mut Counter(0), HOST, &YES[..end]).await?;
        assert_eq!(asked.result, Err(TorError::Io), "{end}");
    }
    Ok(())
}

#[tokio::test]
async fn nothing_is_said_without_random_bytes_or_with_a_name_that_is_too_long() -> TestResult {
    let long = "a".repeat(255);
    assert_eq!(ask(&mut Counter(0), &long, YES).await?.result, Ok(()));
    let too_long = "a".repeat(256);
    for (entropy, host, expected) in [
        (Counter(u8::MAX - 1), HOST, TorError::NoEntropy),
        (Counter(0), &too_long, TorError::Unreachable),
    ] {
        let mut entropy = entropy;
        let asked = ask(&mut entropy, host, YES).await?;
        assert_eq!(asked.result, Err(expected));
        assert_eq!(asked.said, b"");
    }
    Ok(())
}
