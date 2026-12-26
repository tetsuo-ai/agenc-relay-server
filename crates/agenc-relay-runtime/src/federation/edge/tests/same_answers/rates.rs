//! A client gets as much done over an edge as with the relay that keeps the state, and hears the same
//! when it asks for more.
#![forbid(unsafe_code)]

use agenc_relay_config::{RateKey, RateSpec, RateTable};

use super::stage::{Cast, Exchange, Seats, play_with};
use super::{ACCOUNTS, PLAIN, TestResult, assert_same};
use crate::test_support::generous_rates;

/// Rates of which only one runs out in a test: after `burst`, for an hour.
fn only(kind: RateKey, burst: u64) -> RateTable {
    generous_rates().with(kind, RateSpec::new(1, 3_600, burst))
}

/// Plays the script everywhere. It has to go like on a single node, where `accepted` of the lines
/// do what they say and `refused` are answered with a refusal.
async fn assert_same_rates(
    rates: RateTable,
    cast: &'static Cast,
    script: &'static [&'static str],
    [accepted, refused]: [(&str, usize); 2],
) -> TestResult {
    let play = |seats| Box::pin(play_with(rates, seats, cast, script));
    let (node, coordinator, edge, amy_on_edge, bob_on_edge) = tokio::try_join!(
        play(Seats::Node),
        play(Seats::Coordinator),
        play(Seats::Edge),
        play(Seats::AmyOnEdge),
        play(Seats::BobOnEdge),
    )?;
    for (words, times) in [accepted, refused] {
        assert_eq!(count(&node, words), times, "{words}");
    }
    let networks = [
        (Seats::Coordinator, coordinator),
        (Seats::Edge, edge),
        (Seats::AmyOnEdge, amy_on_edge),
        (Seats::BobOnEdge, bob_on_edge),
    ];
    assert_same(&node, &networks)
}

/// How many lines with these words the two clients hear.
fn count(exchanges: &[Exchange], words: &str) -> usize {
    let lines = exchanges
        .iter()
        .flat_map(|exchange| exchange.amy.iter().chain(&exchange.bob));
    lines.filter(|line| line.contains(words)).count()
}

#[tokio::test]
async fn a_guest_sends_as_many_messages_from_every_relay() -> TestResult {
    let script = &[
        "amy: PRIVMSG bob :hi\nPRIVMSG bob :hi\nPRIVMSG bob :hi\nPRIVMSG bob :hi",
        "amy: PRIVMSG bob :hi\nPRIVMSG #marks :hi\nPRIVMSG bob,eve :hi\nNOTICE bob :hi",
    ];
    let heard = [(" PRIVMSG bob :hi", 4), (" 263 amy PRIVMSG ", 3)];
    assert_same_rates(only(RateKey::GuestMessage, 4), &PLAIN, script, heard).await
}

#[tokio::test]
async fn a_user_with_an_account_sends_as_many_messages_from_every_relay() -> TestResult {
    // Amy hears an echo of every message that is sent.
    let script = &[
        "amy: PRIVMSG bob :hi\nPRIVMSG bob :hi\nPRIVMSG bob :hi\nPRIVMSG bob :hi",
        "bob: PRIVMSG amy :hi",
    ];
    let heard = [(" PRIVMSG bob :hi", 6), ("FAIL PRIVMSG SERVER_BUSY", 1)];
    let rates = only(RateKey::AccountMessage, 3);
    assert_same_rates(rates, &ACCOUNTS, script, heard).await
}

#[tokio::test]
async fn the_messages_of_a_channel_count_together_on_all_relays() -> TestResult {
    // Those outside do not count, whatever they send.
    let script = &[
        "amy: JOIN #busy",
        "bob: PRIVMSG #busy :hi\nPRIVMSG #busy :hi\nPRIVMSG #busy :hi\nPRIVMSG #busy :hi",
        "bob: JOIN #busy",
        "amy: PRIVMSG #busy :hi\nPRIVMSG #busy :hi\nPRIVMSG #busy :hi",
        "bob: PRIVMSG #busy :hi\nPRIVMSG #busy :hi\nPRIVMSG #busy :hi",
        "amy: PRIVMSG #busy :hi",
        "amy: PRIVMSG #marks :hi",
    ];
    let heard = [(" PRIVMSG #busy :hi", 4), (" PRIVMSG :", 3)];
    let rates = only(RateKey::ChannelMessage, 4);
    assert_same_rates(rates, &PLAIN, script, heard).await
}

#[tokio::test]
async fn a_client_asks_as_many_expensive_questions_on_every_relay() -> TestResult {
    // Everybody has asked for the names of #marks at the beginning.
    let script = &[
        "amy: WHOIS bob\nLIST\nWHO bob\nNAMES #marks\nWHOWAS bob",
        "amy: MODE #marks\nTOPIC #marks\nLUSERS",
        "bob: WHOIS amy",
    ];
    let heard = [(" 318 amy bob :", 1), (" 263 amy ", 3)];
    let rates = only(RateKey::ExpensiveQuery, 2);
    assert_same_rates(rates, &PLAIN, script, heard).await
}

#[tokio::test]
async fn a_guest_tries_as_many_channel_keys_on_every_relay() -> TestResult {
    // A JOIN that is refused as a whole tries none. Amy is in one channel from the beginning.
    let script = &[
        "bob: JOIN #locked\nMODE #locked +k the-key-of-it",
        "amy: JOIN #locked,#locked wrong-key-1,wrong-key-2\nJOIN #locked wrong-key-3",
        "amy: JOIN #open,#locked,#also wrong-key-4,the-key-of-it,wrong-key-5\nPART #locked",
        "amy: JOIN #locked the-key-of-it\nJOIN #locked\nJOIN #locked,#also the-key-of-it",
    ];
    let heard = [(" 366 amy #", 4), (" 437 amy #", 3)];
    let rates = only(RateKey::ChannelKeyAttempt, 3);
    assert_same_rates(rates, &PLAIN, script, heard).await
}

#[tokio::test]
async fn a_user_with_an_account_tries_as_many_channel_keys_on_every_relay() -> TestResult {
    let script = &[
        "bob: JOIN #locked\nMODE #locked +k the-key-of-it",
        "amy: JOIN #a,#locked,#b wrong-key-1,wrong-key-2,wrong-key-3\nJOIN #c",
        "bob: JOIN #d,#e wrong-key-4,wrong-key-5",
    ];
    let heard = [(" 475 amy #locked :", 1), ("FAIL JOIN SERVER_BUSY #", 1)];
    let rates = only(RateKey::ChannelKeyAttempt, 2);
    assert_same_rates(rates, &ACCOUNTS, script, heard).await
}

/// All connections of a test come from one address.
#[tokio::test]
async fn the_guests_of_one_address_have_their_attempts_together() -> TestResult {
    let script = &[
        "bob: JOIN #locked\nMODE #locked +k the-key-of-it",
        "amy: JOIN #locked wrong-key-1\nJOIN #locked wrong-key-2",
        "bob: JOIN #one,#two wrong-key-3,wrong-key-4",
    ];
    let rates = only(RateKey::ChannelKeyAttempt, 3);
    for seats in [Seats::Node, Seats::Coordinator, Seats::Edge] {
        let exchanges = Box::pin(play_with(rates, seats, &PLAIN, script)).await?;
        assert_eq!(count(&exchanges, " 366 bob #one "), 1);
        assert_eq!(count(&exchanges, " 437 bob #two "), 1);
    }
    Ok(())
}

#[tokio::test]
async fn a_client_sends_as_many_commands_to_every_relay() -> TestResult {
    let script = &[
        "amy: AWAY :1\nAWAY\nNONSENSE\nTIME\nMODE #marks\nAWAY :2",
        "amy: AWAY :3\nTIME\nLIST\nPART #marks\nMODE amy\nJOIN #x",
        "bob: AWAY :4",
    ];
    let heard = [(" 306 ", 4), (" 263 amy ", 5)];
    let rates = only(RateKey::RegisteredCommand, 10);
    assert_same_rates(rates, &PLAIN, script, heard).await
}
