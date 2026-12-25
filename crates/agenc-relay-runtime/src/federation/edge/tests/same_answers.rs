//! From the answers a client cannot tell whether it talks to a single node, to the coordinator of
//! a network or to an edge: the same commands bring the same lines everywhere.
#![forbid(unsafe_code)]

mod crowds;
mod failures;
mod long_texts;
mod masks;
mod rates;
mod scripts;
mod slow_readers;
mod stage;

use std::collections::BTreeMap;
use std::fmt::Write as _;

use stage::{Cast, Exchange, Seats, play};

use super::TestResult;

const EVERYTHING: &[&str] = &[
    "message-tags batch labeled-response echo-message standard-replies message-ids server-time \
     account-tag account-notify away-notify setname extended-join invite-notify",
    "multi-prefix userhost-in-names draft/chathistory agenc.ag/account-controls \
     agenc.ag/channel-controls",
];

/// Clients that know nothing but the plain protocol.
const PLAIN: Cast = Cast {
    capabilities: &[],
    accounts: false,
};
/// Clients that ask for everything.
const FULL: Cast = Cast {
    capabilities: EVERYTHING,
    accounts: false,
};
const ACCOUNTS: Cast = Cast {
    capabilities: EVERYTHING,
    accounts: true,
};

/// Plays the script everywhere. Every line has to be the same as on a single node.
async fn assert_same_answers(cast: &'static Cast, script: &'static [&'static str]) -> TestResult {
    let (node, coordinator, edge, amy_on_edge, bob_on_edge) = tokio::try_join!(
        Box::pin(play(Seats::Node, cast, script)),
        Box::pin(play(Seats::Coordinator, cast, script)),
        Box::pin(play(Seats::Edge, cast, script)),
        Box::pin(play(Seats::AmyOnEdge, cast, script)),
        Box::pin(play(Seats::BobOnEdge, cast, script)),
    )?;
    let networks = [
        (Seats::Coordinator, coordinator),
        (Seats::Edge, edge),
        (Seats::AmyOnEdge, amy_on_edge),
        (Seats::BobOnEdge, bob_on_edge),
    ];
    assert_same(&node, &networks)
}

/// Lists every line of the others that is not among those that are expected, and the other way
/// round.
fn assert_same(expected: &[Exchange], others: &[(Seats, Vec<Exchange>)]) -> TestResult {
    let mut report = String::new();
    for (index, expected) in expected.iter().enumerate() {
        let mut faults: BTreeMap<String, Vec<Seats>> = BTreeMap::new();
        for (seats, exchanges) in others {
            let heard = exchanges.get(index).ok_or("a step is missing")?;
            for fault in differences(expected, heard)? {
                faults.entry(fault).or_default().push(*seats);
            }
        }
        for (fault, seats) in faults {
            writeln!(report, "\n{:?} {seats:?}{fault}", expected.step)?;
        }
    }
    assert!(report.is_empty(), "{report}");
    Ok(())
}

/// The lines that only one of the two plays has, or both plays if only the order differs.
fn differences(expected: &Exchange, heard: &Exchange) -> TestResult<Vec<String>> {
    let mut faults = Vec::new();
    for (who, there, here) in [
        ("amy", &expected.amy, &heard.amy),
        ("bob", &expected.bob, &heard.bob),
        ("the visitor", &expected.visitor, &heard.visitor),
    ] {
        if there == here {
            continue;
        }
        let mut fault = format!("\n  {who}");
        let (missing, extra) = (without(there, here), without(here, there));
        let (missing, extra) = if missing.is_empty() && extra.is_empty() {
            (there.iter().collect(), here.iter().collect())
        } else {
            (missing, extra)
        };
        for line in missing {
            write!(fault, "\n    - {line}")?;
        }
        for line in extra {
            write!(fault, "\n    + {line}")?;
        }
        faults.push(fault);
    }
    Ok(faults)
}

fn without<'a>(lines: &'a [String], others: &[String]) -> Vec<&'a String> {
    let mut others: Vec<&String> = others.iter().collect();
    lines
        .iter()
        .filter(|line| match others.iter().position(|other| other == line) {
            Some(index) => {
                others.remove(index);
                false
            }
            None => true,
        })
        .collect()
}

#[tokio::test]
async fn plain_clients_hear_the_same_about_channels() -> TestResult {
    assert_same_answers(&PLAIN, scripts::CHANNELS).await
}

#[tokio::test]
async fn clients_with_every_capability_hear_the_same_about_channels() -> TestResult {
    assert_same_answers(&FULL, scripts::CHANNELS).await
}

#[tokio::test]
async fn plain_clients_hear_the_same_about_channels_of_others() -> TestResult {
    assert_same_answers(&PLAIN, scripts::CHANNELS_OF_OTHERS).await
}

#[tokio::test]
async fn clients_with_every_capability_hear_the_same_about_channels_of_others() -> TestResult {
    assert_same_answers(&FULL, scripts::CHANNELS_OF_OTHERS).await
}

#[tokio::test]
async fn plain_clients_hear_the_same_messages() -> TestResult {
    assert_same_answers(&PLAIN, scripts::MESSAGES).await
}

#[tokio::test]
async fn clients_with_every_capability_hear_the_same_messages() -> TestResult {
    assert_same_answers(&FULL, scripts::MESSAGES).await
}

#[tokio::test]
async fn plain_clients_hear_the_same_about_people() -> TestResult {
    assert_same_answers(&PLAIN, scripts::PEOPLE).await
}

#[tokio::test]
async fn clients_with_every_capability_hear_the_same_about_people() -> TestResult {
    assert_same_answers(&FULL, scripts::PEOPLE).await
}

#[tokio::test]
async fn clients_with_accounts_hear_the_same() -> TestResult {
    assert_same_answers(&ACCOUNTS, scripts::ACCOUNTS).await
}

#[tokio::test]
async fn clients_without_accounts_hear_the_same_about_accounts() -> TestResult {
    assert_same_answers(&FULL, scripts::ACCOUNTS).await
}

#[tokio::test]
async fn plain_clients_hear_the_same_about_lines_that_no_client_may_send() -> TestResult {
    assert_same_answers(&PLAIN, scripts::FAULTS).await
}

#[tokio::test]
async fn clients_with_every_capability_hear_the_same_about_lines_that_no_client_may_send()
-> TestResult {
    assert_same_answers(&FULL, scripts::FAULTS).await
}

#[tokio::test]
async fn plain_clients_hear_the_same_from_those_who_come_and_go() -> TestResult {
    assert_same_answers(&PLAIN, scripts::VISITS).await
}

#[tokio::test]
async fn clients_with_every_capability_hear_the_same_from_those_who_come_and_go() -> TestResult {
    assert_same_answers(&FULL, scripts::VISITS).await
}

#[tokio::test]
async fn somebody_who_arrives_hears_the_same() -> TestResult {
    assert_same_answers(&PLAIN, scripts::ARRIVALS).await
}

#[test]
fn the_scripts_use_every_command() {
    let scripts = [
        scripts::CHANNELS,
        scripts::CHANNELS_OF_OTHERS,
        scripts::MESSAGES,
        scripts::PEOPLE,
        scripts::ACCOUNTS,
        scripts::VISITS,
    ];
    let lines: Vec<&str> = scripts
        .concat()
        .iter()
        .filter_map(|step| step.split_once(": "))
        .flat_map(|(_, lines)| lines.split('\n'))
        .collect();
    for command in agenc_relay_types::CLIENT_COMMANDS {
        let uses = |line: &&str| line.split(' ').any(|word| word == *command);
        assert!(lines.iter().any(uses), "{command}");
    }
}
