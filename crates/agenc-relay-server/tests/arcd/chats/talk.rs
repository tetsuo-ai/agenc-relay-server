//! What people do with the encrypted chats every day.

use agenc_relay_conversations::message::Comparison;
use agenc_relay_conversations::policy::ConversationPolicy;
use agenc_relay_conversations::service::{FindChannel, Leave, Sync};
use agenc_relay_testkit::chats::{Heard, open_channel};

use super::{hear, wait_for_a_change};
use crate::support::{
    Friend, Places, TestResult, assert_contains, now, on_a_node_and_on_an_edge, user,
};

#[test]
fn what_one_phone_says_all_others_hear() -> TestResult {
    on_a_node_and_on_an_edge(all_phones_talk)
}

fn all_phones_talk(place: &Places<'_>) -> TestResult {
    let mut ann = Friend::with_phones(place.here, "ann", 2)?;
    let mut bob = Friend::with_phones(place.elsewhere, "bob", 1)?;
    let (me, you) = (ann.principal(), bob.principal());
    let talk = ConversationPolicy::direct(place.owner.network_id, me, you);
    let id = ann.phones[0].create(&talk)?;
    for principal in [me, you] {
        ann.phones[0].add(id, principal)?;
    }
    // Whoever is added hears of it and enters.
    let mut phones: Vec<_> = ann.phones.iter_mut().chain(&mut bob.phones).collect();
    for phone in phones.iter_mut().skip(1) {
        wait_for_a_change(phone)?;
        assert!(phone.state(id)?.is_some_and(|state| state.welcome));
        phone.catch_up(id)?;
    }

    let texts = ["Hello", "\u{4f60}\u{597d}", &"long ".repeat(3_000)];
    for (number, text) in texts.into_iter().enumerate() {
        phones[number].say(id, text)?;
        let speaker = phones[number].phone.device();
        for phone in &mut phones {
            let expected = if phone.phone.device() == speaker {
                // The relay does not send it back. The phone finds it in the log.
                phone.catch_up(id)?;
                continue;
            } else {
                Heard::Text(speaker, text.to_owned(), Comparison::Same)
            };
            assert_eq!(hear(phone)?, expected);
        }
    }
    Ok(())
}

/// Somebody with twelve phones comes into a channel. Changes of its group are large then.
#[test]
fn a_channel_is_found_and_entered_with_many_phones() -> TestResult {
    on_a_node_and_on_an_edge(many_phones_enter)
}

fn many_phones_enter(place: &Places<'_>) -> TestResult {
    let mut ann = Friend::with_phones(place.elsewhere, "ann", 1)?;
    let mut bob = Friend::with_phones(place.here, "bob", 12)?;
    let you = bob.principal();
    let channel = open_channel("#talk", &[ann.principal()]);
    let channel = ConversationPolicy::channel(place.owner.network_id, channel);
    let id = ann.phones[0].create(&channel)?;

    let find = FindChannel {
        name: "#talk".to_owned(),
    };
    let first = &mut bob.phones[0];
    let found = first.ask(&find)??;
    assert_eq!((found.conversation, found.accounts), (id, 1));
    first.join(id)?;
    assert_eq!(hear(&mut ann.phones[0])?, Heard::Changed);
    // The other eleven do not have to enter one by one.
    first.add(id, you)?;
    assert_eq!(hear(&mut ann.phones[0])?, Heard::Changed);
    for phone in bob.phones.iter_mut().skip(1) {
        phone.catch_up(id)?;
    }
    ann.phones[0].say(id, "Hello")?;
    let expected = Heard::Text(
        ann.phones[0].phone.device(),
        "Hello".to_owned(),
        Comparison::Same,
    );
    for phone in &mut bob.phones {
        assert_eq!(phone.catch_up(id)?.last(), Some(&expected));
    }

    // One of them leaves for all.
    bob.phones[5].ask(&Leave { conversation: id })??;
    assert_eq!(hear(&mut ann.phones[0])?, Heard::Left(you.account));
    for phone in &mut bob.phones {
        assert_eq!(phone.state(id)?, None);
    }
    Ok(())
}

/// Nobody can talk in clear where others believe that they are among themselves.
#[test]
fn an_encrypted_channel_has_its_name_for_itself() -> TestResult {
    on_a_node_and_on_an_edge(|place| {
        let mut ann = Friend::with_phones(place.here, "ann", 1)?;
        let channel = open_channel("#talk", &[ann.principal()]);
        let channel = ConversationPolicy::channel(place.owner.network_id, channel);
        ann.phones[0].create(&channel)?;
        for (nickname, node) in [("bob", place.here), ("carol", place.elsewhere)] {
            let mut guest = user(node, nickname, "batch standard-replies")?;
            let answer = guest.send_until("JOIN #Talk", "JOIN")?;
            assert_contains(&answer, " FAIL JOIN E2EE_REQUIRED #Talk :")?;
        }
        Ok(())
    })
}

/// The same connection carries the ordinary chat.
#[test]
fn large_objects_do_not_hold_up_the_ordinary_chat() -> TestResult {
    on_a_node_and_on_an_edge(|place| {
        let mut ann = Friend::with_phones(place.here, "ann", 1)?;
        let phone = &mut ann.phones[0];
        phone.client.join("#room")?;
        let packages = phone.phone.packages(30, true, now()?);
        phone.post(packages)?;
        let answer = phone.client.send_until("NAMES #room", " 366 ")?;
        assert_contains(&answer, " 353 ")
    })
}

#[test]
fn a_client_that_loses_count_of_its_requests_is_told_so() -> TestResult {
    on_a_node_and_on_an_edge(|place| {
        let mut ann = Friend::with_phones(place.here, "ann", 1)?;
        let lines = ann.phones[0]
            .client
            .send_until("CONV 100 1 0 :AA", "ERROR")?;
        let reason = lines.last().and_then(|line| line.split_once(" ERROR :"));
        let expected = "A CONV line is broken or out of turn";
        assert_eq!(reason.map(|(_, reason)| reason), Some(expected));
        ann.reconnect(place.here)?;
        ann.phones[0].ask(&Sync {})??;
        Ok(())
    })
}
