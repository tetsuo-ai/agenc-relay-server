//! Ann's client uses another MLS library than Bob's client and the relay.

use agenc_relay_conversations::identity::ConversationId;
use agenc_relay_conversations::message::Comparison;
use agenc_relay_conversations::policy::ConversationPolicy;
use agenc_relay_conversations::service::FindChannel;
use agenc_relay_interop::{Member, Party, Plan};
use agenc_relay_testkit::chats::{Heard, open_channel};

use super::hear;
use crate::support::{
    Friend, NodeFixture, OnlinePhone, Places, TestResult, failure, on_a_node_and_on_an_edge,
};

#[test]
fn clients_with_different_mls_libraries_talk() -> TestResult {
    on_a_node_and_on_an_edge(|place| {
        let mut ann = Friend::<Member>::with_devices(place.here, "ann", 2)?;
        let mut bob = Friend::with_phones(place.elsewhere, "bob", 2)?;
        chat_directly(place, &mut ann, &mut bob)?;
        let id = meet_in_a_channel(place, "#ann", &mut ann, &mut bob)?;
        be_away(place.elsewhere, &mut bob, &mut ann, id)?;
        let id = meet_in_a_channel(place, "#bob", &mut bob, &mut ann)?;
        be_away(place.here, &mut ann, &mut bob, id)
    })
}

/// One of them creates the conversation and adds all other phones.
fn chat_directly<P: Party, Q: Party>(
    place: &Places<'_>,
    one: &mut Friend<P>,
    other: &mut Friend<Q>,
) -> TestResult {
    let (me, you) = (one.principal(), other.principal());
    let talk = ConversationPolicy::direct(place.owner.network_id, me, you);
    let id = one.phones[0].create(&talk)?;
    for principal in [me, you] {
        one.phones[0].add(id, principal)?;
    }
    one.phones[1].catch_up(id)?;
    for phone in &mut other.phones {
        phone.catch_up(id)?;
    }
    talk_all(one, other, id)
}

/// The first phone of the guest enters by itself, and the host adds the second one.
fn meet_in_a_channel<P: Party, Q: Party>(
    place: &Places<'_>,
    name: &str,
    host: &mut Friend<P>,
    guest: &mut Friend<Q>,
) -> TestResult<ConversationId> {
    let (me, you) = (host.principal(), guest.principal());
    let channel = open_channel(name, &[me]);
    let channel = ConversationPolicy::channel(place.owner.network_id, channel);
    let id = host.phones[0].create(&channel)?;
    host.phones[0].add(id, me)?;
    host.phones[1].catch_up(id)?;

    let name = name.to_owned();
    let found = guest.phones[0].ask(&FindChannel { name })??;
    assert_eq!((found.conversation, found.accounts), (id, 1));
    guest.phones[0].join(id)?;
    host.phones[0].catch_up(id)?;
    host.phones[0].add(id, you)?;
    guest.phones[1].catch_up(id)?;
    talk_all(host, guest, id)?;
    Ok(id)
}

/// The second phone of somebody is offline while the others go on. Then it reads what it has
/// missed.
fn be_away<P: Party, Q: Party>(
    node: &NodeFixture,
    sleeper: &mut Friend<P>,
    other: &mut Friend<Q>,
    id: ConversationId,
) -> TestResult {
    let mut asleep = sleeper.phones.pop().ok_or_else(|| failure("no phone"))?;
    asleep.catch_up(id)?;
    asleep.client.quit("asleep")?;
    let first = &mut other.phones[0];
    first.say(id, "Are you there?")?;
    first.commit(id, &Plan::default())?;
    first.say(id, "Hello?")?;
    let speaker = first.phone.device();
    let heard = |text: &str| Heard::Text(speaker, text.to_owned(), Comparison::Same);
    let missed = [heard("Are you there?"), Heard::Changed, heard("Hello?")];

    let awake = sleeper.connect(node, asleep.phone)?;
    assert_eq!(awake.catch_up(id)?, missed);
    talk_all(sleeper, other, id)
}

/// Every phone says something that all others hear.
fn talk_all<P: Party, Q: Party>(
    one: &mut Friend<P>,
    other: &mut Friend<Q>,
    id: ConversationId,
) -> TestResult {
    for phone in 0..2 {
        speak(one, phone, other, id)?;
        speak(other, phone, one, id)?;
    }
    Ok(())
}

fn speak<P: Party, Q: Party>(
    speaker: &mut Friend<P>,
    phone: usize,
    other: &mut Friend<Q>,
    id: ConversationId,
) -> TestResult {
    let online = &mut speaker.phones[phone];
    online.catch_up(id)?;
    online.say(id, "Good evening")?;
    let expected = Heard::Text(
        online.phone.device(),
        "Good evening".to_owned(),
        Comparison::Same,
    );
    for (number, online) in speaker.phones.iter_mut().enumerate() {
        if number != phone {
            wait_for(online, &expected)?;
        }
    }
    for online in &mut other.phones {
        wait_for(online, &expected)?;
    }
    Ok(())
}

fn wait_for(online: &mut OnlinePhone<impl Party>, expected: &Heard) -> TestResult {
    while hear(online)? != *expected {}
    Ok(())
}
