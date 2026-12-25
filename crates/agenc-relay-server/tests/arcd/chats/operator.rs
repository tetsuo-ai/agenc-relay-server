//! What an operator sees of the encrypted chats and can do about them.

use agenc_relay_conversations::policy::ConversationPolicy;
use agenc_relay_testkit::chats::open_channel;

use super::wait_for_a_change;
use crate::support::{
    AdminClient, Friend, Places, TestResult, assert_contains, on_a_node_and_on_an_edge,
};

/// The channel does not come back, and somebody else can take its name.
#[test]
fn an_operator_closes_an_encrypted_channel() -> TestResult {
    on_a_node_and_on_an_edge(an_operator_acts)
}

fn an_operator_acts(place: &Places<'_>) -> TestResult {
    let network = place.owner.network_id;
    let mut ann = Friend::with_phones(place.here, "ann", 1)?;
    let mut bob = Friend::with_phones(place.elsewhere, "bob", 1)?;
    let channel = open_channel("#talk", &[ann.principal()]);
    let channel = ConversationPolicy::channel(network, channel);
    let id = ann.phones[0].create(&channel)?;
    bob.phones[0].join(id)?;
    ann.phones[0].catch_up(id)?;
    ann.phones[0].say(id, "Hello")?;

    let mut operator = AdminClient::connect(place.owner)?;
    let figures = operator.stats("CONVERSATIONS")?;
    for (name, value) in [("encrypted_channels", 1), ("devices_with_key_packages", 2)] {
        assert!(figures.contains(&(name.to_owned(), value)), "{figures:?}");
    }
    let shown = operator.command("SHOW CHANNEL #talk")?;
    assert_contains(&shown, "NOTE SHOW VALUE devices 2")?;

    let token = operator.request_confirmation("CHANNEL CLOSE #talk :nobody leads it")?;
    operator.confirm(token)?;
    for phone in ann.phones.iter_mut().chain(&mut bob.phones) {
        wait_for_a_change(phone)?;
        assert_eq!(phone.state(id)?, None);
    }
    let channel = open_channel("#talk", &[bob.principal()]);
    bob.phones[0].create(&ConversationPolicy::channel(network, channel))?;
    Ok(())
}
