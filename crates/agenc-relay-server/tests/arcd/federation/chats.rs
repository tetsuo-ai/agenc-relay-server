//! Encrypted chats of people on two edges, while an edge or the coordinator is away for a moment.

// If a phone is missing, the test has to fail anyway.
#![allow(clippy::indexing_slicing)]

use agenc_relay_conversations::identity::ConversationId;
use agenc_relay_conversations::message::Comparison;
use agenc_relay_conversations::policy::ConversationPolicy;
use agenc_relay_conversations::service::{Failure, Operation as _, Send};
use agenc_relay_testkit::chats::Heard;

use super::relay::run_relayed;
use crate::chats::{hear, wait_for_a_change};
use crate::support::{Friend, Member, Network, TestResult, now, run_network};

/// Longer than a link lasts without a sign of life. The wire is cut before.
const FOR_EVER: u64 = 60_000;

/// Somebody on edge A and somebody on edge B who talk with each other.
fn two_people(network: &Network) -> TestResult<(Friend, Friend, ConversationId)> {
    let mut ann = Friend::with_phones(&network.edge_a, "ann", 1)?;
    let mut bob = Friend::with_phones(&network.edge_b, "bob", 1)?;
    let (me, you) = (ann.principal(), bob.principal());
    let talk = ConversationPolicy::direct(network.coordinator.network_id, me, you);
    let id = ann.phones[0].create(&talk)?;
    ann.phones[0].add(id, you)?;
    wait_for_a_change(&mut bob.phones[0])?;
    bob.phones[0].catch_up(id)?;
    Ok((ann, bob, id))
}

/// What the others hear when the first phone of somebody says this.
fn text(speaker: &Friend, text: &str) -> Heard {
    let device = speaker.phones[0].phone.device();
    Heard::Text(device, text.to_owned(), Comparison::Same)
}

/// A client cannot know what became of a request that has no answer. It finds out in the log.
#[test]
fn a_link_that_breaks_loses_no_message_and_repeats_none() -> TestResult {
    run_relayed(|network, wire, _nodes| {
        let (mut ann, mut bob, id) = two_people(network)?;

        // The first message does not reach the coordinator.
        wire.hold_outbound(FOR_EVER);
        let message = ann.phones[0].phone.say(id, "lost", now()?);
        ann.phones[0].post(message)?;
        wire.cut(network)?;
        let answer = Send::decode_answer(&ann.phones[0].answer()?)?;
        assert_eq!(answer, Err(Failure::Unavailable));
        bob.phones[0].say(id, "Are you there?")?;
        // Without a link the edge does not make anybody wait.
        let message = ann.phones[0].phone.say(id, "refused", now()?);
        assert_eq!(ann.phones[0].ask(&message)?, Err(Failure::Unavailable));
        wire.hold_outbound(0);
        wire.mend(network, || Ok(()))?;
        wait_for_a_change(&mut ann.phones[0])?;
        assert_eq!(
            ann.phones[0].catch_up(id)?,
            [text(&bob, "Are you there?")],
            "nothing of Ann is in the log"
        );

        // The answer to the second one does not come back.
        wire.hold_inbound(FOR_EVER);
        let message = ann.phones[0].phone.say(id, "Yes", now()?);
        ann.phones[0].post(message)?;
        assert_eq!(hear(&mut bob.phones[0])?, text(&ann, "Yes"));
        wire.cut(network)?;
        let answer = Send::decode_answer(&ann.phones[0].answer()?)?;
        assert_eq!(answer, Err(Failure::Unavailable));
        wire.hold_inbound(0);
        wire.mend(network, || Ok(()))?;
        wait_for_a_change(&mut ann.phones[0])?;
        assert_eq!(ann.phones[0].catch_up(id)?, [Heard::Own]);

        // The connections of both have lasted.
        ann.phones[0].say(id, "Good")?;
        assert_eq!(hear(&mut bob.phones[0])?, text(&ann, "Good"));
        bob.phones[0].say(id, "Bye")?;
        assert_eq!(hear(&mut ann.phones[0])?, text(&bob, "Bye"));
        Ok(())
    })
}

/// The people stay connected to their edges and need not log in again.
#[test]
fn chats_go_on_after_the_coordinator_was_away() -> TestResult {
    run_network(|network, nodes| {
        let (mut ann, mut bob, id) = two_people(network)?;
        ann.phones[0].say(id, "before")?;
        assert_eq!(hear(&mut bob.phones[0])?, text(&ann, "before"));
        nodes.daemon(Member::Coordinator).kill()?;
        nodes.start_member(network, Member::Coordinator)?;
        for friend in [&mut ann, &mut bob] {
            wait_for_a_change(&mut friend.phones[0])?;
        }
        bob.phones[0].say(id, "after")?;
        assert_eq!(hear(&mut ann.phones[0])?, text(&bob, "after"));
        ann.phones[0].say(id, "again")?;
        assert_eq!(hear(&mut bob.phones[0])?, text(&ann, "again"));
        Ok(())
    })
}
