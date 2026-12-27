#![forbid(unsafe_code)]

//! The lines of events: what several clients read alike is written once, and each client reads all
//! of its lines in their order.

use super::*;
use crate::budget::MemoryBudget;
use crate::connection::ClientSink;
use crate::purpose::ListenerPurpose;
use crate::state_core::fanout;
use crate::state_core::inbox::SourceAddressKey;
use crate::sync::Arc;
use crate::test_support::{FrameSink, StateCoreFixture, TestResult};
use agenc_relay_types::Nickname;

#[path = "notifications.rs"]
mod notifications;

fn edge() -> EdgeFederation {
    EdgeFederation::new(super::super::EdgeConfig {
        network_id: agenc_relay_types::NetworkId::from_bytes([1; 32]),
        server_id: agenc_relay_types::ServerId::from_bytes([2; 16]),
        server_name: "edge.example".into(),
        incarnation: agenc_relay_types::ServerIncarnation::from_bytes([3; 16]),
        coordinator: crate::federation::PeerIdentity::new(
            agenc_relay_types::ServerId::from_bytes([4; 16]),
            "hub.example",
            [5; 32],
            [6; 32],
        ),
    })
}

fn open_sink(context: &mut StateCoreContext, sequence: usize) -> TestResult<Arc<FrameSink>> {
    let generation = ConnectionGeneration::new(u64::try_from(sequence)?);
    let sink = FrameSink::new(generation, true);
    context.sessions_mut().open(
        generation,
        ListenerPurpose::ClientTls,
        SourceAddressKey::onion_listener(),
        Arc::clone(&sink) as Arc<dyn crate::connection::ClientSink>,
    )?;
    Ok(sink)
}

const SENDER: &str = "sender!u-aaaaaaaaaa@h-bbbbbbbbbbbbbbbb.invalid";

fn message(body: &str) -> TestResult<WireMessage> {
    Ok(WireMessage::new(SENDER, "PRIVMSG", &["#wide"], Some(body))?)
}

/// The line of [`message`].
fn heard(body: &str) -> String {
    format!(":{SENDER} PRIVMSG #wide :{body}")
}

#[tokio::test]
async fn a_line_for_as_many_clients_as_possible_is_written_once() -> TestResult {
    let mut fixture = StateCoreFixture::new(vec![1; 256])?;
    let context = fixture.context_mut()?;
    let mut collected = EventFanout::default();
    let mut sinks = Vec::new();
    for sequence in 1..=MAX_FANOUT_TARGETS {
        let sink = open_sink(context, sequence)?;
        collected.append(context, sink.generation(), vec![message("one event")?])?;
        sinks.push(sink);
    }
    let request = collected.finish()?;
    assert_eq!(request.target_count(), MAX_FANOUT_TARGETS);
    assert_eq!(request.frame_count(), 1);
    let budget = MemoryBudget::new(512 * 1_024 * 1_024);
    let reserved = fanout::reserve(&request, &budget)?;
    assert_eq!(reserved.reserved_sinks(), MAX_FANOUT_TARGETS);
    assert!(sinks.iter().all(|sink| sink.lines().is_empty()));
    assert_eq!(reserved.commit(), []);
    for sink in sinks {
        assert_eq!(sink.lines(), [heard("one event")]);
    }
    Ok(())
}

#[tokio::test]
async fn each_client_reads_all_of_its_lines_in_their_order() -> TestResult {
    let mut fixture = StateCoreFixture::new(vec![1; 256])?;
    let context = fixture.context_mut()?;
    let first = open_sink(context, 1)?;
    let second = open_sink(context, 2)?;
    let mut collected = EventFanout::default();
    collected.append(
        context,
        first.generation(),
        vec![message("A")?, message("B")?],
    )?;
    collected.append(
        context,
        second.generation(),
        vec![message("B")?, message("A")?],
    )?;
    collected.append(context, first.generation(), vec![message("A")?])?;
    collected.append(context, second.generation(), vec![message("A")?])?;
    let request = collected.finish()?;
    let budget = MemoryBudget::new(1_024 * 1_024);
    fanout::reserve(&request, &budget)?.commit();
    assert_eq!(first.lines(), ["A", "B", "A"].map(heard));
    assert_eq!(second.lines(), ["B", "A", "A"].map(heard));
    Ok(())
}

#[tokio::test]
async fn a_client_reads_only_the_tags_that_are_for_it() -> TestResult {
    let mut fixture = StateCoreFixture::new(vec![1; 256])?;
    let context = fixture.context_mut()?;
    let tagged = open_sink(context, 1)?;
    let untagged = open_sink(context, 2)?;
    let mut tagged_message = message("one event")?;
    tagged_message.add_server_tag("account", Some("public-label"))?;
    let mut collected = EventFanout::default();
    collected.append(context, tagged.generation(), vec![tagged_message])?;
    collected.append(context, untagged.generation(), vec![message("one event")?])?;
    let request = collected.finish()?;
    assert_eq!(request.frame_count(), 2);
    let budget = MemoryBudget::new(1_024 * 1_024);
    fanout::reserve(&request, &budget)?.commit();
    let line = heard("one event");
    assert_eq!(tagged.lines(), [format!("@account=public-label {line}")]);
    assert_eq!(untagged.lines(), [line]);
    Ok(())
}

#[test]
fn a_line_comes_from_the_public_cloak_of_a_user_or_from_the_edge() -> TestResult {
    let public_cloak = agenc_relay_testkit::deterministic_cloak(9)?;
    let source = SourceView {
        user_id: UserId::from_bytes([9; 16]),
        nickname: Nickname::parse("remote")?,
        public_cloak,
        account_label: None,
    };
    let expected = format!(
        "remote!u-{}@h-{}.invalid",
        std::str::from_utf8(public_cloak.user_component())?,
        std::str::from_utf8(public_cloak.host_component())?,
    );
    assert_eq!(prefix(&source)?, expected);
    let actor = ActorView(Some(source));
    let edge = edge();
    assert_eq!(actor_prefix(&edge, &actor)?, expected);
    assert_eq!(actor_prefix(&edge, &ActorView(None))?, "edge.example");
    Ok(())
}
