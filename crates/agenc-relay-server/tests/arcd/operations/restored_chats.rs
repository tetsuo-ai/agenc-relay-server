//! The encrypted chats of a relay that is restored. A backup has neither their messages nor their
//! groups.

use agenc_relay_conversations::identity::ConversationId;
use agenc_relay_conversations::policy::ConversationPolicy;
use agenc_relay_conversations::service::{Failure, FindChannel};
use agenc_relay_testkit::chats::{Heard, open_channel};

use super::restore::{RestoreKind, restore_node, write_backup};
use crate::support::{Friend, NodeFixture, OnlinePhone, TestResult, now, start_node};

/// The first of two people starts a conversation, and both say something in it.
fn talk<'a>(
    mut from: &'a mut OnlinePhone,
    mut to: &'a mut OnlinePhone,
    policy: &ConversationPolicy,
) -> TestResult<ConversationId> {
    let id = from.create(policy)?;
    from.add(id, to.phone.device().principal)?;
    for said in ["hello", "hi"] {
        to.catch_up(id)?;
        from.say(id, said)?;
        let heard = to.catch_up(id)?;
        let is_heard = matches!(&heard[..], [Heard::Text(_, text, _)] if text == said);
        assert!(is_heard, "{heard:?}");
        (from, to) = (to, from);
    }
    Ok(id)
}

/// The relay still knows which conversations there were at the time of the backup, and who took
/// part. Whoever may do so starts them again with the same people.
#[test]
fn the_chats_of_a_restored_relay_start_again() -> TestResult {
    let node = NodeFixture::standalone()?;
    let mut daemon = start_node(&node)?;
    let mut ann = Friend::with_phones(&node, "ann", 1)?;
    let mut bob = Friend::with_phones(&node, "bob", 1)?;
    let channel = |name| {
        let channel = open_channel(name, &[ann.principal()]);
        ConversationPolicy::channel(node.network_id, channel)
    };
    let direct = ConversationPolicy::direct(node.network_id, ann.principal(), bob.principal());
    let (news, later) = (channel("#news"), channel("#later"));
    let mut known = Vec::new();
    for policy in [direct, news] {
        let id = talk(&mut ann.phones[0], &mut bob.phones[0], &policy)?;
        known.push((id, policy));
    }
    daemon.shut_down(&node, "for a backup")?;
    let backup = write_backup(&node, "chats.backup")?;
    daemon = start_node(&node)?;
    ann.reconnect(&node)?;
    bob.reconnect(&node)?;
    let unknown = talk(&mut ann.phones[0], &mut bob.phones[0], &later)?;
    daemon.shut_down(&node, "for the restore")?;
    restore_node(&node, &backup, RestoreKind::Disaster)?;
    daemon = start_node(&node)?;
    ann.reconnect(&node)?;
    bob.reconnect(&node)?;

    // What was started after the backup is gone.
    assert_eq!(ann.phones[0].state(unknown)?, None);
    for (old, policy) in known {
        for friend in [&mut ann, &mut bob] {
            let online = &mut friend.phones[0];
            let state = online.state(old)?;
            assert!(state.is_some_and(|state| state.frozen));
            let message = online.phone.say(old, "lost", now()?);
            assert_eq!(online.ask(&message)?, Err(Failure::Frozen));
        }
        let new = talk(&mut ann.phones[0], &mut bob.phones[0], &policy)?;
        assert_eq!(bob.phones[0].state(old)?, None);
        let is_current = bob.phones[0].state(new)?.is_some_and(|state| !state.frozen);
        assert!(is_current);
    }
    let find = FindChannel {
        name: "#news".to_owned(),
    };
    let found = bob.phones[0].ask(&find)??;
    assert_eq!(found.accounts, 2);
    daemon.shut_down(&node, "tested")
}
