//! What each request does.
#![forbid(unsafe_code)]

use agenc_relay_conversations::policy::ConversationPolicy;
use agenc_relay_conversations::service::{Event, Fetch, Notice};

use super::compared::Compared;
use super::desk::TestResult;
use crate::test_support::FIXTURE_NETWORK;

#[tokio::test]
async fn two_people_talk() -> TestResult {
    let mut relays = Compared::new()?;
    let mut ann = relays.add_member(1, 1).await?;
    let bob = relays.add_member(2, 1).await?;
    let now = relays.now();

    let policy = ConversationPolicy::direct(
        FIXTURE_NETWORK,
        ann.person.principal(),
        bob.person.principal(),
    );
    let (id, create) = ann.phones[0].create(&policy, now);
    let created = relays.ask(&ann.phones[0], &create).await??;
    assert_eq!(created.conversation, id);
    assert_eq!(
        relays.take_notices(&bob.phones[0]).last(),
        Some(&Notice::Changed)
    );

    let hello = ann.phones[0].say(id, "hello", now);
    let accepted = relays.ask(&ann.phones[0], &hello).await??;
    assert_eq!((accepted.sequence, accepted.accepted_at), (1, now));
    let fetch = Fetch {
        conversation: id,
        after: 0,
    };
    let fetched = relays.ask(&ann.phones[0], &fetch).await??;
    assert_eq!(fetched.entries.len(), 1);
    assert!(matches!(fetched.entries[0].event, Event::Message(_)));
    relays.sweep_all().await?;
    relays.desk.check(false)?;
    relays.restart().await
}
