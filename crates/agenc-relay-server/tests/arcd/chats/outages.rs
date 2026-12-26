//! A relay that ends without warning.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread;
use std::time::Duration;

use agenc_relay_conversations::client::Edit;
use agenc_relay_conversations::identity::ConversationId;
use agenc_relay_conversations::policy::ConversationPolicy;
use agenc_relay_conversations::service::Failure;
use agenc_relay_testkit::chats::{Dice, Heard};

use crate::support::{
    Friend, NodeFixture, OnlinePhone, TestResult, failure, now, start_node, wait_until,
};

/// How often the relay ends.
const ENDS: usize = 6;

/// A phone and what it knows of a conversation.
struct Talker<'a> {
    online: &'a mut OnlinePhone,
    id: ConversationId,
    /// The texts that the relay has accepted from it, with their numbers.
    said: BTreeMap<u64, String>,
    heard: BTreeMap<u64, Heard>,
    /// How many texts the relay has accepted since its last start.
    accepted: &'a AtomicUsize,
}

impl Talker<'_> {
    /// Says one thing after the other and changes the group now and then, until the connection
    /// ends.
    fn talk(&mut self) -> TestResult {
        for number in 0.. {
            let text = format!("{number}");
            let message = self.online.phone.say(self.id, &text, now()?);
            match self.online.ask(&message)? {
                Ok(accepted) => {
                    self.said.insert(accepted.sequence, text);
                    self.accepted.fetch_add(1, Ordering::SeqCst);
                }
                Err(Failure::Stale { .. }) => self.catch_up()?,
                Err(other) => return Err(failure(format!("a message: {other:?}"))),
            }
            if number % 4 == 3 {
                let commit = self.online.phone.commit(self.id, Edit::default(), now()?)?;
                match self.online.ask(&commit)? {
                    Ok(_) => {}
                    Err(Failure::Stale { .. }) => self.online.phone.discard(self.id),
                    Err(other) => return Err(failure(format!("a commit: {other:?}"))),
                }
                self.catch_up()?;
            }
        }
        Ok(())
    }

    fn catch_up(&mut self) -> TestResult {
        loop {
            let first = self.online.phone.position(self.id) + 1;
            let heard = self.online.read_next(self.id)?;
            if heard.is_empty() {
                return Ok(());
            }
            self.heard.extend((first..).zip(heard));
        }
    }
}

/// Both sides read the same log afterwards, with everything that the relay has accepted.
#[test]
fn what_a_relay_has_accepted_survives_its_end() -> TestResult {
    let node = NodeFixture::standalone()?;
    let mut daemon = start_node(&node)?;
    let mut people = [
        Friend::with_phones(&node, "ann", 1)?,
        Friend::with_phones(&node, "bob", 1)?,
    ];
    let [me, you] = [people[0].principal(), people[1].principal()];
    let talk = ConversationPolicy::direct(node.network_id, me, you);
    let id = people[0].phones[0].create(&talk)?;
    people[0].phones[0].add(id, you)?;
    people[1].phones[0].catch_up(id)?;

    let mut records = [(); 2].map(|()| (BTreeMap::new(), BTreeMap::new()));
    let mut dice = Dice(now()?);
    for _ in 0..ENDS {
        let pause = Duration::from_millis(u64::try_from(dice.roll(500))?);
        let is_over = AtomicBool::new(false);
        let accepted = [const { AtomicUsize::new(0) }; 2];
        thread::scope(|scope| -> TestResult {
            let talkers = people.iter_mut().zip(&mut records).zip(&accepted);
            let talkers: Vec<_> = talkers
                .map(|((friend, (said, heard)), accepted)| {
                    let mut talker = Talker {
                        online: &mut friend.phones[0],
                        id,
                        said: std::mem::take(said),
                        heard: std::mem::take(heard),
                        accepted,
                    };
                    let is_over = &is_over;
                    scope.spawn(move || {
                        let end = talker.talk();
                        assert!(is_over.load(Ordering::SeqCst), "{end:?}");
                        (*said, *heard) = (talker.said, talker.heard);
                    })
                })
                .collect();
            let both_talk = wait_until("both phones have said something", || {
                Ok(accepted
                    .iter()
                    .all(|count| count.load(Ordering::SeqCst) > 1))
            });
            thread::sleep(pause);
            is_over.store(true, Ordering::SeqCst);
            daemon.kill()?;
            for talker in talkers {
                talker.join().map_err(|_| failure("a phone gave up"))?;
            }
            both_talk
        })?;
        daemon = start_node(&node)?;
        for (friend, (_, heard)) in people.iter_mut().zip(&mut records) {
            friend.reconnect(&node)?;
            let mut talker = Talker {
                online: &mut friend.phones[0],
                id,
                said: BTreeMap::new(),
                heard: std::mem::take(heard),
                accepted: &AtomicUsize::new(0),
            };
            // Whether the last commit was accepted is in the log.
            talker.catch_up()?;
            *heard = talker.heard;
            friend.phones[0].phone.discard(id);
        }
    }

    // The one who came back first has not read what the other one did after that.
    for (friend, (_, heard)) in people.iter_mut().zip(&mut records) {
        let phone = &mut friend.phones[0];
        let first = phone.phone.position(id) + 1;
        heard.extend((first..).zip(phone.catch_up(id)?));
    }
    let [(ann_said, ann_heard), (bob_said, bob_heard)] = &records;
    assert!(ann_said.len() > ENDS && bob_said.len() > ENDS);
    for (said, own, other) in [
        (ann_said, ann_heard, bob_heard),
        (bob_said, bob_heard, ann_heard),
    ] {
        for (number, text) in said {
            assert_eq!(own.get(number), Some(&Heard::Own));
            let heard = other.get(number);
            let is_heard = matches!(heard, Some(Heard::Text(_, heard, _)) if heard == text);
            assert!(is_heard, "{number}: {heard:?} instead of {text}");
        }
    }
    assert!(ann_heard.keys().eq(bob_heard.keys()));
    daemon.shut_down(&node, "tested")
}
