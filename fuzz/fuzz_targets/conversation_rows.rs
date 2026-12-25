#![forbid(unsafe_code)]
#![no_main]

//! What a relay stores of its conversations and of the key packages of its devices. The first byte
//! selects the kind of row. A log also has to go on with whatever its row says.

use agenc_relay_conversations::Encoded;
use agenc_relay_conversations::service::Event;
use agenc_relay_conversations::stored::{
    StoredConversation, StoredLastResort, StoredLog, StoredMembers, StoredPackages,
};
use libfuzzer_sys::fuzz_target;

const DAY: u64 = 86_400_000;

const CHECKS: [fn(&[u8]); 5] = [
    check_row::<StoredConversation>,
    check_row::<StoredMembers>,
    check_log,
    check_row::<StoredLastResort>,
    check_row::<StoredPackages>,
];

fuzz_target!(|data: &[u8]| {
    if let Some((&selector, input)) = data.split_first() {
        CHECKS[usize::from(selector) % CHECKS.len()](input);
    }
});

fn check_row<T: Encoded>(input: &[u8]) {
    if let Ok(row) = T::decode(input) {
        assert_eq!(row.encode().as_deref(), Ok(input));
    }
}

fn check_log(input: &[u8]) {
    check_row::<StoredLog>(input);
    let Ok(log) = StoredLog::decode(input) else {
        return;
    };
    let (first, head, bytes) = (log.first(), log.head(), log.bytes());
    let old = log.first_after(DAY, DAY);
    assert!((first..=head + 1).contains(&old));

    let shorten: [&dyn Fn(&mut StoredLog); 6] = [
        &|log| log.trim(old),
        &|log| log.trim(first.midpoint(head + 1)),
        &|log| log.trim_to(bytes / 2),
        &|log| log.trim_to(0),
        &|log| log.forget_welcomes(|commit| commit % 2 == 0),
        &StoredLog::end,
    ];
    for shorten in shorten {
        let mut shorter = log.clone();
        shorten(&mut shorter);
        assert!(shorter.first() >= first && shorter.bytes() <= bytes);
        assert_eq!(shorter.head(), head);
        go_on(shorter);
    }
    go_on(log);
}

/// A commit and a message are added.
fn go_on(mut log: StoredLog) {
    let head = log.head();
    let commit = log.append(DAY, Event::Commit(vec![1]), DAY);
    assert!(commit.is_ok_and(|(entry, _)| entry.sequence == head + 1));
    log.advance(log.epoch() + 1, 1, 1);
    let message = log.append(DAY, Event::Message(vec![1]), DAY);
    assert!(message.is_ok_and(|(entry, _)| entry.sequence == head + 2));
    // The lists and the numbers of a log have limits, which rows of a relay do not come near.
    let is_usual = log.head().max(log.epoch()).max(log.bytes()) < 1 << 50;
    if is_usual && let Ok(row) = log.encode() {
        assert_eq!(StoredLog::decode(&row).as_ref(), Ok(&log));
    }
}
