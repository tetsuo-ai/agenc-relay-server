//! Who gets a message, and what one is refused for.

use std::collections::BTreeMap;

use agenc_relay_domain::{
    AccountCommand, CanonicalCommand, ChannelCommand, DirectMessagePolicy, DomainError,
    HistoryPolicy, MessageKind, PlanDecision, ResolvedMessageTarget,
};
use agenc_relay_types::UtcMillisecond;

use crate::commands::Command as _;
use crate::world::{MILLISECOND, World, reasons};

#[test]
fn a_message_goes_to_the_targets_that_take_it_and_names_the_others() {
    let mut world = World::new();
    let owner = world.person("Owner");
    let sender = world.guest("Sender");
    world.run(owner, "JOIN #one,#two");
    world.run(sender, "JOIN #one");
    let receipt = world.run(sender, "PRIVMSG #one,#two :hello");
    assert_eq!(
        reasons(receipt.failures()),
        [("#two".to_owned(), DomainError::Forbidden)]
    );
    let batch = receipt.message_batch().unwrap();
    assert_eq!(batch.kind(), MessageKind::Privmsg);
    assert_eq!(batch.sender(), sender.user_id);
    assert_eq!(batch.body(), Some("hello"));
    let [route] = batch.routes() else {
        panic!("one channel took the message");
    };
    assert_eq!(route.accepted_at(), MILLISECOND);
    let one = ResolvedMessageTarget::Channel(world.channel_id("#one"));
    assert_eq!(route.target(), one);
    let recipients: Vec<_> = route.recipients().iter().collect();
    assert_eq!(recipients, [owner.user_id, sender.user_id]);
}

#[test]
fn a_message_is_never_older_than_the_last_one_of_its_channel() {
    let mut world = World::new();
    let sender = world.person("Sender");
    let friend = world.guest("Friend");
    world.run(sender, "JOIN #past,#future,#empty");
    let [past, future, empty] = ["#past", "#future", "#empty"].map(|name| world.channel_id(name));
    let now = MILLISECOND.get();
    let [earlier, later] = [now - 1, now + 1].map(UtcMillisecond::from_unix_milliseconds);
    world.last_messages = [(past, earlier), (future, later)].into();
    let receipt = world.run(sender, "PRIVMSG #past,#future,#empty,Friend :hello");
    let routes = receipt.message_batch().unwrap().routes().iter();
    let times: BTreeMap<_, _> = routes
        .map(|route| (route.target(), route.accepted_at()))
        .collect();
    let expected = [
        (ResolvedMessageTarget::Channel(past), MILLISECOND),
        (ResolvedMessageTarget::Channel(future), later),
        (ResolvedMessageTarget::Channel(empty), MILLISECOND),
        (ResolvedMessageTarget::User(friend.user_id), MILLISECOND),
    ];
    assert_eq!(times, expected.into());
}

#[test]
fn a_moderated_channel_takes_messages_from_members_with_a_voice() {
    let mut world = World::new();
    let owner = world.person("Owner");
    let member = world.guest("Member");
    world.run(owner, "JOIN #room");
    world.run(member, "JOIN #room");
    world.run(owner, "MODE #room +m");
    assert_eq!(
        world.refusal(member, "PRIVMSG #room :hello"),
        DomainError::Forbidden
    );
    world.run(owner, "MODE #room +v Member");
    world.run(member, "PRIVMSG #room :hello");
    world.run(member, "TAGMSG #room");
}

#[test]
fn a_refused_notice_costs_the_same_and_gets_no_answer() {
    let mut world = World::new();
    let recipient = world.person("Recipient");
    let stranger = world.person("Stranger");
    world.run(recipient, || {
        CanonicalCommand::account(AccountCommand::DirectMessages(
            DirectMessagePolicy::Contacts,
        ))
    });
    for (command, silent) in [
        ("NOTICE Recipient :a", true),
        ("PRIVMSG Recipient :a", false),
    ] {
        let PlanDecision::Rejected(plan) = world.decide(stranger, command).unwrap() else {
            panic!("a stranger's message was taken");
        };
        assert_eq!(
            reasons(plan.failures()),
            [("Recipient".to_owned(), DomainError::Forbidden)]
        );
        assert_eq!(plan.is_silent(), silent);
        let charges = world
            .state
            .command_charges(stranger.user_id, &command.make());
        assert_eq!(charges.len(), 2);
    }
}

#[test]
fn history_is_read_by_members_while_the_channel_keeps_it() {
    let mut world = World::new();
    let owner = world.person("Owner");
    let outsider = world.guest("Outsider");
    world.run(owner, "JOIN #room");
    let room = world.channel_id("#room");
    let read = || CanonicalCommand::chathistory(room, 100).unwrap();
    assert_eq!(world.refusal(owner, read), DomainError::BadState);
    for setting in [
        ChannelCommand::Register(room),
        ChannelCommand::History(room, HistoryPolicy::OneHour),
    ] {
        world.run(owner, || CanonicalCommand::channel(setting));
    }
    let Ok(PlanDecision::Query(query)) = world.decide(owner, read) else {
        panic!("a member may not read the history");
    };
    assert_eq!(query.requester(), owner.user_id);
    assert_eq!(query.expected_revision(), world.state.revision());
    assert_eq!(world.refusal(outsider, read), DomainError::Forbidden);
}
