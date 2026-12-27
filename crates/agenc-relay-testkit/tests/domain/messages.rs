//! Who gets a message, and what one is refused for.

use agenc_relay_domain::{
    AccountCommand, CanonicalCommand, ChannelCommand, DirectMessagePolicy, DomainError,
    HistoryPolicy, HistoryQuery, HistorySelector, MessageKind, PlanDecision, RateBucket,
    ResolvedMessageTarget,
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
    let plan = world.plan(sender, "PRIVMSG #one,#two :hello");
    assert_eq!(
        reasons(plan.failures()),
        [("#two".to_owned(), DomainError::Forbidden)]
    );
    let batch = plan.message_batch().unwrap();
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
    let plan = world.plan(sender, "PRIVMSG #past,#future,#empty,Friend :hello");
    let routes = plan.message_batch().unwrap().routes().iter();
    let times: Vec<_> = routes
        .map(|route| (route.target(), route.accepted_at()))
        .collect();
    // The channels come first, and all in the order of their names.
    let expected = [
        (ResolvedMessageTarget::Channel(empty), MILLISECOND),
        (ResolvedMessageTarget::Channel(future), later),
        (ResolvedMessageTarget::Channel(past), MILLISECOND),
        (ResolvedMessageTarget::User(friend.user_id), MILLISECOND),
    ];
    assert_eq!(times, expected);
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
fn only_those_who_may_speak_in_a_channel_use_up_its_messages() {
    let mut world = World::new();
    let owner = world.person("Owner");
    let muted = world.guest("Muted");
    let outsider = world.guest("Outsider");
    world.run(owner, "JOIN #room");
    world.run(muted, "JOIN #room");
    world.run(owner, "MODE #room +b $q:$n:muted");
    let room = RateBucket::ChannelMessage(world.channel_id("#room"));
    for (who, is_counted) in [(owner, true), (muted, false), (outsider, false)] {
        let command = "PRIVMSG #room :hello".make();
        let charges = world.state.command_charges(who.user_id, &command);
        let of_the_room = charges.iter().filter(|charge| charge.bucket() == room);
        assert_eq!(of_the_room.count(), usize::from(is_counted));
    }
}

#[test]
fn a_refused_message_costs_the_same_as_one_that_is_taken() {
    let mut world = World::new();
    let recipient = world.person("Recipient");
    let stranger = world.person("Stranger");
    world.run(recipient, || {
        CanonicalCommand::account(AccountCommand::DirectMessages(
            DirectMessagePolicy::Contacts,
        ))
    });
    for command in ["NOTICE Recipient :a", "PRIVMSG Recipient :a"] {
        let PlanDecision::Rejected(plan) = world.decide(stranger, command).unwrap() else {
            panic!("a stranger's message was taken");
        };
        assert_eq!(
            reasons(plan.failures()),
            [("Recipient".to_owned(), DomainError::Forbidden)]
        );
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
    let newest = HistoryQuery::new(HistorySelector::Latest(None), 100).unwrap();
    let read = || CanonicalCommand::history_query(room, newest);
    assert_eq!(world.refusal(owner, read), DomainError::BadState);
    world.register(owner, "#room");
    assert_eq!(world.refusal(owner, read), DomainError::BadState);
    world.run(owner, || {
        CanonicalCommand::channel(ChannelCommand::History(room, HistoryPolicy::OneHour))
    });
    let Ok(PlanDecision::Query(query)) = world.decide(owner, read) else {
        panic!("a member may not read the history");
    };
    assert_eq!(query.requester(), owner.user_id);
    assert_eq!(query.expected_revision(), world.state.revision());
    assert_eq!(world.refusal(outsider, read), DomainError::Forbidden);

    // An operator of the relay has closed the channel.
    world.state.admin_quarantine_channel(room).unwrap();
    assert_eq!(world.refusal(owner, read), DomainError::BadState);
}
