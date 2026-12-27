//! What a command costs, and what a plan asks for before it decides.

use agenc_relay_domain::{
    CanonicalCommand, DomainError, EntropyPurpose, ExternalInputRequest, ExternalInputs, MaskList,
    PlanDecision, RateBucket,
};
use agenc_relay_testkit::{bytes, plan};
use agenc_relay_types::MessageId;

use crate::commands::{Command, channel};
use crate::world::{KEY_VERIFIER, MILLISECOND, World, reasons};

#[test]
fn reading_the_own_settings_costs_a_query_token_and_needs_an_account() {
    let mut world = World::new();
    let person = world.person("Person");
    let guest = world.guest("Guest");
    let command = CanonicalCommand::account_settings;
    let charges = world.state.command_charges(person.user_id, &command());
    let buckets: Vec<_> = charges.iter().map(|charge| charge.bucket()).collect();
    assert_eq!(
        buckets,
        [
            RateBucket::RegisteredCommand(person.user_id),
            RateBucket::ExpensiveQuery(person.user_id),
        ]
    );
    assert!(matches!(
        world.decide(person, command),
        Ok(PlanDecision::Query(_))
    ));
    assert_eq!(
        world.refusal(guest, command),
        DomainError::RegistrationRequired
    );
}

#[test]
fn a_command_asks_only_for_what_it_needs_from_outside() {
    use EntropyPurpose::{ChannelInstance, Invite, MaskEntry, Message};
    use ExternalInputRequest::{
        ChannelKeyConstruction, ChannelKeyVerification, Entropy, MonotonicNow, UtcNow,
    };
    let mut world = World::new();
    let owner = world.person("Owner");
    world.guest("Guest");
    world.run(owner, "JOIN #room");
    for (command, expected) in [
        ("JOIN #room", vec![UtcNow, MonotonicNow]),
        (
            "JOIN #new,#room key,key",
            vec![
                UtcNow,
                MonotonicNow,
                Entropy(ChannelInstance),
                ChannelKeyVerification(0),
                ChannelKeyVerification(1),
            ],
        ),
        (
            "INVITE Guest #room",
            vec![MonotonicNow, UtcNow, Entropy(Invite)],
        ),
        ("TOPIC #room :words", vec![Entropy(Message), UtcNow]),
        (
            "PRIVMSG #room,Guest :hello",
            vec![Entropy(Message), Entropy(Message), UtcNow],
        ),
        ("MODE #room +m", vec![]),
        ("MODE #room +m +k", vec![ChannelKeyConstruction(1)]),
        ("MODE #room +b $n:troll", vec![Entropy(MaskEntry), UtcNow]),
        ("AWAY :lunch", vec![]),
    ] {
        let requests = match plan(&world.state, owner, command.make(), None) {
            Ok(PlanDecision::NeedsExternal(requests)) => requests,
            Ok(_) => Vec::new(),
            Err(error) => panic!("{command}: {error}"),
        };
        assert_eq!(requests, expected, "{command}");
    }
}

#[test]
fn a_command_is_not_planned_with_less_than_it_asked_for() {
    let mut world = World::new();
    let sender = world.guest("Sender");
    world.guest("One");
    world.guest("Two");
    let one_missing = ExternalInputs {
        utc_now: Some(MILLISECOND),
        message_ids: vec![MessageId::from_bytes(bytes(1))],
        ..ExternalInputs::default()
    };
    let command = "PRIVMSG One,Two :hello".make();
    assert_eq!(
        plan(&world.state, sender, command, Some(one_missing)).err(),
        Some(DomainError::ExternalInputMismatch)
    );
}

#[test]
fn an_identifier_that_is_used_already_is_refused() {
    let mut world = World::new();
    let owner = world.person("Owner");
    world.guest("Guest");
    world.run(owner, "JOIN #room");
    world.run(owner, "MODE #room +b $n:spam");
    world.run(owner, "INVITE Guest #room");
    let room = world.channel_id("#room");
    let entry = world.channel("#room").mask_list(MaskList::Ban)[0].entry_id();
    let [(invite, _)] = world.invited("#room")[..] else {
        panic!("one invitation");
    };
    type Change = Box<dyn Fn(&mut ExternalInputs)>;
    let cases: [(&str, Change); 6] = [
        ("JOIN #new", Box::new(move |new| new.channel_ids[0] = room)),
        (
            "JOIN #one,#two",
            Box::new(|new| new.channel_ids[1] = new.channel_ids[0]),
        ),
        (
            "MODE #room +e $n:one",
            Box::new(move |new| new.entry_ids[0] = entry),
        ),
        (
            "MODE #room +e $n:one +I $n:two",
            Box::new(|new| new.entry_ids[1] = new.entry_ids[0]),
        ),
        (
            "INVITE Guest #room",
            Box::new(move |new| new.invite_ids[0] = invite),
        ),
        (
            "PRIVMSG #room,Guest :hello",
            Box::new(|new| new.message_ids[1] = new.message_ids[0]),
        ),
    ];
    for (command, change) in cases {
        let Ok(PlanDecision::NeedsExternal(requests)) =
            plan(&world.state, owner, command.make(), None)
        else {
            panic!("the plan asked for nothing");
        };
        let mut inputs = world.answers(&requests);
        change(&mut inputs);
        let refused = plan(&world.state, owner, command.make(), Some(inputs)).err();
        let mismatch = Some(DomainError::ExternalInputMismatch);
        assert_eq!(refused, mismatch, "{command}");
    }
}

#[test]
fn a_channel_key_is_checked_whether_or_not_the_channel_has_one() {
    let mut world = World::new();
    let owner = world.person("Owner");
    let guest = world.guest("Guest");
    world.run(owner, "JOIN #keyed,#open");
    world.run(owner, "MODE #keyed +k");
    let keyed = world.channel("#keyed");
    assert!(keyed.modes().join_key);
    assert!(keyed.key_verifier().is_some_and(|key| *key == KEY_VERIFIER));

    for name in ["#keyed", "#open"] {
        let command = format!("JOIN {name} key");
        let decision = plan(&world.state, guest, command.as_str().make(), None);
        let Ok(PlanDecision::NeedsExternal(requests)) = decision else {
            panic!("the plan asked for nothing");
        };
        assert!(requests.contains(&ExternalInputRequest::ChannelKeyVerification(0)));
    }

    world.key_verdict = Some(false);
    for command in ["JOIN #keyed", "JOIN #keyed key"] {
        assert_eq!(world.refusal(guest, command), DomainError::WrongKey);
    }
    world.run(guest, "JOIN #open key");
    world.key_verdict = Some(true);
    world.run(guest, "JOIN #keyed key");

    world.run(owner, "MODE #keyed -k");
    assert!(world.channel("#keyed").key_verifier().is_none());
}

/// Whether the channel exists and has a key makes no difference.
#[test]
fn a_join_leaves_out_the_channels_whose_keys_were_not_tried() {
    let mut world = World::new();
    let owner = world.person("Owner");
    let guest = world.guest("Guest");
    world.run(owner, "JOIN #keyed,#open");
    world.run(owner, "MODE #keyed +k");
    world.key_verdict = None;
    let plan = world.plan(guest, "JOIN #new,#keyed,#absent,#open key,key,key");
    let busy = |name: &str| (name.to_owned(), DomainError::ServerBusy);
    let refused = ["#absent", "#keyed", "#new"].map(busy);
    assert_eq!(reasons(plan.failures()), refused);
    world.apply(plan);
    assert!(world.role("#open", guest).is_some());
    let absent = world.state.resolve_channel(&channel("#absent"));
    assert_eq!(absent, None);
    world.refusal(guest, "JOIN #open key");
}
