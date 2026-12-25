//! What a command costs, and what a plan asks for before it decides.

use agenc_relay_domain::{
    CanonicalCommand, CommandEnvelope, DomainError, ExternalInputRequest, ExternalInputs,
    PlanDecision, RateBucket,
};
use agenc_relay_testkit::{bytes, plan};
use agenc_relay_types::MessageId;

use crate::commands::{Command, channel};
use crate::world::{KEY_VERIFIER, MILLISECOND, World, reasons};

#[test]
fn a_notice_that_is_not_authorized_gets_no_answer() {
    let mut world = World::new();
    let guest = world.guest("Guest");
    let other = world.guest("Other");
    for (command, silent) in [("NOTICE Other :a", true), ("PRIVMSG Other :a", false)] {
        let revision = world.state.revision();
        let envelope =
            CommandEnvelope::new(other.session_id, guest.user_id, revision, command.make());
        let refused = world.state.authorize(envelope).err().unwrap();
        assert_eq!(refused.error(), DomainError::StaleGeneration);
        assert_eq!(refused.is_silent(), silent);
    }
}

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
fn a_plan_asks_for_the_time_and_an_identifier_for_each_message() {
    let mut world = World::new();
    let sender = world.guest("Sender");
    world.guest("One");
    world.guest("Two");
    let command = "PRIVMSG One,Two :hello";
    let ask = |inputs| plan(&world.state, sender, command.make(), inputs);
    let Ok(PlanDecision::NeedsExternal(requests)) = ask(None) else {
        panic!("the plan asked for nothing");
    };
    assert!(matches!(
        requests.as_slice(),
        [
            ExternalInputRequest::UtcNow { .. },
            ExternalInputRequest::Entropy { .. },
            ExternalInputRequest::Entropy { .. },
        ]
    ));
    let sequence = requests.iter().map(|request| request.request_sequence());
    assert_eq!(sequence.collect::<Vec<_>>(), [0, 1, 2]);

    let message_ids = |count: u8| (1..=count).map(|id| MessageId::from_bytes(bytes(id)));
    let one_missing = ExternalInputs {
        utc_now: Some(MILLISECOND),
        message_ids: message_ids(1).collect(),
        ..ExternalInputs::default()
    };
    assert_eq!(
        ask(Some(one_missing)).err(),
        Some(DomainError::ExternalInputMismatch)
    );
    let no_clock = ExternalInputs {
        wall_clock_unavailable: true,
        message_ids: message_ids(2).collect(),
        ..ExternalInputs::default()
    };
    assert_eq!(
        ask(Some(no_clock)).err(),
        Some(DomainError::WallClockUnavailable)
    );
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
        assert!(
            requests.iter().any(|request| matches!(
                request,
                ExternalInputRequest::ChannelKeyVerification { .. }
            ))
        );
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
    let joined = world.run(guest, "JOIN #open");
    assert!(joined.failures().is_empty());
    world.run(guest, "PART #open");

    let joined = world.run(guest, "JOIN #new,#keyed,#absent,#open key,key,key");
    let busy = |name: &str| (name.to_owned(), DomainError::ServerBusy);
    let refused = ["#absent", "#keyed", "#new"].map(busy);
    assert_eq!(reasons(joined.failures()), refused);
    assert!(world.role("#open", guest).is_some());
    let absent = world.state.resolve_channel(&channel("#absent"));
    assert_eq!(absent, None);
    world.refusal(guest, "JOIN #open key");
}
