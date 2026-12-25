//! What the constructors of commands accept, and that the wire and the domain agree.

use agenc_relay_client_wire::{FramedLine, parse_message};
use agenc_relay_domain::{
    AccountCommand, CanonicalCommand, ChannelCommand, ChannelTarget, DisplayNameValue,
    DomainCommandKind, DomainError, HistoryPolicy, InformationQuery, MessageCommand, MessageKind,
    MessageText, PresenceCommand, PresencePolicy, UserQuery,
};
use agenc_relay_testkit::channel_id;

use crate::commands::{Command, channel, channels, message_targets, nick};

#[test]
fn an_action_passes_from_the_wire_into_the_domain_and_a_dcc_offer_does_not() {
    let message = |line| {
        let parsed = parse_message(FramedLine::new(line).unwrap())
            .unwrap()
            .unwrap();
        let text = MessageText::parse(&parsed.parameters()[1]).unwrap();
        MessageCommand::new(MessageKind::Privmsg, message_targets("Bob"), Some(text))
    };
    let action = message("PRIVMSG Bob :\u{1}ACTION waves\u{1}").unwrap();
    assert_eq!(action.body(), Some("\u{1}ACTION waves\u{1}"));
    assert_eq!(
        message("PRIVMSG Bob :\u{1}DCC SEND secret 127.0.0.1 1\u{1}").err(),
        Some(DomainError::UnsafeCtcp)
    );
}

#[test]
fn a_command_has_at_least_one_target_and_each_only_once() {
    let join = |names: &str, with_key| {
        let targets = channels(names).into_iter();
        let targets = targets.map(|name| ChannelTarget::new(name, with_key));
        CanonicalCommand::join(targets.collect())
    };
    let too_many: Vec<_> = (0..21).map(|index| format!("#room{index}")).collect();
    let kick = |names: &[&str]| {
        let people = names.iter().map(|name| nick(name)).collect();
        CanonicalCommand::kick(channel("#room"), people, None)
    };
    let limit = DomainError::LimitExceeded;
    let twice = DomainError::DuplicateTarget;
    for (command, error) in [
        (join("#same,#SAME", false), twice),
        (join(&too_many.join(","), true), limit),
        (CanonicalCommand::join(Vec::new()), limit),
        (CanonicalCommand::part(Vec::new(), None), limit),
        (CanonicalCommand::part(channels("#a,#a"), None), twice),
        (CanonicalCommand::mode(channel("#a"), Vec::new()), limit),
        (kick(&[]), limit),
        (kick(&["Bob", "bob"]), twice),
    ] {
        assert_eq!(command.err(), Some(error));
    }
}

#[test]
fn a_message_has_the_text_and_the_targets_of_its_kind() {
    let message = |kind, targets, text: Option<&str>| {
        let text = text.map(|text| MessageText::parse(text).unwrap());
        MessageCommand::new(kind, targets, text).err()
    };
    let bob = || message_targets("Bob");
    for (kind, targets, text, error) in [
        (
            MessageKind::Privmsg,
            bob(),
            None,
            DomainError::InvalidArgument,
        ),
        (
            MessageKind::Privmsg,
            bob(),
            Some(""),
            DomainError::InvalidArgument,
        ),
        (
            MessageKind::Tagmsg,
            bob(),
            Some("text"),
            DomainError::InvalidArgument,
        ),
        (
            MessageKind::Notice,
            Vec::new(),
            None,
            DomainError::LimitExceeded,
        ),
        (
            MessageKind::Tagmsg,
            message_targets("Ann,Bob"),
            None,
            DomainError::LimitExceeded,
        ),
        (
            MessageKind::Notice,
            message_targets("Bob,BOB"),
            None,
            DomainError::DuplicateTarget,
        ),
    ] {
        assert_eq!(message(kind, targets, text), Some(error));
    }
    assert_eq!(message(MessageKind::Notice, bob(), None), None);
}

#[test]
fn each_command_knows_its_kind() {
    let bob = || nick("Bob");
    let query = |query| CanonicalCommand::user_query(query).unwrap();
    let presence = |command| CanonicalCommand::presence(command).unwrap();
    for (command, kind) in [
        ("NICK Bob".make(), DomainCommandKind::Nick),
        ("QUIT".make(), DomainCommandKind::Quit),
        ("JOIN #a".make(), DomainCommandKind::Join),
        ("PART #a".make(), DomainCommandKind::Part),
        (CanonicalCommand::part_all(), DomainCommandKind::Join),
        ("MODE #a +i".make(), DomainCommandKind::Mode),
        ("TOPIC #a :text".make(), DomainCommandKind::Topic),
        ("NAMES #a".make(), DomainCommandKind::Names),
        (
            CanonicalCommand::list(Vec::new()).unwrap(),
            DomainCommandKind::List,
        ),
        ("INVITE Bob #a".make(), DomainCommandKind::Invite),
        ("KICK #a Bob".make(), DomainCommandKind::Kick),
        ("PRIVMSG Bob :text".make(), DomainCommandKind::Privmsg),
        ("NOTICE Bob :text".make(), DomainCommandKind::Notice),
        ("TAGMSG Bob".make(), DomainCommandKind::Tagmsg),
        (
            CanonicalCommand::information(InformationQuery::Motd),
            DomainCommandKind::Motd,
        ),
        (
            CanonicalCommand::information(InformationQuery::Lusers),
            DomainCommandKind::Lusers,
        ),
        (
            CanonicalCommand::information(InformationQuery::Version),
            DomainCommandKind::Version,
        ),
        (
            CanonicalCommand::information(InformationQuery::Time),
            DomainCommandKind::Time,
        ),
        (
            CanonicalCommand::information(InformationQuery::Admin),
            DomainCommandKind::Admin,
        ),
        (
            CanonicalCommand::information(InformationQuery::Info),
            DomainCommandKind::Info,
        ),
        (
            CanonicalCommand::information(InformationQuery::Links),
            DomainCommandKind::Links,
        ),
        (query(UserQuery::Who(None)), DomainCommandKind::Who),
        (query(UserQuery::Whois(bob())), DomainCommandKind::Whois),
        (
            query(UserQuery::Whowas(bob(), 1)),
            DomainCommandKind::Whowas,
        ),
        (query(UserQuery::Ison(vec![bob()])), DomainCommandKind::Ison),
        (
            query(UserQuery::Userhost(vec![bob()])),
            DomainCommandKind::Userhost,
        ),
        ("AWAY :text".make(), DomainCommandKind::Away),
        (
            presence(PresenceCommand::MonitorClear),
            DomainCommandKind::Monitor,
        ),
        (
            CanonicalCommand::setname(DisplayNameValue::prepare("Shown").unwrap()),
            DomainCommandKind::Setname,
        ),
        (
            CanonicalCommand::account(AccountCommand::Presence(PresencePolicy::Private)),
            DomainCommandKind::Acct,
        ),
        (
            CanonicalCommand::account_settings(),
            DomainCommandKind::AcctSettings,
        ),
        (
            CanonicalCommand::channel(ChannelCommand::History(channel_id(1), HistoryPolicy::Off)),
            DomainCommandKind::Chanctl,
        ),
        (
            CanonicalCommand::chathistory(channel_id(1), 1).unwrap(),
            DomainCommandKind::Chathistory,
        ),
    ] {
        assert_eq!(command.kind(), kind);
    }
}
