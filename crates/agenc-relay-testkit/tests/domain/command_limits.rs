//! What a command can say, whoever gives it.

use agenc_relay_domain::{
    AccountCommand, AwayText, CanonicalCommand, ChannelCommand, ChannelTarget, DomainCommandKind,
    DomainError, HistoryPolicy, HistoryQuery, HistorySelector, InformationQuery, MessageCommand,
    MessageKind, MessageTarget, MessageText, PresenceCommand, PresencePolicy, UserQuery,
};
use agenc_relay_testkit::channel_id;
use agenc_relay_types::{ChannelName, ControlPolicy, DisplayName, Nickname};

use crate::commands::{Command, channel, channels, message_targets, mode_changes, nick};

const TOO_MANY: Option<DomainError> = Some(DomainError::LimitExceeded);
const TWICE: Option<DomainError> = Some(DomainError::DuplicateTarget);
const INVALID: Option<DomainError> = Some(DomainError::InvalidArgument);

type OfChannels = fn(Vec<ChannelName>) -> Result<CanonicalCommand, DomainError>;
type OfPeople = fn(Vec<Nickname>) -> Result<CanonicalCommand, DomainError>;

#[test]
fn a_list_of_channels_has_up_to_20_names_and_none_twice() {
    let join: OfChannels = |names| {
        let targets = names.into_iter();
        CanonicalCommand::join(
            targets
                .map(|name| ChannelTarget::new(name, false))
                .collect(),
        )
    };
    let part: OfChannels = |names| CanonicalCommand::part(names, None);
    let some = |count| (0..count).map(|n| channel(&format!("#room{n}"))).collect();
    for (command, without_a_name) in [
        (join, TOO_MANY),
        (part, TOO_MANY),
        (CanonicalCommand::names, None),
        (CanonicalCommand::list, None),
    ] {
        assert_eq!(command(Vec::new()).err(), without_a_name);
        assert_eq!(command(some(20)).err(), None);
        assert_eq!(command(some(21)).err(), TOO_MANY);
        assert_eq!(command(channels("#same,#SAME")).err(), TWICE);
    }
}

#[test]
fn a_list_of_people_has_one_name_at_least_a_limit_and_none_twice() {
    let kick: OfPeople = |people| CanonicalCommand::kick(channel("#room"), people, None);
    let ison: OfPeople = |people| CanonicalCommand::user_query(UserQuery::Ison(people));
    let userhost: OfPeople = |people| CanonicalCommand::user_query(UserQuery::Userhost(people));
    let watch: OfPeople = |people| CanonicalCommand::presence(PresenceCommand::MonitorAdd(people));
    let unwatch: OfPeople =
        |people| CanonicalCommand::presence(PresenceCommand::MonitorRemove(people));
    let some = |count| (0..count).map(|n| nick(&format!("nick{n}"))).collect();
    for (command, most) in [
        (kick, 4),
        (ison, 15),
        (userhost, 5),
        (watch, 20),
        (unwatch, 20),
    ] {
        assert_eq!(command(Vec::new()).err(), TOO_MANY);
        assert_eq!(command(some(most)).err(), None);
        assert_eq!(command(some(most + 1)).err(), TOO_MANY);
        assert_eq!(command(vec![nick("same"), nick("SAME")]).err(), TWICE);
    }
}

#[test]
fn whowas_shows_one_to_ten_entries() {
    let whowas = |count| CanonicalCommand::user_query(UserQuery::Whowas(nick("Bob"), count));
    for (count, error) in [(0, TOO_MANY), (1, None), (10, None), (11, TOO_MANY)] {
        assert_eq!(whowas(count).err(), error);
    }
}

#[test]
fn nobody_is_away_with_an_empty_text() {
    let away = |text| {
        let text = AwayText::try_from_str(text, ControlPolicy::RejectAll).unwrap();
        CanonicalCommand::presence(PresenceCommand::Away(Some(text)))
    };
    assert_eq!(away("").err(), INVALID);
    assert_eq!(away("lunch").err(), None);
}

#[test]
fn a_mode_command_has_up_to_six_changes_and_only_masks_twice() {
    for (changes, error) in [
        ("", TOO_MANY),
        ("+i +m -t +k +l 10 +o Bob", None),
        ("+i +m -t +k +l 10 +o Bob +v Ann", TOO_MANY),
        ("+i +i", INVALID),
        ("+i -i", None),
        ("-m +i -m", INVALID),
        ("-t -t", INVALID),
        ("+k +k", INVALID),
        ("+s +s", INVALID),
        ("+s +p", None),
        ("+l 5 +l 6", INVALID),
        ("+l 5 -l", None),
        ("+l 0", INVALID),
        ("+o Bob +o bob", INVALID),
        ("+o Bob -o Bob", None),
        ("+o Bob +v Bob", None),
        ("+o Bob +o Ann", None),
        ("+b $n:spam +b $n:spam", None),
        ("-e $n:spam -e $n:spam", None),
        ("+b $q:$n:spam -b $q:$n:spam", None),
        ("+e $q:$n:spam", Some(DomainError::InvalidMask)),
        ("-I $q:$n:spam", Some(DomainError::InvalidMask)),
    ] {
        let words: Vec<&str> = changes.split_whitespace().collect();
        let command = CanonicalCommand::mode(channel("#room"), mode_changes(&words));
        assert_eq!(command.err(), error, "{changes}");
    }
}

#[test]
fn a_message_has_the_text_and_the_targets_of_its_kind() {
    let (text, tags) = (
        [MessageKind::Privmsg, MessageKind::Notice],
        MessageKind::Tagmsg,
    );
    let message = |kind, targets, text: Option<&str>| {
        let text = text.map(|text| MessageText::parse(text).unwrap());
        MessageCommand::new(kind, targets, text).err()
    };
    let bob = || message_targets("Bob");
    for kind in text {
        assert_eq!(message(kind, Vec::new(), Some("text")), TOO_MANY);
        assert_eq!(
            message(kind, message_targets("a,b,#c,#d"), Some("text")),
            None
        );
        assert_eq!(
            message(kind, message_targets("a,b,#c,#d,e"), Some("text")),
            TOO_MANY
        );
        assert_eq!(
            message(kind, message_targets("Bob,BOB"), Some("text")),
            TWICE
        );
        assert_eq!(message(kind, message_targets("#a,#A"), Some("text")), TWICE);
    }
    for (kind, targets, text, error) in [
        (MessageKind::Privmsg, bob(), None, INVALID),
        (MessageKind::Privmsg, bob(), Some(""), INVALID),
        (MessageKind::Notice, bob(), None, None),
        (MessageKind::Notice, bob(), Some(""), None),
        (tags, bob(), None, None),
        (tags, bob(), Some("text"), INVALID),
        (tags, Vec::new(), None, TOO_MANY),
        (tags, message_targets("Ann,Bob"), None, TOO_MANY),
    ] {
        assert_eq!(message(kind, targets, text), error);
    }
}

#[test]
fn a_message_goes_to_channels_first_and_then_to_people_by_their_names() {
    let targets = message_targets("bob,#b,Ann,#a");
    let text = MessageText::parse("text").unwrap();
    let message = MessageCommand::new(MessageKind::Privmsg, targets, Some(text)).unwrap();
    let names = message.targets().iter().map(|target| match target {
        MessageTarget::Channel(name) => name.presentation(),
        MessageTarget::User(name) => name.presentation(),
    });
    assert_eq!(names.collect::<Vec<_>>(), ["#a", "#b", "Ann", "bob"]);
}

#[test]
fn a_text_can_have_every_control_character_but_nul_and_line_breaks() {
    for text in [
        "\u{1}ACTION waves\u{1}",
        "\u{2}bold\u{2}\t\u{85}",
        &"x".repeat(512),
    ] {
        assert_eq!(MessageText::parse(text).unwrap().as_str(), text);
    }
    for text in ["nul\0", "carriage\rreturn", "line\nfeed", &"x".repeat(513)] {
        assert_eq!(MessageText::parse(text).err(), INVALID);
    }
}

#[test]
fn an_offer_to_connect_directly_is_refused_and_an_action_is_not() {
    let message = |text| {
        let text = MessageText::parse(text).unwrap();
        MessageCommand::new(MessageKind::Privmsg, message_targets("Bob"), Some(text)).err()
    };
    for offer in [
        "\u{1}DCC SEND secret 127.0.0.1 1\u{1}",
        "before \u{1}dcc\tchat chat 1 2\u{1}",
        "\u{1}DcC\u{1}",
        "\u{1}DCC",
    ] {
        assert_eq!(message(offer), Some(DomainError::UnsafeCtcp), "{offer:?}");
    }
    for text in [
        "\u{1}ACTION speaks of DCC\u{1}",
        "\u{1}DCCX is another word\u{1}",
        "\u{1}DC",
        "DCC SEND",
    ] {
        assert_eq!(message(text), None, "{text:?}");
    }
}

#[test]
fn each_command_knows_its_kind() {
    let bob = || nick("Bob");
    let newest = HistoryQuery::new(HistorySelector::Latest(None), 1).unwrap();
    let query = |query| CanonicalCommand::user_query(query).unwrap();
    let presence = |command| CanonicalCommand::presence(command).unwrap();
    for (command, kind) in [
        ("NICK Bob".make(), DomainCommandKind::Nick),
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
            CanonicalCommand::setname(DisplayName::prepare("Shown").unwrap()),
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
            CanonicalCommand::history_query(channel_id(1), newest),
            DomainCommandKind::Chathistory,
        ),
    ] {
        assert_eq!(command.kind(), kind);
    }
}
