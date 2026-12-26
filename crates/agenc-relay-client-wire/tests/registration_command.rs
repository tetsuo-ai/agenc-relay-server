//! Which commands a client can send, and the form of their parameters.

#![forbid(unsafe_code)]

use std::error::Error;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;

use agenc_relay_client_wire::RegistrationGrammarError::{
    self, ForbiddenCharacter, InputTooLong, InvalidArgument, MissingCapability, NeedMoreParameters,
    NoPrivileges, UnknownCommand,
};
use agenc_relay_client_wire::{
    AccessTokenPolicy, AccountControlCommand, ChannelControlCommand, ChatHistoryCommand,
    FramedLine, LocalInformationCommand, MonitorCommand, PAYLOAD_CHUNK_CHARACTERS, ParsedMessage,
    PostRegistrationCommandKind as Kind, RegistrationCapCommand, RegistrationCommand,
    parse_message, parse_registration_command, validate_post_registration_command,
};
use agenc_relay_types::{CLIENT_COMMANDS, MAX_DISPLAY_NAME_BYTES, SERVER_COMMANDS};

#[test]
fn the_commands_of_the_registry_are_known_in_any_case() {
    for command in CLIENT_COMMANDS {
        for command in [(*command).to_owned(), command.to_ascii_lowercase()] {
            assert_ne!(classify(&command), Err(UnknownCommand), "{command}");
        }
    }
    let only_from_relays = SERVER_COMMANDS
        .iter()
        .filter(|name| !CLIENT_COMMANDS.contains(name));
    let others = ["SERVLIST", "SQUERY", "SUMMON", "USERS", "WHATEVER"];
    for command in only_from_relays.chain(&others) {
        assert_eq!(classify(command), Err(UnknownCommand), "{command}");
    }
}

#[test]
fn a_client_does_not_have_the_commands_of_operators() {
    for command in [
        "AUDIT", "BACKUP", "CHANNEL", "CONNECT", "DIE", "KILL", "OPER", "PEER", "REHASH",
        "RESTART", "SQUIT", "STATS", "TRACE",
    ] {
        assert_eq!(classify(command), Err(NoPrivileges), "{command}");
    }
    assert_eq!(classify("OPER name :password"), Err(NoPrivileges));
}

/// The connection takes the lines of a client that has it.
#[test]
fn a_conversation_line_needs_its_capability() {
    assert_eq!(classify("CONV 1 1 0 :AA"), Err(MissingCapability));
}

#[test]
fn cap_lists_and_requests_capabilities_and_ends() {
    use RegistrationCapCommand::{End, ListEnabled, ListSupported, Request};
    for (line, command) in [
        ("CAP LS", ListSupported),
        ("CAP LS 301", ListSupported),
        ("CAP LS 302", ListSupported),
        ("CAP LS 303", ListSupported),
        ("CAP LIST", ListEnabled),
        ("CAP REQ :batch labeled-response", Request),
        ("CAP REQ :-batch", Request),
        ("CAP REQ batch", Request),
        ("CAP END", End),
    ] {
        let command = RegistrationCommand::Cap(command);
        assert_eq!(classify(line), Ok(command), "{line}");
    }
    for (line, refusal) in [
        ("CAP", NeedMoreParameters),
        ("CAP list", InvalidArgument),
        ("CAP LS v302", InvalidArgument),
        ("CAP LS +302", InvalidArgument),
        ("CAP LS :", InvalidArgument),
        ("CAP LS 302 extra", InvalidArgument),
        ("CAP LIST extra", InvalidArgument),
        ("CAP REQ", NeedMoreParameters),
        ("CAP REQ :", NeedMoreParameters),
        ("CAP REQ :-", InvalidArgument),
        ("CAP REQ :batch  sasl", InvalidArgument),
        ("CAP REQ :name=value", InvalidArgument),
        ("CAP REQ :bad\u{7f}", InvalidArgument),
        ("CAP END extra", InvalidArgument),
    ] {
        assert_eq!(classify(line), Err(refusal), "{line}");
    }
}

#[test]
fn authenticate_has_one_parameter() {
    for line in [
        "AUTHENTICATE AGENC-DEVICE".to_owned(),
        "AUTHENTICATE *".to_owned(),
        "AUTHENTICATE +".to_owned(),
        format!("AUTHENTICATE {}", "A".repeat(PAYLOAD_CHUNK_CHARACTERS)),
    ] {
        assert_eq!(classify(&line), Ok(RegistrationCommand::Authenticate));
    }
    for (line, refusal) in [
        ("AUTHENTICATE", NeedMoreParameters),
        ("AUTHENTICATE AGENC-DEVICE extra", InvalidArgument),
    ] {
        assert_eq!(classify(line), Err(refusal), "{line}");
    }
}

#[test]
fn pass_has_one_token_whose_form_only_a_relay_that_wants_one_checks() {
    let required = AccessTokenPolicy::RequireConfiguredToken;
    let ignored = AccessTokenPolicy::IgnoreCompatibilityPass;
    let pass = |bytes| format!("PASS {}", "x".repeat(bytes));
    for (line, policy) in [
        (
            format!("PASS {}", URL_SAFE_NO_PAD.encode([0; 32])),
            required,
        ),
        (pass(5), required),
        (pass(257), required),
        (pass(1), ignored),
        (pass(256), ignored),
    ] {
        let command = classify_with_policy(&line, policy);
        assert_eq!(command, Ok(RegistrationCommand::Pass), "{line}");
    }
    let too_long = classify_with_policy(&pass(257), ignored);
    assert_eq!(too_long, Err(InputTooLong));
    for policy in [required, ignored] {
        for (line, refusal) in [
            ("PASS", NeedMoreParameters),
            ("PASS one two", InvalidArgument),
        ] {
            assert_eq!(classify_with_policy(line, policy), Err(refusal), "{line}");
        }
    }
}

#[test]
fn nick_takes_one_nickname() {
    for line in ["NICK a", "NICK _", "NICK Nick-32"] {
        assert_eq!(classify(line), Ok(RegistrationCommand::Nick), "{line}");
    }
    let too_long = format!("NICK A{}", "a".repeat(32));
    for (line, refusal) in [
        ("NICK", NeedMoreParameters),
        ("NICK :", InvalidArgument),
        ("NICK :two words", InvalidArgument),
        ("NICK 9nick", InvalidArgument),
        ("NICK bad.nick", InvalidArgument),
        ("NICK one two", InvalidArgument),
        (&*too_long, InputTooLong),
    ] {
        assert_eq!(classify(line), Err(refusal), "{line}");
    }
}

#[test]
fn the_first_three_parameters_of_user_must_be_there_and_have_no_effect() {
    let long = "u".repeat(400);
    for first in [
        "user 0 *",
        "user anything unused",
        "user host.example 2001:db8::1",
        "some@body 0 *",
        "un\u{7}usual 0 *",
        "a:b-\u{e9} 0 *",
        &format!("{long} 0 *"),
    ] {
        let line = format!("USER {first} :Real Name");
        assert_eq!(classify(&line), Ok(RegistrationCommand::User), "{line}");
    }
    for (line, refusal) in [
        ("USER", NeedMoreParameters),
        ("USER user 0 :Real Name", NeedMoreParameters),
        ("USER user 0 * more :Real Name", InvalidArgument),
    ] {
        assert_eq!(classify(line), Err(refusal), "{line}");
    }
}

#[test]
fn control_characters_and_extra_spaces_do_not_count_as_part_of_a_real_name() {
    let longest = "\u{e9}".repeat(MAX_DISPLAY_NAME_BYTES / 2);
    for real_name in [
        String::new(),
        "   ".to_owned(),
        "word".to_owned(),
        longest.clone(),
        format!("\u{7}{longest}"),
        format!("  {longest} "),
        format!("a{}b", " ".repeat(MAX_DISPLAY_NAME_BYTES)),
    ] {
        let line = format!("USER user 0 * :{real_name}");
        assert_eq!(classify(&line), Ok(RegistrationCommand::User), "{line}");
    }
    for (real_name, refusal) in [
        (format!("{longest}x"), InputTooLong),
        ("\u{4e2d}\u{ad}".to_owned(), ForbiddenCharacter),
    ] {
        let line = format!("USER user 0 * :{real_name}");
        assert_eq!(classify(&line), Err(refusal), "{line}");
    }
}

#[test]
fn ping_and_pong_have_one_token_and_quit_may_have_a_reason() {
    use RegistrationCommand::{Ping, Pong, Quit};
    for (line, command) in [
        ("PING token", Ping),
        ("PING :", Ping),
        ("PONG token", Pong),
        ("PONG :two words", Pong),
        ("QUIT", Quit),
        ("QUIT :", Quit),
        ("QUIT :a reason", Quit),
    ] {
        assert_eq!(classify(line), Ok(command), "{line}");
    }
    for (line, refusal) in [
        ("PING", NeedMoreParameters),
        ("PING one two", InvalidArgument),
        ("PONG", NeedMoreParameters),
        ("PONG one two", InvalidArgument),
        ("QUIT one :reason", InvalidArgument),
    ] {
        assert_eq!(classify(line), Err(refusal), "{line}");
    }
}

#[test]
fn join_takes_channels_and_at_most_as_many_keys() {
    check(
        &[
            ("JOIN 0", Kind::JoinAll),
            ("JOIN #one", Kind::JoinChannels),
            ("JOIN #a-b_1.+,#two", Kind::JoinChannels),
            ("JOIN #one,#two 12345678", Kind::JoinChannels),
            ("JOIN #one,#two 12345678,abcdefgh", Kind::JoinChannels),
            ("JOIN #one,#two 12345678,12345678", Kind::JoinChannels),
        ],
        &[
            ("JOIN", NeedMoreParameters),
            ("JOIN :", NeedMoreParameters),
            ("JOIN ,", InvalidArgument),
            ("JOIN #one,", InvalidArgument),
            ("JOIN Nick", InvalidArgument),
            ("JOIN #", InvalidArgument),
            ("JOIN &one", InvalidArgument),
            ("JOIN #bad!", InvalidArgument),
            ("JOIN :#one #two", InvalidArgument),
            ("JOIN #one,#ONE", InvalidArgument),
            ("JOIN 0 12345678", InvalidArgument),
            ("JOIN #one 12345678 more", InvalidArgument),
            ("JOIN #one 12345678,abcdefgh", InvalidArgument),
            ("JOIN #one 1234\t678", InvalidArgument),
        ],
    );
}

#[test]
fn part_and_kick_may_have_a_reason() {
    check(
        &[
            ("PART #one", Kind::Part),
            ("PART #one,#two :", Kind::Part),
            ("PART #one :a reason", Kind::Part),
            ("KICK #one a", Kind::Kick),
            ("KICK #one a,b,c,d :a reason", Kind::Kick),
        ],
        &[
            ("PART", NeedMoreParameters),
            ("PART #one #two :reason", InvalidArgument),
            ("KICK", NeedMoreParameters),
            ("KICK #one", NeedMoreParameters),
            ("KICK #one,#two a", InvalidArgument),
            ("KICK #one a,A", InvalidArgument),
            ("KICK #one a two words", InvalidArgument),
        ],
    );
}

#[test]
fn mode_shows_or_changes_the_modes_of_a_channel_or_nickname() {
    check(
        &[
            ("MODE #one", Kind::ModeQuery),
            ("MODE Nick", Kind::ModeQuery),
            ("MODE #one b", Kind::ModeChange),
            ("MODE #one +i-o Nick", Kind::ModeChange),
            ("MODE #one +oooooo a b c d e :f", Kind::ModeChange),
        ],
        &[
            ("MODE", NeedMoreParameters),
            ("MODE @#one", InvalidArgument),
            ("MODE #one :", InvalidArgument),
            ("MODE #one +", InvalidArgument),
            ("MODE #one i+", InvalidArgument),
            ("MODE #one ++i", InvalidArgument),
            ("MODE #one +1", InvalidArgument),
            ("MODE #one :i n", InvalidArgument),
            ("MODE #one +oooooo a b c d e f g", InvalidArgument),
        ],
    );
}

#[test]
fn topic_names_list_and_invite_name_channels() {
    check(
        &[
            ("TOPIC #one", Kind::TopicQuery),
            ("TOPIC #one :", Kind::TopicSet),
            ("TOPIC #one :a topic", Kind::TopicSet),
            ("NAMES", Kind::NamesAll),
            ("NAMES #one,#two", Kind::NamesChannels),
            ("LIST", Kind::ListAll),
            ("LIST #one,#two", Kind::ListChannels),
            ("INVITE Nick #one", Kind::Invite),
        ],
        &[
            ("TOPIC", NeedMoreParameters),
            ("TOPIC #one,#two", InvalidArgument),
            ("TOPIC #one extra :topic", InvalidArgument),
            ("NAMES :", NeedMoreParameters),
            ("NAMES #one extra", InvalidArgument),
            ("LIST :", NeedMoreParameters),
            ("LIST #one extra", InvalidArgument),
            ("INVITE", NeedMoreParameters),
            ("INVITE Nick", NeedMoreParameters),
            ("INVITE #one #one", InvalidArgument),
            ("INVITE Nick Nick", InvalidArgument),
            ("INVITE Nick #one extra", InvalidArgument),
        ],
    );
}

#[test]
fn a_message_has_targets_and_a_text_that_only_a_notice_can_leave_empty() {
    check(
        &[
            ("PRIVMSG #one,#two,Nick :two words", Kind::Privmsg),
            ("PRIVMSG #one word", Kind::Privmsg),
            ("NOTICE #one :", Kind::Notice),
            ("NOTICE Nick :two words", Kind::Notice),
        ],
        &[
            ("PRIVMSG", NeedMoreParameters),
            ("PRIVMSG #one", NeedMoreParameters),
            ("PRIVMSG #one :", InvalidArgument),
            ("PRIVMSG #one two words", InvalidArgument),
            ("PRIVMSG #one,#ONE :text", InvalidArgument),
            ("PRIVMSG @#one :text", InvalidArgument),
            ("PRIVMSG +#one :text", InvalidArgument),
            ("NOTICE", NeedMoreParameters),
            ("NOTICE #one", NeedMoreParameters),
            ("NOTICE #one two words", InvalidArgument),
        ],
    );
}

#[test]
fn tagmsg_has_one_target_and_a_client_only_tag() {
    check(
        &[("@+draft/example=value TAGMSG #one", Kind::Tagmsg)],
        &[
            ("TAGMSG #one", InvalidArgument),
            ("@label=one TAGMSG #one", InvalidArgument),
            ("@+draft/example TAGMSG", NeedMoreParameters),
            ("@+draft/example TAGMSG #one,#two", InvalidArgument),
            ("@+draft/example TAGMSG #one extra", InvalidArgument),
        ],
    );
}

#[test]
fn most_questions_about_the_relay_can_name_it() -> Result<(), Box<dyn Error>> {
    use LocalInformationCommand::{Admin, Info, Links, Lusers, Motd, Time, Version};
    for (command, question) in [
        ("MOTD", Motd),
        ("VERSION", Version),
        ("TIME", Time),
        ("ADMIN", Admin),
        ("INFO", Info),
    ] {
        let kind = Kind::LocalInformation(question);
        let named = format!("{command} irc-1.example");
        check(&[(command, kind), (&named, kind)], &[]);
        for (name, refusal) in [
            (":", InvalidArgument),
            ("localhost", InvalidArgument),
            ("IRC.example", InvalidArgument),
            (".example", InvalidArgument),
            ("-irc.example", InvalidArgument),
            ("irc-.example", InvalidArgument),
            ("irc.example extra", InvalidArgument),
        ] {
            check(&[], &[(&format!("{command} {name}"), refusal)]);
        }
    }
    check(
        &[
            ("LUSERS", Kind::LocalInformation(Lusers)),
            ("LINKS", Kind::LocalInformation(Links)),
        ],
        &[
            ("LUSERS irc.example", InvalidArgument),
            ("LINKS irc.example", InvalidArgument),
        ],
    );
    Ok(())
}

#[test]
fn questions_about_people_name_them() {
    check(
        &[
            ("WHO", Kind::WhoSelf),
            ("WHO Nick", Kind::WhoTarget),
            ("WHO #one", Kind::WhoTarget),
            ("WHOIS Nick", Kind::Whois),
            ("WHOWAS Nick", Kind::Whowas),
            ("WHOWAS Nick 1", Kind::Whowas),
        ],
        &[
            ("WHO :", InvalidArgument),
            ("WHO %tc", InvalidArgument),
            ("WHO Nick extra", InvalidArgument),
            ("WHOIS", NeedMoreParameters),
            ("WHOIS :", InvalidArgument),
            ("WHOIS #one", InvalidArgument),
            ("WHOIS Nick Other", InvalidArgument),
            ("WHOWAS", NeedMoreParameters),
            ("WHOWAS #one", InvalidArgument),
            ("WHOWAS Nick 0", InvalidArgument),
            ("WHOWAS Nick 01", InvalidArgument),
            ("WHOWAS Nick +1", InvalidArgument),
            ("WHOWAS Nick many", InvalidArgument),
            ("WHOWAS Nick 1 extra", InvalidArgument),
        ],
    );
}

/// Many clients send all nicknames as one parameter.
#[test]
fn ison_and_userhost_take_nicknames_as_parameters_or_as_one_list() {
    check(
        &[
            ("ISON Nick", Kind::Ison),
            ("ISON :a b", Kind::Ison),
            ("ISON a :b  c ", Kind::Ison),
            ("USERHOST a b c d e", Kind::Userhost),
            ("USERHOST a :b c d e", Kind::Userhost),
        ],
        &[
            ("ISON", NeedMoreParameters),
            ("ISON :", NeedMoreParameters),
            ("ISON : ", NeedMoreParameters),
            ("ISON :a,b", InvalidArgument),
            ("ISON a :b c d e f g h i j k l m n o p", InvalidArgument),
            ("USERHOST", NeedMoreParameters),
            ("USERHOST a :b c d e f", InvalidArgument),
        ],
    );
}

#[test]
fn monitor_has_a_sign_with_nicknames_or_a_letter() {
    let monitor = Kind::Monitor;
    check(
        &[
            ("MONITOR + a,b", monitor(MonitorCommand::Add)),
            ("MONITOR - a,b", monitor(MonitorCommand::Remove)),
            ("MONITOR C", monitor(MonitorCommand::Clear)),
            ("MONITOR L", monitor(MonitorCommand::List)),
            ("MONITOR S", monitor(MonitorCommand::Status)),
        ],
        &[
            ("MONITOR", NeedMoreParameters),
            ("MONITOR +", NeedMoreParameters),
            ("MONITOR -", NeedMoreParameters),
            ("MONITOR + :", NeedMoreParameters),
            ("MONITOR + a,A", InvalidArgument),
            ("MONITOR + a b", InvalidArgument),
            ("MONITOR C extra", InvalidArgument),
            ("MONITOR c", InvalidArgument),
        ],
    );
}

#[test]
fn away_and_setname_have_one_text() {
    let longest = format!("SETNAME :{}", "\u{e9}".repeat(MAX_DISPLAY_NAME_BYTES / 2));
    let too_long = format!("{longest}x");
    let far_too_long = format!("SETNAME :{}", "a".repeat(400));
    check(
        &[
            ("AWAY", Kind::Away),
            ("AWAY :", Kind::Away),
            ("AWAY :not here", Kind::Away),
            ("SETNAME :", Kind::Setname),
            ("SETNAME :   ", Kind::Setname),
            ("SETNAME :Real Name", Kind::Setname),
            (&longest, Kind::Setname),
        ],
        &[
            ("AWAY two words", InvalidArgument),
            ("SETNAME", NeedMoreParameters),
            ("SETNAME two words", InvalidArgument),
            ("SETNAME :bell\u{7}", ForbiddenCharacter),
            ("SETNAME :a\ttab", ForbiddenCharacter),
            ("SETNAME :\u{4e2d}\u{ad}", ForbiddenCharacter),
            (&too_long, InputTooLong),
            (&far_too_long, InputTooLong),
        ],
    );
}

#[test]
fn a_tab_is_the_only_control_character_in_a_text_that_others_read() {
    for (command, kind) in [
        ("TOPIC #one", Kind::TopicSet),
        ("PART #one", Kind::Part),
        ("KICK #one a", Kind::Kick),
        ("AWAY", Kind::Away),
    ] {
        check(&[(&format!("{command} :a\tb"), kind)], &[]);
        for character in ['\u{1}', '\u{7}', '\u{1b}', '\u{7f}', '\u{85}'] {
            let line = format!("{command} :a{character}b");
            check(&[], &[(&line, ForbiddenCharacter)]);
        }
    }
    let quit = classify("QUIT :a\u{7}b");
    assert_eq!(quit, Ok(RegistrationCommand::Quit));
}

#[test]
fn acct_changes_or_shows_the_settings_of_the_account() {
    use AccountControlCommand::{
        ContactAdd, ContactRemove, DirectMessages, GuestDirectMessages, Label, NickRelease,
        NickReserve, Presence, Settings,
    };
    for (line, operation) in [
        ("ACCT LABEL Label-1", Label),
        ("ACCT LABEL 1.a_b", Label),
        ("ACCT LABEL *", Label),
        ("ACCT PRESENCE PUBLIC", Presence),
        ("ACCT PRESENCE PRIVATE", Presence),
        ("ACCT GUEST-DM ALLOW", GuestDirectMessages),
        ("ACCT GUEST-DM DENY", GuestDirectMessages),
        ("ACCT DIRECT-MESSAGES ALLOW", DirectMessages),
        ("ACCT DIRECT-MESSAGES CONTACTS", DirectMessages),
        ("ACCT DIRECT-MESSAGES DENY", DirectMessages),
        ("ACCT CONTACT ADD a_AAAAAAAAAAAAAAAAAAAAAA", ContactAdd),
        (
            "ACCT CONTACT REMOVE a_AAAAAAAAAAAAAAAAAAAAAA",
            ContactRemove,
        ),
        ("ACCT NICK RESERVE Nick", NickReserve),
        ("ACCT NICK RELEASE Nick", NickRelease),
    ] {
        needs_each_parameter(line, Kind::Account(operation));
    }
    check(
        &[("ACCT SETTINGS", Kind::Account(Settings))],
        &[
            ("ACCT", NeedMoreParameters),
            ("ACCT DELETE START", InvalidArgument),
            ("ACCT settings", InvalidArgument),
            ("ACCT SETTINGS extra", InvalidArgument),
            ("ACCT LABEL _label", InvalidArgument),
            ("ACCT LABEL label+", InvalidArgument),
            ("ACCT PRESENCE public", InvalidArgument),
            ("ACCT GUEST-DM CONTACTS", InvalidArgument),
            ("ACCT CONTACT ADD Nick", InvalidArgument),
            ("ACCT CONTACT add a_AAAAAAAAAAAAAAAAAAAAAA", InvalidArgument),
            ("ACCT NICK KEEP Nick", InvalidArgument),
            ("ACCT NICK RESERVE #one", InvalidArgument),
        ],
    );
    let too_long = format!("ACCT LABEL {}", "a".repeat(33));
    check(&[], &[(&too_long, InputTooLong)]);
}

#[test]
fn chanctl_registers_a_channel_and_sets_how_long_its_history_is() {
    use ChannelControlCommand::{History, Register, Unregister};
    for (line, operation) in [
        ("CHANCTL REGISTER #one", Register),
        ("CHANCTL UNREGISTER #one", Unregister),
        ("CHANCTL HISTORY #one OFF", History),
        ("CHANCTL HISTORY #one ON", History),
        ("CHANCTL HISTORY #one 1H", History),
        ("CHANCTL HISTORY #one 24H", History),
        ("CHANCTL HISTORY #one 7D", History),
    ] {
        needs_each_parameter(line, Kind::ChannelControl(operation));
    }
    check(
        &[],
        &[
            ("CHANCTL", NeedMoreParameters),
            ("CHANCTL KEEP #one", InvalidArgument),
            ("CHANCTL REGISTER Nick", InvalidArgument),
            ("CHANCTL HISTORY Nick ON", InvalidArgument),
            ("CHANCTL HISTORY #one 2H", InvalidArgument),
        ],
    );
}

#[test]
fn chathistory_names_messages_by_their_id_or_time() {
    use ChatHistoryCommand::{After, Around, Before, Between, Latest};
    let id = "msgid=AAAAAAAAAAAAAAAAAAAAAA";
    let time = "timestamp=2024-02-29T23:59:59.999Z";
    for (line, operation) in [
        ("CHATHISTORY LATEST #one * 100".to_owned(), Latest),
        (format!("CHATHISTORY LATEST #one {id} 1"), Latest),
        (format!("CHATHISTORY BEFORE #one {time} 1"), Before),
        (format!("CHATHISTORY AFTER #one {id} 1"), After),
        (format!("CHATHISTORY AROUND #one {time} 1"), Around),
        (format!("CHATHISTORY BETWEEN #one {time} {id} 9"), Between),
    ] {
        needs_each_parameter(&line, Kind::ChatHistory(operation));
    }
    for line in [
        "CHATHISTORY TARGETS #one * 1".to_owned(),
        "CHATHISTORY LATEST Nick * 1".to_owned(),
        "CHATHISTORY LATEST #one * 0".to_owned(),
        "CHATHISTORY LATEST #one * 01".to_owned(),
        "CHATHISTORY LATEST #one * +1".to_owned(),
        "CHATHISTORY BEFORE #one * 1".to_owned(),
        "CHATHISTORY BEFORE #one msgid=short 1".to_owned(),
        // The last bits of an ID are zero.
        "CHATHISTORY BEFORE #one msgid=AAAAAAAAAAAAAAAAAAAAAB 1".to_owned(),
        "CHATHISTORY BEFORE #one timestamp=2023-02-29T00:00:00.000Z 1".to_owned(),
        "CHATHISTORY BEFORE #one 2024-02-29T00:00:00.000Z 1".to_owned(),
        "CHATHISTORY BEFORE #one id=AAAAAAAAAAAAAAAAAAAAAA 1".to_owned(),
        format!("CHATHISTORY BETWEEN #one * {id} 1"),
        format!("CHATHISTORY BETWEEN #one {id} * 1"),
        format!("CHATHISTORY BETWEEN Nick {id} {id} 1"),
        format!("CHATHISTORY BETWEEN #one {id} {id} 0"),
    ] {
        check(&[], &[(&line, InvalidArgument)]);
    }
    check(&[], &[("CHATHISTORY", NeedMoreParameters)]);
}

/// Checks lines that ask for something, and others that are refused.
#[track_caller]
fn check(accepted: &[(&str, Kind)], refused: &[(&str, RegistrationGrammarError)]) {
    for (line, kind) in accepted {
        assert_eq!(validate(line), Ok(*kind), "{line}");
    }
    for (line, refusal) in refused {
        assert_eq!(validate(line), Err(*refusal), "{line}");
    }
}

/// Checks that a line is refused with one parameter less or more.
#[track_caller]
fn needs_each_parameter(line: &str, kind: Kind) {
    let shorter = line.rsplit_once(' ').map_or("", |(shorter, _)| shorter);
    let longer = format!("{line} extra");
    check(
        &[(line, kind)],
        &[(shorter, NeedMoreParameters), (&longer, InvalidArgument)],
    );
}

fn classify(line: &str) -> Result<RegistrationCommand, RegistrationGrammarError> {
    classify_with_policy(line, AccessTokenPolicy::IgnoreCompatibilityPass)
}

fn classify_with_policy(
    line: &str,
    policy: AccessTokenPolicy,
) -> Result<RegistrationCommand, RegistrationGrammarError> {
    same_in_every_form(line, |message| parse_registration_command(message, policy))
}

/// The answer for a line of a registered client.
fn validate(line: &str) -> Result<Kind, RegistrationGrammarError> {
    let kind = same_in_every_form(line, validate_post_registration_command);
    let command = kind.map(RegistrationCommand::PostRegistration);
    assert_eq!(classify(line), command, "{line}");
    kind
}

/// What a line is read as, which must not depend on the colon before its last parameter.
fn same_in_every_form<T: std::fmt::Debug + PartialEq>(
    line: &str,
    read: impl Fn(&ParsedMessage) -> Result<T, RegistrationGrammarError>,
) -> Result<T, RegistrationGrammarError> {
    let forms = forms(line);
    assert!(forms.is_ok(), "{line}: {forms:?}");
    let mut results = forms.iter().flatten().map(read);
    let result = results.next().unwrap_or(Err(InvalidArgument));
    for other in results {
        assert_eq!(other, result, "{line}");
    }
    result
}

/// A line as it is, without a colon before its last parameter if it can do without, and with one.
fn forms(line: &str) -> Result<Vec<ParsedMessage>, Box<dyn Error>> {
    let message = parsed(line)?;
    let line = message.to_line()?;
    let mut forms = vec![parsed(&line)?];
    if let Some(last) = message.parameters().last()
        && let Some(start) = line.strip_suffix(last.as_str())
        && !start.ends_with(':')
    {
        forms.push(parsed(&format!("{start}:{last}"))?);
    }
    forms.push(message);
    Ok(forms)
}

fn parsed(line: &str) -> Result<ParsedMessage, Box<dyn Error>> {
    parse_message(FramedLine::new(line)?)?.ok_or_else(|| "empty line".into())
}
