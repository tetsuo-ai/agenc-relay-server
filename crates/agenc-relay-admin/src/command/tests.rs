use agenc_relay_types::MAX_CHANNEL_NAME_BYTES;

use super::*;
use crate::MAX_ADMIN_COMMAND_BYTES;

const ID: &str = "AQEBAQEBAQEBAQEBAQEBAQ";

/// Every command in its signed form with its verb, permission and whether it is confirmed.
fn commands() -> [(String, &'static str, Option<AdminPermission>, bool); 27] {
    use AdminPermission::{
        Accounts, Audit, Backup, Channels, Configure, Federation, Observe, Process, Sessions,
    };
    let long = "r".repeat(MAX_ADMIN_REASON_BYTES);
    let channel = "#".to_owned() + &"n".repeat(MAX_CHANNEL_NAME_BYTES - 1);
    [
        ("PING".into(), "PING", None, false),
        ("MOTD".into(), "MOTD", None, false),
        ("VERSION".into(), "VERSION", None, false),
        ("TIME".into(), "TIME", None, false),
        ("INFO".into(), "INFO", None, false),
        ("LINKS".into(), "LINKS", None, false),
        ("STATS RUNTIME".into(), "STATS", Some(Observe), false),
        ("SHOW USER Alice_1".into(), "SHOW", Some(Observe), false),
        (format!("SHOW ACCOUNT a_{ID}"), "SHOW", Some(Observe), false),
        (
            format!("SHOW CHANNEL {channel}"),
            "SHOW",
            Some(Observe),
            false,
        ),
        (format!("SHOW CHANNEL {ID}"), "SHOW", Some(Observe), false),
        ("REHASH :new keys".into(), "REHASH", Some(Configure), false),
        (format!("KILL {ID} :spam"), "KILL", Some(Sessions), false),
        (
            format!("ACCOUNT SUSPEND a_{ID} 2592000 :spam"),
            "ACCOUNT",
            Some(Accounts),
            false,
        ),
        (
            format!("ACCOUNT SUSPEND a_{ID} 31536000 :spam"),
            "ACCOUNT",
            Some(Accounts),
            true,
        ),
        (
            format!("ACCOUNT RESTORE a_{ID} :paid"),
            "ACCOUNT",
            Some(Accounts),
            false,
        ),
        (
            format!("CHANNEL QUARANTINE {ID} :spam"),
            "CHANNEL",
            Some(Channels),
            false,
        ),
        (
            format!("CHANNEL HISTORY PURGE {ID} :request"),
            "CHANNEL",
            Some(Channels),
            true,
        ),
        (
            format!("CHANNEL CLOSE {channel} :{long}"),
            "CHANNEL",
            Some(Channels),
            true,
        ),
        (
            format!("CONNECT {ID} :back"),
            "CONNECT",
            Some(Federation),
            false,
        ),
        (
            format!("SQUIT {ID} :repair"),
            "SQUIT",
            Some(Federation),
            false,
        ),
        (
            format!("PEER QUARANTINE {ID} :stolen key"),
            "PEER",
            Some(Federation),
            true,
        ),
        (
            format!("PEER RESTORE {ID} :found again"),
            "PEER",
            Some(Federation),
            true,
        ),
        (
            "BACKUP CREATE :nightly".into(),
            "BACKUP",
            Some(Backup),
            false,
        ),
        (
            "AUDIT EXPORT 0 18446744073709551615".into(),
            "AUDIT",
            Some(Audit),
            false,
        ),
        ("RESTART :update".into(), "RESTART", Some(Process), true),
        ("DIE :moving".into(), "DIE", Some(Process), true),
    ]
}

#[test]
fn every_command_has_one_signed_form() -> Result<(), AdminError> {
    for (text, verb, permission, confirmed) in commands() {
        let command = AdminCommand::parse_exact(&text)?;
        assert_eq!(command.to_text(), text);
        assert_eq!(command.verb(), verb, "{text}");
        assert_eq!(command.required_permission(), permission, "{text}");
        assert_eq!(command.needs_confirmation(), confirmed, "{text}");
    }
    Ok(())
}

#[test]
fn the_longest_command_is_as_long_as_the_limit() {
    let longest = commands().iter().map(|command| command.0.len()).max();
    assert_eq!(longest, Some(MAX_ADMIN_COMMAND_BYTES));
    // Numbers and names have their full length already. With a full reason no command is longer.
    let long = "r".repeat(MAX_ADMIN_REASON_BYTES);
    for (text, ..) in commands() {
        if let Some((head, _)) = text.split_once(" :") {
            let text = format!("{head} :{long}");
            assert!(AdminCommand::parse_exact(&text).is_ok(), "{head}");
            assert!(text.len() <= MAX_ADMIN_COMMAND_BYTES, "{head}");
            assert_eq!(
                AdminCommand::parse(&format!("{text}r")).err(),
                Some(AdminError::Argument)
            );
        }
    }
}

#[test]
fn an_operator_may_type_freely() -> Result<(), AdminError> {
    for (typed, signed) in [
        ("  motd ", "MOTD".to_owned()),
        ("stats  queues", "STATS QUEUES".to_owned()),
        ("show user  Alice ", "SHOW USER Alice".to_owned()),
        ("Show Channel #Here", "SHOW CHANNEL #Here".to_owned()),
        ("die now", "DIE :now".to_owned()),
        ("DIE :now", "DIE :now".to_owned()),
        ("die :  now ", "DIE :now".to_owned()),
        ("die ::x", "DIE ::x".to_owned()),
        ("die : :x", "DIE ::x".to_owned()),
        ("die a  b :c", "DIE :a  b :c".to_owned()),
        ("die Grüße an alle", "DIE :Grüße an alle".to_owned()),
        (
            &format!("channel History purge {ID} old"),
            format!("CHANNEL HISTORY PURGE {ID} :old"),
        ),
        (
            "channel Close #Lobby  spam",
            "CHANNEL CLOSE #Lobby :spam".to_owned(),
        ),
        (
            &format!("account suspend a_{ID} 60 : spam"),
            format!("ACCOUNT SUSPEND a_{ID} 60 :spam"),
        ),
    ] {
        let command = AdminCommand::parse(typed)?;
        assert_eq!(command.to_text(), signed, "{typed}");
        assert!(
            AdminCommand::parse_exact(&signed)? == command,
            "the signed form means the same: {typed}"
        );
    }
    Ok(())
}

#[test]
fn only_the_signed_form_is_exact() {
    for text in [
        " MOTD",
        "MOTD ",
        "motd",
        "STATS  RUNTIME",
        "STATS runtime",
        "DIE now",
        "DIE : now",
        "DIE :now ",
        "DIE  :now",
    ] {
        assert!(AdminCommand::parse(text).is_ok(), "{text}");
        assert_eq!(
            AdminCommand::parse_exact(text).err(),
            Some(AdminError::Line),
            "{text}"
        );
    }
}

#[test]
fn unknown_commands_and_bad_arguments_are_told_apart() {
    for text in [
        "",
        " ",
        "OPER x y",
        "QUIT",
        "PONG",
        "MOTD\t",
        "ACCOUNT",
        "ACCOUNT FREEZE x :r",
        "SHOW",
        "SHOW Alice",
        "SHOW SERVER x",
        "CHANNEL BAN x :r",
        "CHANNEL HISTORY DELETE x :r",
        "CHANNEL DELETE #Lobby :r",
        "PEER CONNECT x :r",
        "BACKUP VERIFY :r",
        "AUDIT 0 1",
    ] {
        assert_eq!(
            AdminCommand::parse(text).err(),
            Some(AdminError::Command),
            "{text}"
        );
    }
    for text in [
        "PING me",
        "MOTD now",
        "STATS",
        "STATS ALL",
        "STATS RUNTIME QUEUES",
        "SHOW USER",
        "SHOW USER 1st",
        "SHOW USER Alice Bob",
        "SHOW ACCOUNT",
        "SHOW ACCOUNT Alice",
        "SHOW ACCOUNT AQEBAQEBAQEBAQEBAQEBAQ",
        "SHOW CHANNEL",
        "SHOW CHANNEL #",
        "SHOW CHANNEL Lobby",
        "SHOW CHANNEL a_AQEBAQEBAQEBAQEBAQEBAQ",
        "SHOW CHANNEL #Lobby :now",
        "CHANNEL CLOSE :r",
        "CHANNEL CLOSE # :r",
        "CHANNEL CLOSE Lobby :r",
        "CHANNEL CLOSE AQEBAQEBAQEBAQEBAQEBAQ :r",
        "CHANNEL CLOSE #Lobby",
        "CHANNEL CLOSE #Lobby :",
        "REHASH",
        "REHASH :",
        "REHASH : ",
        "DIE",
        "DIE :two\nlines",
        "RESTART :\0",
        "BACKUP CREATE",
        "AUDIT EXPORT",
        "AUDIT EXPORT 0",
        "AUDIT EXPORT 5 4",
        "AUDIT EXPORT 01 4",
        "AUDIT EXPORT 0 +4",
        "AUDIT EXPORT 0 -1",
        "AUDIT EXPORT 0 18446744073709551616",
        "AUDIT EXPORT 0 4 5",
    ] {
        assert_eq!(
            AdminCommand::parse(text).err(),
            Some(AdminError::Argument),
            "{text}"
        );
    }
    for head in [
        "KILL {}",
        "ACCOUNT SUSPEND a_{} 60",
        "ACCOUNT RESTORE a_{}",
        "CHANNEL QUARANTINE {}",
        "CHANNEL HISTORY PURGE {}",
        "CONNECT {}",
        "SQUIT {}",
        "PEER QUARANTINE {}",
        "PEER RESTORE {}",
    ] {
        let good = head.replace("{}", ID);
        assert!(AdminCommand::parse(&format!("{good} :r")).is_ok());
        for refused in [
            good.clone(),
            format!("{good} :"),
            head.replace("{}", "short") + " :r",
            head.replace("{}", "") + " :r",
            // The last character has bits that no byte uses.
            head.replace("{}", "AQEBAQEBAQEBAQEBAQEBAR") + " :r",
        ] {
            assert_eq!(
                AdminCommand::parse(&refused).err(),
                Some(AdminError::Argument),
                "{refused}"
            );
        }
    }
}

#[test]
fn a_suspension_lasts_one_second_to_a_year() -> Result<(), AdminError> {
    assert_eq!(SuspensionSeconds::new(1)?.get(), 1);
    assert_eq!(SuspensionSeconds::new(31_536_000)?.get(), 31_536_000);
    assert_eq!(SuspensionSeconds::new(0), Err(AdminError::Argument));
    assert_eq!(
        SuspensionSeconds::new(31_536_001),
        Err(AdminError::Argument)
    );
    let suspend = |seconds: u64| {
        AdminCommand::parse(&format!("ACCOUNT SUSPEND a_{ID} {seconds} :spam"))
            .map(|command| command.needs_confirmation())
    };
    assert_eq!(suspend(2_592_000), Ok(false));
    assert_eq!(suspend(2_592_001), Ok(true));
    assert_eq!(suspend(0), Err(AdminError::Argument));
    assert_eq!(suspend(31_536_001), Err(AdminError::Argument));
    Ok(())
}

#[test]
fn a_range_holds_both_ends() -> Result<(), AdminError> {
    let range = AuditRange::new(3, 4)?;
    assert_eq!((range.from(), range.to()), (3, 4));
    assert_eq!(
        [2, 3, 4, 5].map(|sequence| range.contains(sequence)),
        [false, true, true, false]
    );
    assert_eq!(AuditRange::new(4, 3), Err(AdminError::Argument));
    Ok(())
}
