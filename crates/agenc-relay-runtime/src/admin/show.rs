//! Writes the answer to `SHOW`.

use agenc_relay_admin::AdminReply;
use agenc_relay_config::Config;
use agenc_relay_domain::HistoryPolicy;
use agenc_relay_types::ServerId;

use crate::state_core::{Shown, ShownAccount, ShownChannel, ShownEncryptedChannel, ShownUser};

/// The lines of an answer. What there is not has no line.
pub(super) fn describe(shown: &Shown, config: &Config) -> Vec<AdminReply> {
    let (lines, end) = match shown {
        Shown::User(user) => (describe_user(user, config), "End of the user"),
        Shown::Reservation { nickname, account } => (
            vec![
                field("nickname", nickname.clone()),
                field("account", account.to_text()),
                AdminReply::Text(
                    "Nobody uses the nickname, but the account has it reserved".into(),
                ),
            ],
            "End of the reservation",
        ),
        Shown::Account(account) => (describe_account(account, config), "End of the account"),
        Shown::Channel(channel) => (describe_channel(channel), "End of the channel"),
        Shown::EncryptedChannel(channel) => {
            (describe_encrypted_channel(channel), "End of the channel")
        }
    };
    let done = AdminReply::Done(end.to_owned());
    lines.into_iter().chain([done]).collect()
}

fn describe_user(user: &ShownUser, config: &Config) -> Vec<AdminReply> {
    let relay = match relay_name(user.relay, config) {
        Some(name) => format!("{name} {}", user.relay.to_base64url()),
        None => user.relay.to_base64url(),
    };
    let mut fields = vec![
        field("user", user.user.to_base64url()),
        field("nickname", user.nickname.clone()),
    ];
    fields.extend(
        user.account
            .map(|account| field("account", account.to_text())),
    );
    fields.push(field("relay", relay));
    fields
}

fn describe_account(account: &ShownAccount, config: &Config) -> Vec<AdminReply> {
    let mut fields = vec![field("account", account.account.to_text())];
    fields.extend(account.label.clone().map(|label| field("label", label)));
    fields.extend(account.suspended_until.map(|until| AdminReply::Time {
        name: "suspended_until".to_owned(),
        seconds: until.get(),
    }));
    fields.extend([
        count("devices", account.devices),
        count("encrypted_conversations", account.conversations),
    ]);
    fields.extend(account.sessions.iter().map(|session| {
        let id = session.relay.to_base64url();
        let relay = relay_name(session.relay, config).unwrap_or(&id);
        let user = session.user.to_base64url();
        field("session", format!("{user} {} {relay}", session.nickname))
    }));
    fields
}

fn describe_channel(channel: &ShownChannel) -> Vec<AdminReply> {
    let history = match channel.history {
        HistoryPolicy::Off => "off",
        HistoryPolicy::OneHour => "1h",
        HistoryPolicy::TwentyFourHours => "24h",
        HistoryPolicy::SevenDays => "7d",
    };
    vec![
        field("channel", channel.channel.to_base64url()),
        field("name", channel.name.clone()),
        field("registered", yes_or_no(channel.is_registered)),
        count("members", channel.members),
        field("closed", yes_or_no(channel.is_closed)),
        field("history", history.to_owned()),
    ]
}

fn describe_encrypted_channel(channel: &ShownEncryptedChannel) -> Vec<AdminReply> {
    vec![
        field("name", channel.name.clone()),
        field("encrypted", yes_or_no(true)),
        count("accounts", channel.accounts),
        count("devices", channel.devices),
        value("entries", channel.entries),
        value("bytes", channel.bytes),
        field("frozen", yes_or_no(channel.is_frozen)),
    ]
}

fn count(name: &str, count: usize) -> AdminReply {
    value(name, u64::try_from(count).unwrap_or(u64::MAX))
}

fn value(name: &str, value: u64) -> AdminReply {
    AdminReply::Value {
        name: name.to_owned(),
        value,
    }
}

fn field(name: &str, text: String) -> AdminReply {
    AdminReply::Field {
        name: name.to_owned(),
        text,
    }
}

fn yes_or_no(value: bool) -> String {
    if value { "yes" } else { "no" }.to_owned()
}

/// The name of this relay or of one of its peers.
fn relay_name(id: ServerId, config: &Config) -> Option<&str> {
    if id == config.server.server_id {
        return Some(config.server.name.as_str());
    }
    let mut peers = config.federation.peers.iter();
    let peer = peers.find(|peer| peer.server_id == id)?;
    Some(peer.server_name.as_str())
}

#[cfg(test)]
mod tests {
    use agenc_relay_config::{NodeRole, PeerConfig};
    use agenc_relay_types::{AccountId, ChannelInstanceId, ServerName, UserId, UtcSecond};

    use super::*;
    use crate::test_support::{TestResult, golden_config};

    const USER: UserId = UserId::from_bytes([1; 16]);
    const PHONE: UserId = UserId::from_bytes([2; 16]);
    const EDGE: ServerId = ServerId::from_bytes([5; 16]);
    /// No peer of this relay.
    const STRANGER: ServerId = ServerId::from_bytes([3; 16]);

    fn account() -> AccountId {
        agenc_relay_testkit::account_id(4)
    }

    /// The lines without what all of them have in common.
    fn lines(shown: &Shown, config: &Config) -> TestResult<Vec<String>> {
        let lines = describe(shown, config).into_iter().map(|reply| {
            let line = reply.render("SHOW");
            let line = line.strip_prefix("NOTE SHOW ").ok_or("no note")?;
            Ok(line.trim_end().to_owned())
        });
        lines.collect()
    }

    #[test]
    fn a_user_is_told_with_the_relay_of_the_connection() -> TestResult {
        let mut config = golden_config()?;
        config.federation.peers.push(PeerConfig {
            server_id: EDGE,
            server_name: ServerName::parse("edge.example")?,
            role: NodeRole::Edge,
            endpoints: Vec::new(),
            tls_spki_sha256: [1; 32],
            signing_key_fingerprint: [1; 32],
            enabled: true,
        });
        let own = config.server.server_id;
        let name = config.server.name.as_str();
        for (id, relay) in [
            (own, format!("{name} {}", own.to_base64url())),
            (EDGE, "edge.example BQUFBQUFBQUFBQUFBQUFBQ".to_owned()),
            (STRANGER, "AwMDAwMDAwMDAwMDAwMDAw".to_owned()),
        ] {
            let user = Shown::User(ShownUser {
                user: USER,
                nickname: "Warden".to_owned(),
                account: Some(account()),
                relay: id,
            });
            assert_eq!(
                lines(&user, &config)?,
                [
                    "FIELD user :AQEBAQEBAQEBAQEBAQEBAQ".to_owned(),
                    "FIELD nickname :Warden".to_owned(),
                    format!("FIELD account :{}", account().to_text()),
                    format!("FIELD relay :{relay}"),
                    "OK :End of the user".to_owned(),
                ]
            );
        }
        Ok(())
    }

    #[test]
    fn a_guest_has_no_line_for_an_account() -> TestResult {
        let guest = Shown::User(ShownUser {
            user: USER,
            nickname: "Quill".to_owned(),
            account: None,
            relay: STRANGER,
        });
        let lines = lines(&guest, &golden_config()?)?;
        assert!(!lines.iter().any(|line| line.contains("account")));
        assert_eq!(lines.len(), 4);
        Ok(())
    }

    #[test]
    fn a_reservation_names_the_account_and_no_user() -> TestResult {
        let reservation = Shown::Reservation {
            nickname: "Keeper".to_owned(),
            account: account(),
        };
        assert_eq!(
            lines(&reservation, &golden_config()?)?,
            [
                "FIELD nickname :Keeper".to_owned(),
                format!("FIELD account :{}", account().to_text()),
                "TEXT :Nobody uses the nickname, but the account has it reserved".to_owned(),
                "OK :End of the reservation".to_owned(),
            ]
        );
        Ok(())
    }

    #[test]
    fn an_account_is_told_with_one_line_for_each_session() -> TestResult {
        let config = golden_config()?;
        let session = |user, nickname: &str, relay| ShownUser {
            user,
            nickname: nickname.to_owned(),
            account: Some(account()),
            relay,
        };
        let mut shown = ShownAccount {
            account: account(),
            label: Some("Night_Watch".to_owned()),
            suspended_until: Some(UtcSecond::from_unix_seconds(1_798_156_800)),
            devices: 3,
            conversations: 12,
            sessions: vec![
                session(USER, "Warden", config.server.server_id),
                session(PHONE, "Pocket", STRANGER),
            ],
        };
        let name = config.server.name.as_str();
        assert_eq!(
            lines(&Shown::Account(shown.clone()), &config)?,
            [
                format!("FIELD account :{}", account().to_text()),
                "FIELD label :Night_Watch".to_owned(),
                "TIME suspended_until 1798156800".to_owned(),
                "VALUE devices 3".to_owned(),
                "VALUE encrypted_conversations 12".to_owned(),
                format!("FIELD session :AQEBAQEBAQEBAQEBAQEBAQ Warden {name}"),
                "FIELD session :AgICAgICAgICAgICAgICAg Pocket AwMDAwMDAwMDAwMDAwMDAw".to_owned(),
                "OK :End of the account".to_owned(),
            ]
        );
        (shown.label, shown.suspended_until) = (None, None);
        shown.sessions.clear();
        assert_eq!(lines(&Shown::Account(shown), &config)?.len(), 4);
        Ok(())
    }

    #[test]
    fn a_channel_is_told_in_words_and_numbers() -> TestResult {
        let config = golden_config()?;
        for (is_registered, is_closed, history, words) in [
            (false, false, HistoryPolicy::Off, ["no", "no", "off"]),
            (true, false, HistoryPolicy::OneHour, ["yes", "no", "1h"]),
            (
                true,
                false,
                HistoryPolicy::TwentyFourHours,
                ["yes", "no", "24h"],
            ),
            (true, true, HistoryPolicy::SevenDays, ["yes", "yes", "7d"]),
        ] {
            let channel = Shown::Channel(ShownChannel {
                channel: ChannelInstanceId::from_bytes([1; 16]),
                name: "#Lobby".to_owned(),
                is_registered,
                members: 12,
                is_closed,
                history,
            });
            let [registered, closed, history] = words;
            assert_eq!(
                lines(&channel, &config)?,
                [
                    "FIELD channel :AQEBAQEBAQEBAQEBAQEBAQ".to_owned(),
                    "FIELD name :#Lobby".to_owned(),
                    format!("FIELD registered :{registered}"),
                    "VALUE members 12".to_owned(),
                    format!("FIELD closed :{closed}"),
                    format!("FIELD history :{history}"),
                    "OK :End of the channel".to_owned(),
                ]
            );
        }
        Ok(())
    }

    #[test]
    fn an_encrypted_channel_is_told_without_what_nobody_can_see() -> TestResult {
        let mut channel = ShownEncryptedChannel {
            name: "#lobby".to_owned(),
            is_frozen: false,
            accounts: 12,
            devices: 20,
            entries: 345,
            bytes: 678_901,
        };
        let shown = Shown::EncryptedChannel(channel.clone());
        assert_eq!(
            lines(&shown, &golden_config()?)?,
            [
                "FIELD name :#lobby",
                "FIELD encrypted :yes",
                "VALUE accounts 12",
                "VALUE devices 20",
                "VALUE entries 345",
                "VALUE bytes 678901",
                "FIELD frozen :no",
                "OK :End of the channel",
            ]
        );
        channel.is_frozen = true;
        let shown = lines(&Shown::EncryptedChannel(channel), &golden_config()?)?;
        assert!(shown.contains(&"FIELD frozen :yes".to_owned()));
        Ok(())
    }
}
