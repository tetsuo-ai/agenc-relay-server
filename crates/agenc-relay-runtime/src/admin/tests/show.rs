//! `SHOW`: what an operator learns about a user, an account or a channel.
#![forbid(unsafe_code)]

use agenc_relay_config::{NodeRole, PeerConfig};
use agenc_relay_domain::{AccountCommand, CanonicalCommand};
use agenc_relay_testkit::account_id;
use agenc_relay_types::Nickname;

use super::operator::{INVALID_TARGET, UNAVAILABLE, refused};
use super::support::{Relay, TestResult, edge};
use crate::federation::PeerIdentity;
use crate::test_support::{StateCoreFixture, seed_session, varied_entropy};

#[tokio::test]
async fn an_operator_learns_who_and_what_there_is() -> TestResult {
    let mut relay = Relay::new()?;
    let cast = relay.populate().await?;
    let reserve = || {
        let nickname = Nickname::parse("Keeper")?;
        let reserve = AccountCommand::NickReserve(nickname);
        Ok(CanonicalCommand::account(reserve))
    };
    relay.fixture.store_change(cast.member, &reserve).await?;
    // The session of a user who is connected to a peer.
    let guest = seed_session(relay.fixture.context_mut()?, 3, "Rook", None)?;
    let here = relay.fixture.identity.server_id;
    relay.configure(|config, _| {
        config.server.server_id = here;
        config.federation.peers = vec![edge(240)?];
        Ok(())
    })?;
    let running = relay.start()?;
    let mut operator = running.operator().await?;

    let here = format!("chat.example {}", here.to_base64url());
    let (account, channel) = (cast.account.to_text(), cast.channel.to_base64url());
    let member = cast.member.user_id.to_base64url();
    let lobby = [
        &format!("NOTE SHOW FIELD channel :{channel}"),
        "NOTE SHOW FIELD name :#lobby",
        "NOTE SHOW FIELD registered :yes",
        "NOTE SHOW VALUE members 1",
        "NOTE SHOW FIELD closed :no",
        "NOTE SHOW FIELD history :off",
        "NOTE SHOW OK :End of the channel",
    ];
    for (target, answer) in [
        (
            "USER quill",
            &[
                &format!(
                    "NOTE SHOW FIELD user :{}",
                    cast.guest.user_id.to_base64url()
                ),
                "NOTE SHOW FIELD nickname :Quill",
                &format!("NOTE SHOW FIELD relay :{here}"),
                "NOTE SHOW OK :End of the user",
            ][..],
        ),
        (
            "USER Rook",
            &[
                &format!("NOTE SHOW FIELD user :{}", guest.user_id.to_base64url()),
                "NOTE SHOW FIELD nickname :Rook",
                "NOTE SHOW FIELD relay :edge-240.example 8PDw8PDw8PDw8PDw8PDw8A",
                "NOTE SHOW OK :End of the user",
            ],
        ),
        (
            "USER Keeper",
            &[
                "NOTE SHOW FIELD nickname :Keeper",
                &format!("NOTE SHOW FIELD account :{account}"),
                "NOTE SHOW TEXT :Nobody uses the nickname, but the account has it reserved",
                "NOTE SHOW OK :End of the reservation",
            ],
        ),
        (
            &format!("ACCOUNT {account}"),
            &[
                &format!("NOTE SHOW FIELD account :{account}"),
                "NOTE SHOW VALUE devices 0",
                "NOTE SHOW VALUE encrypted_conversations 0",
                &format!("NOTE SHOW FIELD session :{member} Warden chat.example"),
                "NOTE SHOW OK :End of the account",
            ],
        ),
        ("CHANNEL #Lobby", &lobby),
        (&format!("CHANNEL {channel}"), &lobby),
    ] {
        let shown = operator.ask(&format!("SHOW {target}")).await?;
        assert_eq!(shown, answer, "{target}");
    }
    running.stop().await?;
    Ok(())
}

/// Only the coordinator knows the accounts and the channels.
#[tokio::test]
async fn an_edge_sends_the_operator_to_the_coordinator() -> TestResult {
    let coordinator = PeerConfig {
        role: NodeRole::Coordinator,
        ..edge(5)?
    };
    let coordinator = PeerIdentity::from_config(&coordinator);
    let fixture = StateCoreFixture::with_edge(varied_entropy(), coordinator)?;
    let mut relay = Relay::with(fixture)?;
    let running = relay.start()?;
    let mut operator = running.operator().await?;
    let account = account_id(9).to_text();
    for (target, reason) in [
        ("USER Quill", INVALID_TARGET),
        (&format!("ACCOUNT {account}"), UNAVAILABLE),
        ("CHANNEL #lobby", UNAVAILABLE),
        ("CHANNEL BgYGBgYGBgYGBgYGBgYGBg", UNAVAILABLE),
    ] {
        let command = format!("SHOW {target}");
        let answer = operator.ask(&command).await?;
        assert_eq!(answer, refused(&command, reason), "{target}");
    }
    for command in [
        &format!("ACCOUNT SUSPEND {account} 60 :spam"),
        &format!("ACCOUNT SUSPEND {account} 31536000 :spam"),
        &format!("ACCOUNT RESTORE {account} :paid"),
        "CHANNEL QUARANTINE BgYGBgYGBgYGBgYGBgYGBg :spam",
        "CHANNEL HISTORY PURGE BgYGBgYGBgYGBgYGBgYGBg :spam",
        "CHANNEL CLOSE #lobby :spam",
    ] {
        let answer = operator.insist(command).await?;
        assert_eq!(answer, refused(command, UNAVAILABLE), "{command}");
    }
    running.stop().await?;
    assert_eq!(relay.log()?, []);
    Ok(())
}
