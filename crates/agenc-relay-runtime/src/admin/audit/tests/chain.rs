//! What may follow on what.
#![forbid(unsafe_code)]

use agenc_relay_admin::AdminAuditPhase::{
    CommittedMutation, Intent, Observed, OutcomeFailure, OutcomeSuccess,
};
use agenc_relay_admin::AuditEvent;
use agenc_relay_types::{ChannelInstanceId, ServerId, UserId};

use super::super::*;
use super::support::{
    DAMAGED, Scribe, TestResult, audit_event_at, audit_key, maintenance_event_at, signed_command,
};

const PHASES: [AdminAuditPhase; 5] = [
    CommittedMutation,
    Intent,
    OutcomeSuccess,
    OutcomeFailure,
    Observed,
];

/// One command of every kind, and the phase of the first event that tells of it.
pub(super) fn commands() -> Vec<(String, Option<AdminAuditPhase>)> {
    let account = agenc_relay_testkit::account_id(9).to_text();
    let user = UserId::from_bytes([9; 16]).to_base64url();
    let channel = ChannelInstanceId::from_bytes([9; 16]).to_base64url();
    let server = ServerId::from_bytes([9; 16]).to_base64url();
    vec![
        ("PING".to_owned(), None),
        ("MOTD".to_owned(), Some(Observed)),
        ("VERSION".to_owned(), Some(Observed)),
        ("TIME".to_owned(), Some(Observed)),
        ("INFO".to_owned(), Some(Observed)),
        ("LINKS".to_owned(), Some(Observed)),
        ("STATS RUNTIME".to_owned(), Some(Observed)),
        ("SHOW USER Alice".to_owned(), Some(Observed)),
        ("AUDIT EXPORT 0 9".to_owned(), Some(Observed)),
        (
            format!("ACCOUNT SUSPEND {account} 60 :spam"),
            Some(CommittedMutation),
        ),
        (
            format!("ACCOUNT RESTORE {account} :sorry"),
            Some(CommittedMutation),
        ),
        (
            format!("CHANNEL QUARANTINE {channel} :spam"),
            Some(CommittedMutation),
        ),
        (
            format!("CHANNEL HISTORY PURGE {channel} :spam"),
            Some(CommittedMutation),
        ),
        (
            "CHANNEL CLOSE #lobby :spam".to_owned(),
            Some(CommittedMutation),
        ),
        ("REHASH :new limits".to_owned(), Some(Intent)),
        (format!("KILL {user} :spam"), Some(Intent)),
        (format!("CONNECT {server} :again"), Some(Intent)),
        (format!("SQUIT {server} :work"), Some(Intent)),
        (format!("PEER QUARANTINE {server} :bad"), Some(Intent)),
        (format!("PEER RESTORE {server} :good"), Some(Intent)),
        ("BACKUP CREATE :weekly".to_owned(), Some(Intent)),
        ("RESTART :update".to_owned(), Some(Intent)),
        ("DIE :move".to_owned(), Some(Intent)),
    ]
}

/// Whether the log announces the command as an action whose outcome has to follow.
pub(super) fn has_outcome(command: &str) -> bool {
    let words = ["REHASH", "KILL", "CONNECT", "SQUIT", "PEER", "BACKUP"];
    words.iter().any(|word| command.starts_with(word))
}

fn next(
    chain: &EventChain,
    phase: AdminAuditPhase,
    command: &SignedCommand,
) -> TestResult<Result<EventChain, RuntimeError>> {
    let event = audit_event_at(&audit_key(), chain.end(), phase, command, 100)?;
    Ok(chain.after(&AuditEvent::Admin(event)))
}

#[test]
fn each_command_is_told_in_its_own_way() -> TestResult {
    let start = EventChain::new(AuditChainCursor::genesis());
    for (command, first) in commands() {
        let signed = signed_command(&command)?;
        for phase in PHASES {
            let chain = next(&start, phase, &signed)?;
            assert_eq!(chain.is_ok(), first == Some(phase), "{command} {phase:?}");
            let Ok(chain) = chain else { continue };
            assert_eq!(chain.end().next_sequence, 1);
            assert_eq!(chain.latest(), 100);
            // Nothing says how a stop of the relay went: the next event tells of the next start.
            assert_eq!(chain.intent().is_some(), has_outcome(&command), "{command}");
        }
    }
    Ok(())
}

#[test]
fn an_announced_action_waits_for_its_outcome() -> TestResult {
    let kill = format!("KILL {} :spam", UserId::from_bytes([9; 16]).to_base64url());
    let signed = signed_command(&kill)?;
    let start = EventChain::new(AuditChainCursor::genesis());
    let announced = next(&start, Intent, &signed)??;
    for phase in PHASES {
        let is_outcome = matches!(phase, OutcomeSuccess | OutcomeFailure);
        let chain = next(&announced, phase, &signed)?;
        assert_eq!(chain.is_ok(), is_outcome, "{phase:?}");
        if let Ok(chain) = chain {
            assert!(chain.intent().is_none());
            // There is only one outcome.
            for again in [OutcomeSuccess, OutcomeFailure] {
                assert_eq!(next(&chain, again, &signed)?.err(), DAMAGED);
            }
            assert!(next(&chain, Intent, &signed)?.is_ok());
        }
    }
    // The same words of another moment are another command.
    let mut later = signed_command(&kill)?;
    later.tbs.counter += 1;
    assert_eq!(next(&announced, OutcomeSuccess, &later)?.err(), DAMAGED);
    let version = signed_command("VERSION")?;
    assert_eq!(next(&announced, Observed, &version)?.err(), DAMAGED);

    // A stopped relay gets no new keys while its log is unfinished.
    let told = next(&start, Observed, &version)??;
    for (chain, is_good) in [(&told, true), (&announced, false)] {
        let event = maintenance_event_at(chain.end(), 0, 100)?;
        assert_eq!(chain.after(&event).is_ok(), is_good);
    }
    Ok(())
}

#[test]
fn an_event_knows_its_place() -> TestResult {
    let mut scribe = Scribe::new();
    scribe.tell("VERSION", &[Observed; 3])?;
    let [first, second, third] = scribe.events.as_slice() else {
        return Err("three events".into());
    };
    let start = EventChain::new(AuditChainCursor::genesis());
    let chain = start.after(first)?;
    assert_eq!(chain.after(first).err(), DAMAGED);
    assert_eq!(chain.after(third).err(), DAMAGED);
    assert_eq!(chain.after(second)?.after(third)?.end(), scribe.place);

    // It follows on one event and on no other that could be there.
    let command = signed_command("VERSION")?;
    let other = audit_event_at(&audit_key(), start.end(), Observed, &command, 101)?;
    let chain = start.after(&AuditEvent::Admin(other))?;
    assert_eq!(chain.after(second).err(), DAMAGED);
    Ok(())
}

#[test]
fn only_known_commands_can_be_in_the_log() -> TestResult {
    let start = EventChain::new(AuditChainCursor::genesis());
    for command in ["VERSION now", "version", "REBOOT"] {
        let signed = signed_command(command)?;
        for phase in PHASES {
            assert_eq!(next(&start, phase, &signed)?.err(), DAMAGED, "{command}");
        }
    }
    Ok(())
}
