#![forbid(unsafe_code)]

//! Deadline, sequence and close boundaries of the registration coordinator.

use std::error::Error;
use std::io;

use agenc_relay_client_wire::{
    AccessTokenPolicy, CapabilityProfile, CapabilitySpec, ConnectionEnd, FramedLine,
    KEEPALIVE_IDLE_MILLIS, KEEPALIVE_PONG_MILLIS, REGISTRATION_TIMEOUT_MILLIS, RegistrationAction,
    RegistrationError, RegistrationEvent, RegistrationOutcome, RegistrationPhase,
    RegistrationState, parse_message,
};

#[test]
fn registration_deadlines_and_transport_close_precede_new_input() -> Result<(), Box<dyn Error>> {
    let profile = registration_capabilities()?;

    let mut closed = RegistrationState::new(0, AccessTokenPolicy::IgnoreCompatibilityPass)?;
    closed.event(RegistrationEvent::TransportClosed, 0)?;
    assert_eq!(closed.phase(), RegistrationPhase::Closed);
    assert!(
        closed
            .message(parsed("PING token")?, 1, &profile)?
            .is_empty()
    );

    let mut registration_timeout =
        RegistrationState::new(0, AccessTokenPolicy::IgnoreCompatibilityPass)?;
    assert!(matches!(
        registration_timeout
            .message(parsed("PING token")?, REGISTRATION_TIMEOUT_MILLIS, &profile)?
            .as_slice(),
        [RegistrationAction::Close(
            ConnectionEnd::RegistrationTimeout
        )]
    ));

    let mut ping_timeout = complete_registration(&profile, None)?;
    let ping_at = 5 + KEEPALIVE_IDLE_MILLIS;
    ping_timeout.tick(ping_at, Some("ABCDEFGHIJKLMNOPQRSTUV"))?;
    assert!(matches!(
        ping_timeout
            .message(
                parsed("PING late")?,
                ping_at + KEEPALIVE_PONG_MILLIS,
                &profile,
            )?
            .as_slice(),
        [RegistrationAction::Close(ConnectionEnd::PingTimeout)]
    ));

    let mut invalid_token = complete_registration(&profile, None)?;
    assert_eq!(
        invalid_token
            .tick(5 + KEEPALIVE_IDLE_MILLIS, Some("ABCDEFGHIJKLMNOPQRSTU!"))
            .err(),
        Some(RegistrationError::InvalidRegistrationField)
    );
    invalid_token.tick(5 + KEEPALIVE_IDLE_MILLIS, Some("ABCDEFGHIJKLMNOPQRSTUV"))?;
    assert!(
        invalid_token
            .event(
                RegistrationEvent::TransportClosed,
                5 + KEEPALIVE_IDLE_MILLIS
            )?
            .is_empty()
    );
    assert_eq!(invalid_token.phase(), RegistrationPhase::Closed);
    Ok(())
}

/// The `PONG` may be late because it is behind lines that the relay has not read yet.
#[test]
fn a_pong_belongs_to_the_last_ping_until_it_has_come() -> Result<(), Box<dyn Error>> {
    const FIRST: &str = "ABCDEFGHIJKLMNOPQRSTUV";
    const SECOND: &str = "VUTSRQPONMLKJIHGFEDCBA";
    let profile = registration_capabilities()?;
    let mut state = complete_registration(&profile, None)?;
    let first = parsed(&format!("PONG {FIRST}"))?;
    assert!(!state.answers_ping(&first));

    let ping_at = 5 + KEEPALIVE_IDLE_MILLIS;
    state.tick(ping_at, Some(FIRST))?;
    assert!(state.answers_ping(&first));
    for other in [
        format!("PONG {SECOND}"),
        format!("PING {FIRST}"),
        format!("PONG {FIRST} x"),
    ] {
        assert!(!state.answers_ping(&parsed(&other)?), "{other}");
    }

    state.heard_from(ping_at + 1);
    assert!(!state.has_outstanding_ping());
    assert!(state.answers_ping(&first));
    let heard_until = ping_at + 1 + KEEPALIVE_IDLE_MILLIS;
    assert!(state.tick(heard_until - 1, None)?.is_empty());
    assert!(matches!(
        state.tick(heard_until, Some(SECOND))?.as_slice(),
        [RegistrationAction::Ping(token)] if token == SECOND
    ));
    assert!(!state.answers_ping(&first));

    let second = format!("PONG {SECOND}");
    assert!(state.answers_ping(&parsed(&second)?));
    assert!(
        state
            .message(parsed(&second)?, heard_until + 1, &profile)?
            .is_empty()
    );
    assert!(!state.answers_ping(&parsed(&second)?));
    assert!(!state.has_outstanding_ping());
    Ok(())
}

/// Whoever knows a later version than 302 knows everything that 302 has.
#[test]
fn a_client_from_version_302_on_reads_values_and_answers_of_several_lines()
-> Result<(), Box<dyn Error>> {
    let profile = CapabilityProfile::new(vec![
        CapabilitySpec::new("cap-notify", None)?,
        CapabilitySpec::new("agenc.ag/e2ee", Some("1"))?,
    ])?;
    let far_later = "9".repeat(40);
    for (version, knows_302) in [
        ("", false),
        ("0", false),
        ("301", false),
        ("00301", false),
        ("302", true),
        ("0302", true),
        ("303", true),
        ("1000", true),
        (far_later.as_str(), true),
    ] {
        let mut state = RegistrationState::new(0, AccessTokenPolicy::IgnoreCompatibilityPass)?;
        let actions = state.message(parsed(&format!("CAP LS {version}"))?, 1, &profile)?;
        let [RegistrationAction::CapabilityLs { tokens, multiline }] = actions.as_slice() else {
            return Err(format!("no offer for {version:?}: {actions:?}").into());
        };
        let e2ee = if knows_302 {
            "agenc.ag/e2ee=1"
        } else {
            "agenc.ag/e2ee"
        };
        assert_eq!(tokens, &["cap-notify", e2ee], "{version:?}");
        assert_eq!(*multiline, knows_302, "{version:?}");
        // The later versions have it on, and nobody asked for it before.
        assert!(matches!(
            state.message(parsed("CAP LIST")?, 2, &profile)?.as_slice(),
            [RegistrationAction::CapabilityList { tokens, .. }] if tokens.is_empty() != knows_302
        ));
    }
    Ok(())
}

#[test]
fn nickname_results_are_generation_and_phase_bound() -> Result<(), Box<dyn Error>> {
    let profile = registration_capabilities()?;
    let mut state = complete_registration(&profile, None)?;
    assert!(
        state
            .event(
                RegistrationEvent::NicknameReserved {
                    generation: 999,
                    accepted: true,
                },
                6,
            )?
            .is_empty()
    );

    let mut held = RegistrationState::new(0, AccessTokenPolicy::IgnoreCompatibilityPass)?;
    let reservation = reservation_generation(&held.message(parsed("NICK Held")?, 1, &profile)?)?;
    held.event(
        RegistrationEvent::NicknameReserved {
            generation: reservation,
            accepted: true,
        },
        1,
    )?;
    assert!(
        held.event(
            RegistrationEvent::NicknameReserved {
                generation: reservation,
                accepted: true,
            },
            1,
        )?
        .is_empty()
    );
    assert!(
        held.event(
            RegistrationEvent::NicknameReserved {
                generation: reservation + 1,
                accepted: false,
            },
            1,
        )?
        .is_empty()
    );
    Ok(())
}

fn complete_registration(
    profile: &CapabilityProfile,
    enabled: Option<&str>,
) -> Result<RegistrationState, Box<dyn Error>> {
    let mut state = RegistrationState::new(0, AccessTokenPolicy::IgnoreCompatibilityPass)?;
    state.message(parsed("CAP LS 302")?, 1, profile)?;
    if let Some(enabled) = enabled {
        state.message(parsed(&format!("CAP REQ :{enabled}"))?, 2, profile)?;
    }
    let reservation = reservation_generation(&state.message(parsed("NICK Alice")?, 3, profile)?)?;
    state.message(parsed("USER user 0 * :Real Name")?, 4, profile)?;
    assert!(
        state
            .event(
                RegistrationEvent::NicknameReserved {
                    generation: reservation,
                    accepted: true,
                },
                4,
            )?
            .is_empty()
    );
    let commit = commit_generation(&state.message(parsed("CAP END")?, 5, profile)?)?;
    state.event(
        RegistrationEvent::RegistrationCommitted {
            generation: commit,
            outcome: RegistrationOutcome::Registered,
        },
        5,
    )?;
    assert_eq!(state.phase(), RegistrationPhase::Registered);
    Ok(state)
}

fn registration_capabilities() -> Result<CapabilityProfile, Box<dyn Error>> {
    Ok(CapabilityProfile::new(vec![
        CapabilitySpec::new("cap-notify", None)?,
        CapabilitySpec::new("message-tags", None)?,
        CapabilitySpec::new("batch", None)?,
        CapabilitySpec::new("sasl", Some("AGENC-PASSWORD"))?,
    ])?)
}

fn parsed(line: &str) -> Result<agenc_relay_client_wire::ParsedMessage, Box<dyn Error>> {
    parse_message(FramedLine::new(line)?)?
        .ok_or_else(|| io::Error::other("missing parsed message").into())
}

fn reservation_generation(actions: &[RegistrationAction]) -> Result<u64, io::Error> {
    let Some(generation) = actions.iter().find_map(|action| match action {
        RegistrationAction::ReserveNickname { generation, .. }
        | RegistrationAction::ReplaceNickname { generation, .. } => Some(*generation),
        _ => None,
    }) else {
        return Err(io::Error::other("missing nickname reservation"));
    };
    Ok(generation)
}

fn commit_generation(actions: &[RegistrationAction]) -> Result<u64, io::Error> {
    let Some(RegistrationAction::CommitRegistration { generation, .. }) = actions.first() else {
        return Err(io::Error::other("missing registration commit"));
    };
    Ok(*generation)
}

#[test]
fn a_commit_outcome_for_another_generation_is_ignored() -> Result<(), Box<dyn Error>> {
    let profile = registration_capabilities()?;
    let mut state = RegistrationState::new(0, AccessTokenPolicy::IgnoreCompatibilityPass)?;
    state.message(parsed("CAP LS 302")?, 1, &profile)?;
    let reservation =
        reservation_generation(&state.message(parsed("NICK Alice")?, 3, &profile)?)?;
    state.message(parsed("USER user 0 * :Real Name")?, 4, &profile)?;
    assert!(
        state
            .event(
                RegistrationEvent::NicknameReserved {
                    generation: reservation,
                    accepted: true,
                },
                4,
            )?
            .is_empty()
    );
    let commit = commit_generation(&state.message(parsed("CAP END")?, 5, &profile)?)?;
    // Another generation's outcome changes nothing: the commit stays pending.
    assert!(
        state
            .event(
                RegistrationEvent::RegistrationCommitted {
                    generation: commit + 1,
                    outcome: RegistrationOutcome::Refused,
                },
                5,
            )?
            .is_empty()
    );
    let phase = state.phase();
    let welcome = state.event(
        RegistrationEvent::RegistrationCommitted {
            generation: commit,
            outcome: RegistrationOutcome::Registered,
        },
        6,
    )?;
    assert!(!welcome.is_empty());
    assert_ne!(state.phase(), phase);
    Ok(())
}

#[test]
fn transport_close_wins_at_the_registration_deadline() -> Result<(), Box<dyn Error>> {
    let mut state = RegistrationState::new(0, AccessTokenPolicy::IgnoreCompatibilityPass)?;

    let actions = state.event(
        RegistrationEvent::TransportClosed,
        REGISTRATION_TIMEOUT_MILLIS,
    )?;

    assert!(actions.is_empty());
    assert_eq!(state.phase(), RegistrationPhase::Closed);
    Ok(())
}
