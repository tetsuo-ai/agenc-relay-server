//! What a command costs, and where that is counted.

use agenc_relay_config::{RateKey, RateTable};
use agenc_relay_domain::{
    ExternalInputRequest, MessageCommand, MessageKind, MessageTarget, MessageText, NicknameValue,
    SessionState,
};
use agenc_relay_types::UserId;

use super::super::plan::PlannedCommand;
use super::super::rates::{charge_command, command_is_silent};
use super::support::typed;
use super::*;
use crate::admission::BucketKey;
use crate::test_support::{
    FrameSink, StateCoreFixture, TestResult, bind_live_session, bound, negotiated_capabilities,
    seed_account, seed_session,
};

const GENERATION: ConnectionGeneration = ConnectionGeneration::new(8);

/// A client connected here with the rates that a relay has by default.
fn client(
    context: &mut StateCoreContext,
    has_account: bool,
) -> TestResult<(BoundSession, Arc<FrameSink>)> {
    context.buckets_mut().reload(RateTable::defaults());
    let account = has_account
        .then(|| seed_account(context, 51, 1))
        .transpose()?;
    let identity = seed_session(context, 52, "Visitor", account)?;
    let sink = bind_live_session(context, GENERATION.get(), identity, capabilities()?, true)?;
    Ok((bound(identity), sink))
}

fn capabilities() -> TestResult<CapabilityState> {
    negotiated_capabilities(&["standard-replies"])
}

fn left(context: &mut StateCoreContext, kind: RateKey, key: BucketKey) -> u64 {
    let now = context.now();
    context.buckets_mut().available(now, kind, key)
}

fn commands_left(context: &mut StateCoreContext, user: UserId) -> u64 {
    left(
        context,
        RateKey::RegisteredCommand,
        BucketKey::Session(user),
    )
}

/// Which channels of a JOIN are not refused because nobody tries their keys, if the relay of the
/// client lets `channel_keys` through.
fn tried(
    context: &mut StateCoreContext,
    client: BoundSession,
    line: &str,
    channel_keys: u16,
) -> TestResult<Vec<String>> {
    let (kind, message) = typed(line)?;
    let command = TypedCommand {
        kind,
        message: &message,
    };
    let canonical = command.convert(context)?;
    let metered = Metered::Yes { channel_keys };
    let planned = plan_session_command(context, client, canonical, command, metered);
    let plan = match planned.map_err(|_| "the JOIN is refused as a whole")? {
        PlannedCommand::Ready(_) => return Ok(Vec::new()),
        PlannedCommand::Crypto(plan) => plan,
    };
    let command = command.convert(context)?;
    let CanonicalCommandView::Join(targets) = command.view() else {
        return Err("no JOIN".into());
    };
    let names = plan.requests.iter().filter_map(|request| match request {
        ExternalInputRequest::ChannelKeyVerification { target_index, .. } => {
            let target = targets.get(usize::from(*target_index));
            target.map(|target| target.name().canonical().to_owned())
        }
        _ => None,
    });
    Ok(names.collect())
}

fn attempts_left(context: &mut StateCoreContext, key: BucketKey) -> u64 {
    left(context, RateKey::ChannelKeyAttempt, key)
}

#[tokio::test]
async fn a_join_tries_the_first_keys_that_the_client_wrote() -> TestResult {
    let mut fixture = StateCoreFixture::new(vec![41; 4096])?;
    let context = fixture.context_mut()?;
    let (visitor, _sink) = client(context, false)?;
    assert_eq!(
        RateTable::defaults().get(RateKey::ChannelKeyAttempt).burst,
        4
    );
    let line = "JOIN #Delta,#charlie,#alpha,#bravo first-key,second-key,third-key";
    // The relay of the client lets fewer keys through than the client has attempts left.
    assert_eq!(tried(context, visitor, line, 1)?, ["#delta"]);
    assert_eq!(tried(context, visitor, line, 1)?, ["#delta"]);
    // Two attempts are left.
    assert_eq!(tried(context, visitor, line, 3)?, ["#charlie", "#delta"]);
    assert!(tried(context, visitor, line, 3)?.is_empty());
    Ok(())
}

#[tokio::test]
async fn a_channel_key_counts_for_the_account_or_for_the_session_and_the_address() -> TestResult {
    let burst = RateTable::defaults().get(RateKey::ChannelKeyAttempt).burst;
    let address = BucketKey::OnionListener;
    for has_account in [false, true] {
        let mut fixture = StateCoreFixture::new(vec![41; 4096])?;
        let context = fixture.context_mut()?;
        let (visitor, _sink) = client(context, has_account)?;
        let session = BucketKey::Session(visitor.user_id);
        let account = context
            .domain()
            .session(visitor.user_id)
            .and_then(SessionState::account_id)
            .map(BucketKey::Account);
        let line = "JOIN #locked,#other,#open first-key,second-key";
        assert_eq!(tried(context, visitor, line, 2)?, ["#locked", "#other"]);
        let (counted, others) = match account {
            Some(account) => (vec![account], vec![session, address]),
            None => (vec![session, address], Vec::new()),
        };
        for key in counted {
            assert_eq!(attempts_left(context, key), burst - 2);
        }
        for key in others {
            assert_eq!(attempts_left(context, key), burst);
        }
    }
    Ok(())
}

/// Another guest from the same address has used up the attempts.
#[tokio::test]
async fn an_address_without_attempts_costs_the_session_none() -> TestResult {
    let mut fixture = StateCoreFixture::new(vec![41; 4096])?;
    let context = fixture.context_mut()?;
    let (visitor, _sink) = client(context, false)?;
    assert_eq!(charge_channel_keys_by_address(context, GENERATION, 9)?, 4);
    assert_eq!(charge_channel_keys_by_address(context, GENERATION, 9)?, 0);
    assert!(tried(context, visitor, "JOIN #locked first-key", 1)?.is_empty());
    let session = BucketKey::Session(visitor.user_id);
    assert_eq!(attempts_left(context, session), 4);
    let unknown = ConnectionGeneration::new(9);
    assert_eq!(
        charge_channel_keys_by_address(context, unknown, 1).err(),
        Some(RuntimeError::InvalidValue)
    );
    Ok(())
}

#[test]
fn only_a_join_tries_channel_keys() -> TestResult {
    for (line, keys) in [
        ("JOIN #a", 0),
        ("JOIN 0", 0),
        ("MODE #locked +k a-long-channel-key", 0),
        ("JOIN #a,#b a-long-channel-key", 1),
        ("JOIN #a,#b,#c a-long-channel-key,another-key", 2),
    ] {
        assert_eq!(channel_keys_of(&typed(line)?.1), keys, "{line}");
    }
    Ok(())
}

/// The relay that carries out a command charges what is not counted at the client's relay.
#[tokio::test]
async fn carrying_out_a_command_does_not_count_it_again() -> TestResult {
    let mut fixture = StateCoreFixture::new(vec![41; 4096])?;
    let context = fixture.context_mut()?;
    let (visitor, _sink) = client(context, false)?;
    let before = commands_left(context, visitor.user_id);
    let (kind, message) = typed("PRIVMSG Visitor :hello")?;
    let command = TypedCommand {
        kind,
        message: &message,
    };
    let command = command.convert(context)?;
    let burst = RateTable::defaults().get(RateKey::GuestMessage).burst;
    for _ in 0..burst {
        assert!(charge_command(context, visitor, &command).is_ok());
    }
    assert!(matches!(
        charge_command(context, visitor, &command),
        Err(SessionCommandError::Public {
            error: DomainError::ServerBusy,
            silent: false
        })
    ));
    assert_eq!(commands_left(context, visitor.user_id), before);
    Ok(())
}

#[test]
fn only_a_notice_is_refused_in_silence() -> TestResult {
    let message = |kind| {
        let target = MessageTarget::User(NicknameValue::parse("target")?);
        let text = Some(MessageText::parse("body")?);
        MessageCommand::new(kind, vec![target], text).map(CanonicalCommand::message)
    };
    assert!(command_is_silent(&message(MessageKind::Notice)?));
    assert!(!command_is_silent(&message(MessageKind::Privmsg)?));
    assert!(!command_is_silent(&CanonicalCommand::part_all()));
    Ok(())
}
