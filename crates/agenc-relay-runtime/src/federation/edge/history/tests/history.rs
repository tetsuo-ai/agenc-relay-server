#![forbid(unsafe_code)]
//! A client of an edge reads the history of a channel.

use super::*;
use crate::client_render::Unanswered;
use crate::federation::edge::request::{EdgeAnswer, EdgeCompletion};
use crate::federation::edge::tests::result_of;
use crate::federation::edge::{arrivals, link_loss};
use crate::test_support::{StateCoreFixture, bind_live_session, seed_session};
use agenc_relay_client_wire::{
    CapabilityProfile, CapabilitySpec, CapabilityState, FramedLine, parse_message,
};
use agenc_relay_domain::federation::{
    ChannelDetailRecord, MembershipRecord, ProjectionRecord, SessionRecord, SourceView,
};
use agenc_relay_domain::{MessageKind, NicknameValue, Role};
use agenc_relay_federation_wire::{CanonicalEncode, ReplayKey, RequestHeader};
use agenc_relay_storage::history_records::{HistoryPageMetadata, HistoryRowReference};
use agenc_relay_types::{
    FederationOpcode, FederationRole, MessageId, NetworkId, Revision, ServerId, ServerIncarnation,
    UtcSecond,
};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;
const ID: RequestId = RequestId::from_bytes([9; 16]);
const CHANNEL: ChannelInstanceId = ChannelInstanceId::from_bytes([10; 16]);
const GENERATION: ConnectionGeneration = ConnectionGeneration::new(1);

fn capabilities() -> TestResult<CapabilityState> {
    let names = [
        "message-tags",
        "server-time",
        "message-ids",
        "batch",
        "draft/chathistory",
        "labeled-response",
    ];
    let profile = CapabilityProfile::new(
        names
            .iter()
            .map(|name| CapabilitySpec::new(name, None))
            .collect::<Result<Vec<_>, _>>()?,
    )?;
    let mut state = CapabilityState::default();
    state.ls(false, &profile)?;
    state.request(&names.join(" "), &profile)?;
    Ok(state)
}

/// The line of the client.
fn line() -> TestResult<Box<ParsedMessage>> {
    let line = FramedLine::new("CHATHISTORY LATEST #room * 7")?;
    Ok(Box::new(parse_message(line)?.ok_or("message")?))
}

/// What the client asks for.
fn command(session_id: agenc_relay_types::SessionId) -> ClientCommand {
    ClientCommand {
        session_id,
        line: zeroize::Zeroizing::new("CHATHISTORY LATEST #room * 7".to_owned()),
        capabilities: "draft/chathistory".to_owned(),
        charged: true,
        channel_keys: 0,
        cursor: None,
    }
}

/// An edge that waits for the first page of a read, and that page.
fn fixture() -> TestResult<(StateCoreFixture, EdgeFederation, HistoryPage)> {
    let mut fixture = StateCoreFixture::new(vec![7; 65_536])?;
    let context = fixture.context_mut()?;
    context.enable_history_for_test(false);
    let identity = seed_session(context, 1, "reader", None)?;
    bind_live_session(context, 1, identity, capabilities()?, true)?;
    let server = ServerId::from_bytes([2; 16]);
    let coordinator = crate::federation::PeerIdentity::new(
        ServerId::from_bytes([3; 16]),
        "hub.example",
        FederationRole::Coordinator,
        [4; 32],
        [5; 32],
    );
    let mut edge = EdgeFederation::new(super::super::EdgeConfig {
        network_id: NetworkId::from_bytes([1; 32]),
        server_id: server,
        server_name: "edge.example".into(),
        incarnation: ServerIncarnation::from_bytes([6; 16]),
        coordinator,
    });
    let public_cloak = context
        .domain()
        .session(identity.user_id)
        .ok_or("session")?
        .public_cloak();
    let projected = SessionRecord {
        session_id: identity.session_id,
        user_id: identity.user_id,
        home_server_id: server,
        session_revision: Revision::new(1)?,
        account: None,
        nickname: NicknameValue::parse("reader")?,
        display_name: agenc_relay_domain::DisplayNameValue::prepare("reader")?,
        public_cloak,
        account_label: None,
        away: None,
    };
    let channel = ChannelNameValue::parse("#room")?;
    edge.replica.install(
        1,
        vec![
            ProjectionRecord::Session(projected),
            ProjectionRecord::ChannelDetail(ChannelDetailRecord {
                channel_id: CHANNEL,
                name: channel.clone(),
                channel_revision: Revision::new(20)?,
                visibility: Visibility::Listed,
                persistence: PersistencePolicy::Registered,
                simple_mode_bits: 4,
                history: HistoryPolicy::OneHour,
            }),
            ProjectionRecord::Membership(MembershipRecord {
                channel_id: CHANNEL,
                user_id: identity.user_id,
                role: Role::Member,
                membership_revision: Revision::new(1)?,
                joined_at: UtcSecond::from_unix_seconds(1),
            }),
        ],
    )?;
    edge.phase = Phase::Active;
    edge.connection_opened(context, GENERATION);
    let origin = edge.origins.get_mut(&GENERATION).ok_or("origin")?;
    origin.session = Some((identity.session_id, identity.user_id));
    origin.sequence = 1;
    let origin_id = origin.id();
    let operation = FederatedOperation::Command(command(identity.session_id));
    let header = RequestHeader {
        network_id: edge.config.network_id,
        replay_key: ReplayKey {
            home_server_id: server,
            server_incarnation: edge.config.incarnation,
            origin_id,
            origin_generation: 0,
            operation_sequence: 0,
        },
        first_unanswered: 0,
        request_id: ID,
        opcode: FederationOpcode::Command,
    };
    let bytes = header
        .build(&operation.to_object()?)?
        .encode_canonical()?
        .as_slice()
        .to_vec();
    let auth = HistoryAuthorizationBinding {
        session_id: *identity.session_id.as_bytes(),
        user_id: *identity.user_id.as_bytes(),
        account_id: None,
        account_session_generation: 0,
        membership_revision: 1,
        history_authorization_generation: 1,
    };
    edge.history.reads.insert(GENERATION, Read::default());
    edge.pending.insert(
        ID,
        request::PendingRequest {
            generation: GENERATION,
            kind: PendingKind::History { message: line()? },
            header,
            bytes,
            sent: true,
            echoes: Vec::new(),
        },
    );
    let message = HistoryMessageRecord {
        channel_id: CHANNEL,
        channel_name: channel,
        channel_sequence: 20,
        message_id: MessageId::from_bytes([12; 16]),
        received_unix_milliseconds: 1_000_000,
        expires_unix_milliseconds: 4_600_000,
        retention_seconds: 3_600,
        sender: SourceView {
            user_id: UserId::from_bytes([13; 16]),
            nickname: NicknameValue::parse("old-sender")?,
            public_cloak,
            account_label: None,
        },
        kind: MessageKind::Privmsg,
        tags: Vec::new(),
        body: "history must wait".into(),
    };
    let metadata = HistoryPageMetadata {
        authorization: auth,
        channel_id: *CHANNEL.as_bytes(),
        channel_name: "#room".into(),
        snapshot_token: [11; 32],
        state_cut: 20,
        page_sequence: 0,
        next_cursor: None,
        selected: vec![HistoryRowReference {
            channel_sequence: 20,
            message_id: [12; 16],
            received_unix_milliseconds: 1_000_000,
            expires_unix_milliseconds: 4_600_000,
        }],
        created_unix_milliseconds: 1_000_000,
        deadline_unix_milliseconds: 1_600_000,
    };
    let page = codec::page_object(&metadata, &[message])?;
    Ok((fixture, edge, page))
}

/// What the client gets, and where the rest of it starts.
fn answered(completions: &[EdgeCompletion]) -> TestResult<(&EdgeAnswer, Option<[u8; 32]>)> {
    match completions {
        [
            EdgeCompletion::Answered(answer),
            EdgeCompletion::Ready { .. },
        ] => Ok((answer, None)),
        [
            EdgeCompletion::PartAnswered { answer, next },
            EdgeCompletion::Ready { .. },
        ] => Ok((answer, Some(*next))),
        _ => Err("no answer".into()),
    }
}

/// Why the client gets no more.
fn unanswered(completions: &[EdgeCompletion]) -> TestResult<Unanswered> {
    match completions {
        [
            EdgeCompletion::Unanswered { answer, reason },
            EdgeCompletion::Ready { .. },
        ] if answer.lines.is_empty() => Ok(*reason),
        _ => Err("it does not end".into()),
    }
}

fn commands(answer: &EdgeAnswer) -> Vec<&str> {
    answer.lines.iter().map(WireMessage::command).collect()
}

#[path = "refusals.rs"]
mod refusals;

#[path = "lifecycle.rs"]
mod lifecycle;
