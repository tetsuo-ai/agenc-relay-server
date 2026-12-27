//! The results of requests, and the lines for clients in them.

use agenc_relay_client_wire::{WireMessage, numeric_reply};
use agenc_relay_domain::DomainError;
use agenc_relay_federation_wire::access::{
    expect_schema, fixed, opaque, opaque_field, optional_fixed, text, unsigned, unsigned_u32,
    vector,
};
use agenc_relay_federation_wire::{
    CanonicalEncode, CodecError, DecodeBudget, HistoryPage, ResultHeader, SchemaObject, WireValue,
    decode_result_arm, result_kind_permitted, result_schema_name,
};
use agenc_relay_types::{
    AccountId, FederationOpcode, FederationResultKind, LoginOutcome, PublicErrorCode, SessionId,
    UserId,
};

use super::numbers::{number, numbered};
use super::{
    account_text, optional_account_id, optional_token, presence, presence_of, unsigned_value,
};

/// What the result of a request says. Its lines are apart.
#[derive(Eq, PartialEq)]
pub(crate) enum ResultArm {
    /// `failed`: the coordinator did not carry the request out. What a client is told of a refused
    /// command is `Answered`.
    Failed(PublicErrorCode),
    /// `answered`: the coordinator has carried the request out, and the replies are for the client.
    Answered,
    /// `session_registered`: the client has a session.
    SessionRegistered(SessionRegistered),
    /// `login_answered`: the answer to one message of a login. The bytes are for the client.
    LoginAnswered {
        outcome: LoginOutcome,
        answer: Vec<u8>,
    },
    /// `reply_page`: a part of a long answer. With a cursor there are more.
    ReplyPage {
        snapshot_token: [u8; 32],
        page_sequence: u32,
        next_cursor: Option<[u8; 32]>,
    },
    /// `history_page`: a page of the messages that a channel keeps.
    HistoryPage(HistoryPage),
    /// `history_expired`: a page that was asked for again, but shows messages that are gone.
    HistoryExpired { original_result_object_id: [u8; 32] },
}

/// The session of a client that has registered.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct SessionRegistered {
    pub session_id: SessionId,
    pub user_id: UserId,
    /// The account of the session, and the generation of the account's sessions.
    pub account: Option<(AccountId, u64)>,
}

impl ResultArm {
    /// The kind of the result.
    pub(crate) const fn kind(&self) -> FederationResultKind {
        match self {
            Self::Failed(_) => FederationResultKind::Failed,
            Self::Answered => FederationResultKind::Answered,
            Self::SessionRegistered(_) => FederationResultKind::SessionRegistered,
            Self::LoginAnswered { .. } => FederationResultKind::LoginAnswered,
            Self::ReplyPage { .. } => FederationResultKind::ReplyPage,
            Self::HistoryPage(_) => FederationResultKind::HistoryPage,
            Self::HistoryExpired { .. } => FederationResultKind::HistoryExpired,
        }
    }

    /// The object of the result.
    pub(crate) fn to_object(&self) -> Result<SchemaObject, CodecError> {
        let name = result_schema_name(self.kind());
        match self {
            Self::Failed(code) => SchemaObject::new(name, vec![opaque(code.as_str().as_bytes())?]),
            Self::Answered => SchemaObject::new(name, Vec::new()),
            Self::SessionRegistered(registered) => {
                let (account, generation) = match registered.account {
                    Some((account, generation)) => (account_text(account)?, generation),
                    None => (opaque(&[])?, 0),
                };
                SchemaObject::new(
                    name,
                    vec![
                        opaque(registered.session_id.as_bytes())?,
                        opaque(registered.user_id.as_bytes())?,
                        account,
                        unsigned_value(generation),
                    ],
                )
            }
            Self::LoginAnswered { outcome, answer } => {
                SchemaObject::new(name, vec![number(*outcome), opaque(answer)?])
            }
            Self::ReplyPage {
                snapshot_token,
                page_sequence,
                next_cursor,
            } => SchemaObject::new(
                name,
                vec![
                    opaque(snapshot_token)?,
                    unsigned_value(u64::from(*page_sequence)),
                    optional_token(next_cursor.as_ref())?,
                ],
            ),
            Self::HistoryPage(page) => page.to_object(),
            Self::HistoryExpired {
                original_result_object_id,
            } => SchemaObject::new(name, vec![opaque(original_result_object_id)?]),
        }
    }

    /// Reads the object of a result of this kind.
    pub(crate) fn from_object(
        kind: FederationResultKind,
        object: &SchemaObject,
    ) -> Result<Self, CodecError> {
        expect_schema(object, result_schema_name(kind))?;
        Ok(match kind {
            FederationResultKind::Failed => Self::Failed(
                PublicErrorCode::parse(text(object, "reply_code")?)
                    .map_err(|_| CodecError::UnknownDiscriminant)?,
            ),
            FederationResultKind::Answered => Self::Answered,
            FederationResultKind::SessionRegistered => {
                let account = optional_account_id(object, "account_id")?;
                let generation = unsigned(object, "account_session_generation")?;
                Self::SessionRegistered(SessionRegistered {
                    session_id: SessionId::from_bytes(fixed(object, "session_id")?),
                    user_id: UserId::from_bytes(fixed(object, "user_id")?),
                    account: account.map(|account| (account, generation)),
                })
            }
            FederationResultKind::LoginAnswered => Self::LoginAnswered {
                outcome: numbered(object, "outcome")?,
                answer: opaque_field(object, "answer")?.to_vec(),
            },
            FederationResultKind::ReplyPage => Self::ReplyPage {
                snapshot_token: fixed(object, "snapshot_token")?,
                page_sequence: unsigned_u32(object, "page_sequence")?,
                next_cursor: optional_fixed(object, "next_cursor")?,
            },
            FederationResultKind::HistoryPage => {
                Self::HistoryPage(HistoryPage::new(object.try_clone()?)?)
            }
            FederationResultKind::HistoryExpired => Self::HistoryExpired {
                original_result_object_id: fixed(object, "original_result_object_id")?,
            },
        })
    }
}

/// More values than any result has. A reply page has the most: 512 replies,
/// each of five fields and up to 15 parameters.
const RESULT_VALUES: usize = 1 << 15;

/// What is enough to read any result.
pub(crate) const fn result_budget() -> DecodeBudget {
    DecodeBudget::new(1 << 20, RESULT_VALUES)
}

/// A result with its header and its lines.
pub(crate) struct ResultObject {
    pub(crate) header: ResultHeader,
    object: SchemaObject,
    pub(crate) arm: ResultArm,
}

impl ResultObject {
    /// Reads a result.
    pub(crate) fn read(bytes: &[u8], budget: &mut DecodeBudget) -> Result<Self, CodecError> {
        let object = SchemaObject::decode_exact("FederationResult", bytes, budget)?;
        let header = ResultHeader::from_object(&object)?;
        let arm = ResultArm::from_object(header.result_kind, &decode_result_arm(&object, budget)?)?;
        Ok(Self {
            header,
            object,
            arm,
        })
    }

    /// The lines for the client, as [`reply_line`] reads them.
    pub(crate) fn replies(&self) -> Result<&[SchemaObject], CodecError> {
        vector(&self.object, "replies")
    }
}

/// Writes the result of a request. Not every operation has every kind of result.
pub(crate) fn encode_result(
    opcode: FederationOpcode,
    header: &ResultHeader,
    arm: &ResultArm,
    replies: Vec<SchemaObject>,
) -> Result<Vec<u8>, CodecError> {
    if !result_kind_permitted(opcode, arm.kind()) {
        return Err(CodecError::CrossReference);
    }
    Ok(header
        .build(&arm.to_object()?, replies)?
        .encode_canonical()?
        .as_slice()
        .to_vec())
}

/// What an edge learns of a request that failed: the nickname is taken, there is no such session
/// or none may be opened, something went wrong inside the coordinator, or it cannot carry it out
/// now.
pub(crate) const fn failure_code(error: DomainError) -> PublicErrorCode {
    match error {
        DomainError::BadState => PublicErrorCode::BADSTATE,
        DomainError::NotFound | DomainError::Forbidden => PublicErrorCode::NOTALLOWED,
        DomainError::ExternalInputMismatch | DomainError::InvariantViolation => {
            PublicErrorCode::UNAVAILABLE
        }
        _ => PublicErrorCode::SERVERBUSY,
    }
}

/// A line for a client of an edge. Where it comes from `relay`, the edge puts its own name, because
/// that is the relay that the client knows.
pub(crate) fn reply_object(message: &WireMessage, relay: &str) -> Result<SchemaObject, CodecError> {
    let mut parameters = Vec::new();
    parameters
        .try_reserve_exact(message.middle().len())
        .map_err(|_| CodecError::AllocationFailed)?;
    for parameter in message.middle() {
        parameters.push(SchemaObject::new(
            "FederationParameter",
            vec![opaque(parameter.as_bytes())?],
        )?);
    }
    let source = Some(message.prefix()).filter(|source| *source != relay);
    let trailing = message.trailing();
    SchemaObject::new(
        "FederationReply",
        vec![
            opaque(source.unwrap_or("").as_bytes())?,
            opaque(message.command().as_bytes())?,
            WireValue::Vector(parameters),
            presence(trailing.is_some()),
            opaque(trailing.unwrap_or("").as_bytes())?,
        ],
    )
}

/// Reads a line as a client of `relay` gets it.
pub(crate) fn reply_line(object: &SchemaObject, relay: &str) -> Result<WireMessage, CodecError> {
    expect_schema(object, "FederationReply")?;
    let source = match text(object, "source")? {
        "" => relay,
        source => source,
    };
    let items = vector(object, "parameters")?;
    let mut middle = Vec::new();
    middle
        .try_reserve_exact(items.len())
        .map_err(|_| CodecError::AllocationFailed)?;
    for item in items {
        expect_schema(item, "FederationParameter")?;
        middle.push(text(item, "value")?);
    }
    let trailing = if presence_of(object, "trailing_presence")? {
        Some(text(object, "trailing")?)
    } else {
        None
    };
    let line = match (text(object, "command")?, middle.split_first()) {
        (code, Some((target, rest))) if code.bytes().all(|byte| byte.is_ascii_digit()) => {
            let code = code.parse().map_err(|_| CodecError::CrossReference)?;
            numeric_reply(source, code, target, rest, trailing)
        }
        (command, _) => WireMessage::new(source, command, &middle, trailing),
    };
    line.map_err(|_| CodecError::CrossReference)
}
