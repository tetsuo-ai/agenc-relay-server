//! What an edge asks of its coordinator, as `operation.<opcode>` objects.

use agenc_relay_federation_wire::access::{
    expect_schema, fixed, opaque, opaque_field, optional_fixed, unsigned_u16,
};
use agenc_relay_federation_wire::{CodecError, SchemaObject, WireValue, operation_schema_name};
use agenc_relay_types::{DisplayName, FederationOpcode, LoginMechanism, Nickname, SessionId};
use zeroize::Zeroizing;

use super::numbers::{number, numbered};
use super::{optional_token, owned_text, presence, presence_of, text, unsigned_value};

/// One request of an edge for one of its clients.
#[derive(Eq, PartialEq)]
pub(crate) enum FederatedOperation {
    SessionOpen {
        /// Whether the client has logged in over this connection. The session belongs to its
        /// account then.
        logged_in: bool,
        nickname: Nickname,
        realname: DisplayName,
    },
    SessionClose {
        session_id: SessionId,
        /// What the client said when it left.
        reason: String,
    },
    Command(ClientCommand),
    /// One message of a client that logs in.
    Login {
        mechanism: LoginMechanism,
        /// Whether it is the first message of the login.
        first: bool,
        message: Zeroizing<Vec<u8>>,
        channel_binding: Option<[u8; 32]>,
    },
}

/// A command as the client sent it, and what else its answer depends on.
#[derive(Clone, Eq, PartialEq)]
pub(crate) struct ClientCommand {
    pub(crate) session_id: SessionId,
    /// The line with its client-only tags. It can hold the key of a channel.
    pub(crate) line: Zeroizing<String>,
    /// The names of the client's capabilities, with a space between them.
    pub(crate) capabilities: String,
    /// Whether the command counts against the rates of the client.
    pub(crate) charged: bool,
    /// How many of its channel keys the edge lets through.
    pub(crate) channel_keys: u16,
    /// Where an answer of several pages goes on.
    pub(crate) cursor: Option<[u8; 32]>,
}

impl FederatedOperation {
    /// Returns the operation's registered opcode.
    pub(crate) const fn opcode(&self) -> FederationOpcode {
        match self {
            Self::SessionOpen { .. } => FederationOpcode::SessionOpen,
            Self::SessionClose { .. } => FederationOpcode::SessionClose,
            Self::Command(_) => FederationOpcode::Command,
            Self::Login { .. } => FederationOpcode::Login,
        }
    }

    /// Encodes the operation as its `operation.<opcode>` object.
    pub(crate) fn to_object(&self) -> Result<SchemaObject, CodecError> {
        let fields = match self {
            Self::SessionOpen {
                logged_in,
                nickname,
                realname,
            } => vec![
                presence(*logged_in),
                opaque(nickname.presentation().as_bytes())?,
                opaque(realname.as_str().as_bytes())?,
            ],
            Self::SessionClose { session_id, reason } => {
                vec![opaque(session_id.as_bytes())?, opaque(reason.as_bytes())?]
            }
            Self::Command(command) => command.fields()?,
            Self::Login {
                mechanism,
                first,
                message,
                channel_binding,
            } => vec![
                number(*mechanism),
                presence(*first),
                opaque(message)?,
                optional_token(channel_binding.as_ref())?,
            ],
        };
        SchemaObject::new(operation_schema_name(self.opcode()), fields)
    }

    /// Decodes one validated `operation.<opcode>` object.
    pub(crate) fn from_object(
        opcode: FederationOpcode,
        object: &SchemaObject,
    ) -> Result<Self, CodecError> {
        expect_schema(object, operation_schema_name(opcode))?;
        Ok(match opcode {
            FederationOpcode::SessionOpen => Self::SessionOpen {
                logged_in: presence_of(object, "logged_in")?,
                nickname: Nickname::parse(text(object, "nickname")?)
                    .map_err(|_| CodecError::CrossReference)?,
                realname: DisplayName::prepare(text(object, "realname")?)
                    .map_err(|_| CodecError::CrossReference)?,
            },
            FederationOpcode::SessionClose => Self::SessionClose {
                session_id: session_of(object)?,
                reason: owned_text(object, "reason")?,
            },
            FederationOpcode::Command => Self::Command(ClientCommand::from_object(object)?),
            FederationOpcode::Login => Self::Login {
                mechanism: numbered(object, "mechanism")?,
                first: presence_of(object, "first")?,
                message: Zeroizing::new(opaque_field(object, "message")?.to_vec()),
                channel_binding: optional_fixed(object, "channel_binding")?,
            },
        })
    }
}

impl ClientCommand {
    fn fields(&self) -> Result<Vec<WireValue>, CodecError> {
        Ok(vec![
            opaque(self.session_id.as_bytes())?,
            opaque(self.line.as_bytes())?,
            opaque(self.capabilities.as_bytes())?,
            presence(self.charged),
            unsigned_value(u64::from(self.channel_keys)),
            optional_token(self.cursor.as_ref())?,
        ])
    }

    fn from_object(object: &SchemaObject) -> Result<Self, CodecError> {
        Ok(Self {
            session_id: session_of(object)?,
            line: Zeroizing::new(owned_text(object, "line")?),
            capabilities: owned_text(object, "capabilities")?,
            charged: presence_of(object, "charged")?,
            channel_keys: unsigned_u16(object, "channel_keys")?,
            cursor: optional_fixed(object, "cursor")?,
        })
    }
}

fn session_of(object: &SchemaObject) -> Result<SessionId, CodecError> {
    Ok(SessionId::from_bytes(fixed(object, "session_id")?))
}
