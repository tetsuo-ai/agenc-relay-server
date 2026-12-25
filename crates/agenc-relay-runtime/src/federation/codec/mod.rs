//! Mapping between domain federation values and wire schema objects.
//!
//! Both roles use this module: the coordinator encodes projection events,
//! standing entries, and results, and the edge decodes them into the same
//! domain types before applying them to its replica. Every decoder validates
//! the closed enumerations and identifier shapes it reads; the generic codec
//! already enforced lengths, so the checks here are semantic only.

pub(crate) mod events;
pub(crate) mod history;
mod numbers;
pub(crate) mod operations;
mod presence_change;
pub(crate) mod projection;
pub(crate) mod results;

use agenc_relay_domain::federation::{
    AccountRecord, ActorView, ChannelDetailRecord, DeliveredMessageRecord, DeliveryTarget,
    InviteRecord, MembershipRecord, MembershipView, ProjectedModeChange, SessionEventView,
    SessionRecord, SourceView,
};
use agenc_relay_domain::{
    AccountLabelValue, ChannelNameValue, DisplayNameValue, NicknameValue, Principal,
};
use agenc_relay_federation_wire::access::{
    expect_schema, fixed, opaque, opaque_field, structure, text, unsigned, unsigned_u16, vector,
};
use agenc_relay_federation_wire::{CanonicalEncode, CodecError, SchemaObject, WireValue};
use agenc_relay_types::{
    AccountId, ChannelInstanceId, ChannelMode, FederationMaskKind, Generation, InviteId,
    MaskSubject, MessageId, Presence, PrincipalKind, PublicCloak, Revision, ServerId, SessionId,
    TargetKind, TypedMask, UserId, UtcSecond,
};

use self::numbers::{number, numbered};

fn presence(present: bool) -> WireValue {
    number(if present {
        Presence::Present
    } else {
        Presence::Absent
    })
}

fn presence_of(object: &SchemaObject, name: &str) -> Result<bool, CodecError> {
    Ok(numbered::<Presence>(object, name)? == Presence::Present)
}

/// Encodes an optional nested object as an opaque field, empty when absent.
pub(crate) fn encoded_or_empty(object: Option<&SchemaObject>) -> Result<WireValue, CodecError> {
    match object {
        Some(object) => opaque(object.encode_canonical()?.as_slice()),
        None => opaque(&[]),
    }
}

/// Encodes a token of 32 bytes, empty when absent.
fn optional_token(token: Option<&[u8; 32]>) -> Result<WireValue, CodecError> {
    opaque(token.map_or(&[], |token| token.as_slice()))
}

fn unsigned_value(value: u64) -> WireValue {
    WireValue::Unsigned(value)
}

fn revision_of(object: &SchemaObject, name: &str) -> Result<Revision, CodecError> {
    Revision::new(unsigned(object, name)?).map_err(|_| CodecError::IntegerOutOfRange)
}

fn generation_of(object: &SchemaObject, name: &str) -> Result<Generation, CodecError> {
    Generation::new(unsigned(object, name)?).map_err(|_| CodecError::IntegerOutOfRange)
}

fn utc_of(object: &SchemaObject, name: &str) -> Result<UtcSecond, CodecError> {
    Ok(UtcSecond::from_unix_seconds(unsigned(object, name)?))
}

fn owned_text(object: &SchemaObject, name: &str) -> Result<String, CodecError> {
    let value = text(object, name)?;
    let mut owned = String::new();
    owned
        .try_reserve_exact(value.len())
        .map_err(|_| CodecError::AllocationFailed)?;
    owned.push_str(value);
    Ok(owned)
}

/// Reads a text that can be missing, which its presence flag tells from an empty one.
fn optional_text(
    object: &SchemaObject,
    presence: &str,
    name: &str,
) -> Result<Option<String>, CodecError> {
    presence_of(object, presence)?
        .then(|| owned_text(object, name))
        .transpose()
}

fn account_id_of(object: &SchemaObject, name: &str) -> Result<AccountId, CodecError> {
    AccountId::parse_wire_bytes(opaque_field(object, name)?).map_err(|_| CodecError::CrossReference)
}

fn optional_account_id(object: &SchemaObject, name: &str) -> Result<Option<AccountId>, CodecError> {
    match opaque_field(object, name)? {
        [] => Ok(None),
        bytes => AccountId::parse_wire_bytes(bytes)
            .map(Some)
            .map_err(|_| CodecError::CrossReference),
    }
}

fn account_text(account: AccountId) -> Result<WireValue, CodecError> {
    opaque(account.to_text().as_bytes())
}

pub(crate) fn nickname_object(nickname: &NicknameValue) -> Result<SchemaObject, CodecError> {
    SchemaObject::new(
        "FederationNickname",
        vec![opaque(nickname.presentation().as_bytes())?],
    )
}

pub(crate) fn nickname_of(object: &SchemaObject) -> Result<NicknameValue, CodecError> {
    expect_schema(object, "FederationNickname")?;
    NicknameValue::parse(text(object, "value")?).map_err(|_| CodecError::CrossReference)
}

pub(crate) fn channel_name_object(name: &str) -> Result<SchemaObject, CodecError> {
    SchemaObject::new("FederationChannelName", vec![opaque(name.as_bytes())?])
}

pub(crate) fn channel_name_of(object: &SchemaObject) -> Result<ChannelNameValue, CodecError> {
    expect_schema(object, "FederationChannelName")?;
    ChannelNameValue::parse(text(object, "value")?).map_err(|_| CodecError::CrossReference)
}

fn cloak_object(cloak: &PublicCloak) -> Result<SchemaObject, CodecError> {
    SchemaObject::new(
        "FederationPublicCloak",
        vec![
            opaque(cloak.user_component())?,
            opaque(cloak.host_component())?,
        ],
    )
}

fn cloak_of(object: &SchemaObject) -> Result<PublicCloak, CodecError> {
    expect_schema(object, "FederationPublicCloak")?;
    PublicCloak::from_components(
        fixed(object, "user_component")?,
        fixed(object, "host_component")?,
    )
    .map_err(|_| CodecError::CrossReference)
}

fn label_value(label: Option<&AccountLabelValue>) -> Result<WireValue, CodecError> {
    opaque(label.map_or("", AccountLabelValue::as_str).as_bytes())
}

fn label_of(object: &SchemaObject, name: &str) -> Result<Option<AccountLabelValue>, CodecError> {
    match text(object, name)? {
        "" => Ok(None),
        label => AccountLabelValue::parse(label)
            .map(Some)
            .map_err(|_| CodecError::CrossReference),
    }
}

pub(crate) fn source_view_object(view: &SourceView) -> Result<SchemaObject, CodecError> {
    SchemaObject::new(
        "FederationSourceView",
        vec![
            opaque(view.user_id.as_bytes())?,
            WireValue::Structure(nickname_object(&view.nickname)?),
            WireValue::Structure(cloak_object(&view.public_cloak)?),
            label_value(view.account_label.as_ref())?,
        ],
    )
}

pub(crate) fn source_view_of(object: &SchemaObject) -> Result<SourceView, CodecError> {
    expect_schema(object, "FederationSourceView")?;
    Ok(SourceView {
        user_id: UserId::from_bytes(fixed(object, "user_id")?),
        nickname: nickname_of(structure(object, "nickname")?)?,
        public_cloak: cloak_of(structure(object, "public_cloak")?)?,
        account_label: label_of(object, "account_label")?,
    })
}

pub(crate) fn session_projection_object(
    record: &SessionRecord,
) -> Result<SchemaObject, CodecError> {
    let (account, generation) = match record.account {
        Some((account, generation)) => (account_text(account)?, generation.get()),
        None => (opaque(&[])?, 0),
    };
    SchemaObject::new(
        "FederationSessionProjection",
        vec![
            opaque(record.session_id.as_bytes())?,
            opaque(record.user_id.as_bytes())?,
            opaque(record.home_server_id.as_bytes())?,
            unsigned_value(record.session_revision.get()),
            account,
            unsigned_value(generation),
            WireValue::Structure(nickname_object(&record.nickname)?),
            opaque(record.display_name.as_str().as_bytes())?,
            WireValue::Structure(cloak_object(&record.public_cloak)?),
            label_value(record.account_label.as_ref())?,
            presence(record.away.is_some()),
            opaque(record.away.as_deref().unwrap_or("").as_bytes())?,
        ],
    )
}

pub(crate) fn session_projection_of(object: &SchemaObject) -> Result<SessionRecord, CodecError> {
    expect_schema(object, "FederationSessionProjection")?;
    let account = optional_account_id(object, "account_id")?;
    let generation = generation_of(object, "account_session_generation")?;
    if account.is_some() == (generation.get() == 0) {
        return Err(CodecError::CrossReference);
    }
    Ok(SessionRecord {
        session_id: SessionId::from_bytes(fixed(object, "session_id")?),
        user_id: UserId::from_bytes(fixed(object, "user_id")?),
        home_server_id: ServerId::from_bytes(fixed(object, "home_server_id")?),
        session_revision: revision_of(object, "session_revision")?,
        account: account.map(|account| (account, generation)),
        nickname: nickname_of(structure(object, "nickname")?)?,
        display_name: DisplayNameValue::prepare(text(object, "display_name")?)
            .map_err(|_| CodecError::CrossReference)?,
        public_cloak: cloak_of(structure(object, "public_cloak")?)?,
        account_label: label_of(object, "account_label")?,
        away: optional_text(object, "away_kind", "away_text")?,
    })
}

pub(crate) fn session_event_view_object(
    view: &SessionEventView,
) -> Result<SchemaObject, CodecError> {
    let projection = view
        .home_projection
        .as_ref()
        .map(session_projection_object)
        .transpose()?;
    SchemaObject::new(
        "FederationSessionEventView",
        vec![
            WireValue::Structure(source_view_object(&view.source)?),
            encoded_or_empty(projection.as_ref())?,
            channel_ids_value(&view.channels)?,
        ],
    )
}

pub(crate) fn session_event_view_of(
    object: &SchemaObject,
    budget: &mut agenc_relay_federation_wire::DecodeBudget,
) -> Result<SessionEventView, CodecError> {
    expect_schema(object, "FederationSessionEventView")?;
    let source = source_view_of(structure(object, "source")?)?;
    let encoded = opaque_field(object, "home_session_projection")?;
    let home_projection = if encoded.is_empty() {
        None
    } else {
        let nested = SchemaObject::decode_exact("FederationSessionProjection", encoded, budget)?;
        let record = session_projection_of(&nested)?;
        if record.user_id != source.user_id {
            return Err(CodecError::CrossReference);
        }
        Some(record)
    };
    Ok(SessionEventView {
        source,
        home_projection,
        channels: channel_ids_of(vector(object, "channels")?)?,
    })
}

pub(crate) fn channel_ids_value(channels: &[ChannelInstanceId]) -> Result<WireValue, CodecError> {
    let mut encoded = Vec::new();
    encoded
        .try_reserve_exact(channels.len())
        .map_err(|_| CodecError::AllocationFailed)?;
    for channel in channels {
        encoded.push(SchemaObject::new(
            "FederationChannelId",
            vec![opaque(channel.as_bytes())?],
        )?);
    }
    Ok(WireValue::Vector(encoded))
}

/// Reads channels, which are in ascending order.
pub(crate) fn channel_ids_of(items: &[SchemaObject]) -> Result<Vec<ChannelInstanceId>, CodecError> {
    let mut channels = Vec::new();
    channels
        .try_reserve_exact(items.len())
        .map_err(|_| CodecError::AllocationFailed)?;
    for item in items {
        expect_schema(item, "FederationChannelId")?;
        let channel = ChannelInstanceId::from_bytes(fixed(item, "value")?);
        if channels.last().is_some_and(|last| *last >= channel) {
            return Err(CodecError::CrossReference);
        }
        channels.push(channel);
    }
    Ok(channels)
}

pub(crate) fn channel_detail_object(
    detail: &ChannelDetailRecord,
) -> Result<SchemaObject, CodecError> {
    SchemaObject::new(
        "FederationChannelDetail",
        vec![
            opaque(detail.channel_id.as_bytes())?,
            WireValue::Structure(channel_name_object(detail.name.canonical())?),
            WireValue::Structure(channel_name_object(detail.name.presentation())?),
            unsigned_value(detail.channel_revision.get()),
            number(detail.visibility),
            number(detail.persistence),
            unsigned_value(u64::from(detail.simple_mode_bits)),
            number(detail.history),
        ],
    )
}

pub(crate) fn channel_detail_of(object: &SchemaObject) -> Result<ChannelDetailRecord, CodecError> {
    expect_schema(object, "FederationChannelDetail")?;
    let name = channel_name_of(structure(object, "display_name")?)?;
    let canonical = channel_name_of(structure(object, "canonical_name")?)?;
    if canonical.canonical() != name.canonical() {
        return Err(CodecError::CrossReference);
    }
    Ok(ChannelDetailRecord {
        channel_id: ChannelInstanceId::from_bytes(fixed(object, "channel_instance_id")?),
        name,
        channel_revision: revision_of(object, "channel_revision")?,
        visibility: numbered(object, "visibility")?,
        persistence: numbered(object, "persistence_policy")?,
        simple_mode_bits: unsigned_u16(object, "simple_mode_bits")?,
        history: numbered(object, "history_policy")?,
    })
}

pub(crate) fn membership_object(record: &MembershipRecord) -> Result<SchemaObject, CodecError> {
    SchemaObject::new(
        "FederationMembership",
        vec![
            opaque(record.channel_id.as_bytes())?,
            opaque(record.user_id.as_bytes())?,
            number(record.role),
            unsigned_value(record.membership_revision.get()),
            unsigned_value(record.joined_at.get()),
        ],
    )
}

pub(crate) fn membership_of(object: &SchemaObject) -> Result<MembershipRecord, CodecError> {
    expect_schema(object, "FederationMembership")?;
    Ok(MembershipRecord {
        channel_id: ChannelInstanceId::from_bytes(fixed(object, "channel_instance_id")?),
        user_id: UserId::from_bytes(fixed(object, "user_id")?),
        role: numbered(object, "role")?,
        membership_revision: revision_of(object, "membership_revision")?,
        joined_at: utc_of(object, "joined_at")?,
    })
}

pub(crate) fn membership_view_object(view: &MembershipView) -> Result<SchemaObject, CodecError> {
    SchemaObject::new(
        "FederationMembershipView",
        vec![
            WireValue::Structure(membership_object(&view.membership)?),
            WireValue::Structure(source_view_object(&view.source)?),
        ],
    )
}

pub(crate) fn membership_view_of(object: &SchemaObject) -> Result<MembershipView, CodecError> {
    expect_schema(object, "FederationMembershipView")?;
    let membership = membership_of(structure(object, "membership")?)?;
    let source = source_view_of(structure(object, "source")?)?;
    if membership.user_id != source.user_id {
        return Err(CodecError::CrossReference);
    }
    Ok(MembershipView { membership, source })
}

fn principal_object(principal: Principal) -> Result<SchemaObject, CodecError> {
    let (kind, identifier) = match principal {
        Principal::Account(account) => (PrincipalKind::AccountPrincipal, account_text(account)?),
        Principal::Guest(user) => (PrincipalKind::GuestPrincipal, opaque(user.as_bytes())?),
    };
    SchemaObject::new("PrincipalRef", vec![number(kind), identifier])
}

fn principal_of(object: &SchemaObject) -> Result<Principal, CodecError> {
    expect_schema(object, "PrincipalRef")?;
    Ok(match numbered(object, "kind")? {
        PrincipalKind::AccountPrincipal => Principal::Account(account_id_of(object, "identifier")?),
        PrincipalKind::GuestPrincipal => {
            Principal::Guest(UserId::from_bytes(fixed(object, "identifier")?))
        }
    })
}

pub(crate) fn invite_projection_object(record: &InviteRecord) -> Result<SchemaObject, CodecError> {
    SchemaObject::new(
        "FederationInviteProjection",
        vec![
            opaque(record.channel_id.as_bytes())?,
            opaque(record.invite_id.as_bytes())?,
            WireValue::Structure(principal_object(record.target)?),
            opaque(record.inviter_user_id.as_bytes())?,
            unsigned_value(record.creation_revision.get()),
            unsigned_value(record.expires_at.get()),
        ],
    )
}

pub(crate) fn invite_projection_of(object: &SchemaObject) -> Result<InviteRecord, CodecError> {
    expect_schema(object, "FederationInviteProjection")?;
    Ok(InviteRecord {
        channel_id: ChannelInstanceId::from_bytes(fixed(object, "channel_instance_id")?),
        invite_id: InviteId::from_bytes(fixed(object, "invite_id")?),
        target: principal_of(structure(object, "target_principal")?)?,
        inviter_user_id: UserId::from_bytes(fixed(object, "inviter_user_id")?),
        creation_revision: revision_of(object, "creation_revision")?,
        expires_at: utc_of(object, "expires_at")?,
    })
}

pub(crate) fn account_projection_object(
    record: &AccountRecord,
) -> Result<SchemaObject, CodecError> {
    SchemaObject::new(
        "FederationAccountProjection",
        vec![
            account_text(record.account_id)?,
            unsigned_value(record.account_session_generation.get()),
            unsigned_value(record.account_revision.get()),
        ],
    )
}

pub(crate) fn account_projection_of(object: &SchemaObject) -> Result<AccountRecord, CodecError> {
    expect_schema(object, "FederationAccountProjection")?;
    Ok(AccountRecord {
        account_id: account_id_of(object, "account_id")?,
        account_session_generation: generation_of(object, "account_session_generation")?,
        account_revision: revision_of(object, "account_revision")?,
    })
}

pub(crate) fn actor_view_object(actor: &ActorView) -> Result<SchemaObject, CodecError> {
    let source = actor.0.as_ref().map(source_view_object).transpose()?;
    SchemaObject::new(
        "FederationActorView",
        vec![
            presence(actor.0.is_some()),
            encoded_or_empty(source.as_ref())?,
        ],
    )
}

pub(crate) fn actor_view_of(
    object: &SchemaObject,
    budget: &mut agenc_relay_federation_wire::DecodeBudget,
) -> Result<ActorView, CodecError> {
    expect_schema(object, "FederationActorView")?;
    let present = presence_of(object, "user_present")?;
    let encoded = opaque_field(object, "source")?;
    if present != !encoded.is_empty() {
        return Err(CodecError::CrossReference);
    }
    if !present {
        return Ok(ActorView(None));
    }
    let nested = SchemaObject::decode_exact("FederationSourceView", encoded, budget)?;
    Ok(ActorView(Some(source_view_of(&nested)?)))
}

/// The kind, quiet flag and value of one canonical mask. The value of a user
/// mask is the raw User ID.
fn typed_mask_object(mask: &str) -> Result<SchemaObject, CodecError> {
    let mask = TypedMask::parse(mask).map_err(|_| CodecError::CrossReference)?;
    let (kind, value) = match mask.subject() {
        MaskSubject::Account(account) => {
            let account = opaque(account.to_text().as_bytes())?;
            (FederationMaskKind::AccountMask, account)
        }
        MaskSubject::User(user_id) => (FederationMaskKind::UserMask, opaque(user_id.as_bytes())?),
        MaskSubject::Nickname(glob) => (
            FederationMaskKind::NicknameGlob,
            opaque(glob.pattern().as_bytes())?,
        ),
        MaskSubject::Cloak(glob) => (
            FederationMaskKind::CloakGlob,
            opaque(glob.pattern().as_bytes())?,
        ),
    };
    SchemaObject::new(
        "FederationTypedMask",
        vec![number(kind), presence(mask.is_quiet()), value],
    )
}

fn typed_mask_of(object: &SchemaObject) -> Result<String, CodecError> {
    expect_schema(object, "FederationTypedMask")?;
    let quiet = if presence_of(object, "quiet")? {
        "$q:"
    } else {
        ""
    };
    let mask = match numbered(object, "kind")? {
        FederationMaskKind::AccountMask => format!("{quiet}$a:{}", text(object, "value")?),
        FederationMaskKind::UserMask => {
            let user_id = UserId::from_bytes(fixed(object, "value")?);
            format!("{quiet}$u:{}", user_id.to_base64url())
        }
        FederationMaskKind::NicknameGlob => format!("{quiet}$n:{}", text(object, "value")?),
        FederationMaskKind::CloakGlob => format!("{quiet}$c:{}", text(object, "value")?),
    };
    TypedMask::parse(&mask).map_err(|_| CodecError::CrossReference)?;
    Ok(mask)
}

/// Encodes one projected mode change as `FederationProjectedModeChange`.
/// The argument of a list is a mask, that of a role the membership.
pub(crate) fn projected_mode_change_object(
    change: &ProjectedModeChange,
) -> Result<SchemaObject, CodecError> {
    let argument = match change {
        ProjectedModeChange::List { mask, .. } => typed_mask_object(mask)?
            .encode_canonical()?
            .as_slice()
            .to_vec(),
        ProjectedModeChange::Key { present, .. } => u16::from(*present).to_be_bytes().to_vec(),
        ProjectedModeChange::Limit { limit, .. } => limit.to_be_bytes().to_vec(),
        ProjectedModeChange::Simple { .. } => Vec::new(),
        ProjectedModeChange::Prefix { view, .. } => membership_view_object(view)?
            .encode_canonical()?
            .as_slice()
            .to_vec(),
    };
    SchemaObject::new(
        "FederationProjectedModeChange",
        vec![
            number(change.direction()),
            number(change.mode()),
            opaque(&argument)?,
        ],
    )
}

pub(crate) fn projected_mode_change_of(
    object: &SchemaObject,
    budget: &mut agenc_relay_federation_wire::DecodeBudget,
) -> Result<ProjectedModeChange, CodecError> {
    expect_schema(object, "FederationProjectedModeChange")?;
    let direction = numbered(object, "direction")?;
    let mode = numbered(object, "mode")?;
    let argument = opaque_field(object, "argument")?;
    let change = match mode {
        ChannelMode::Ban | ChannelMode::BanException | ChannelMode::InviteException => {
            ProjectedModeChange::List {
                direction,
                mode,
                mask: typed_mask_of(&SchemaObject::decode_exact(
                    "FederationTypedMask",
                    argument,
                    budget,
                )?)?,
            }
        }
        ChannelMode::Key => ProjectedModeChange::Key {
            direction,
            present: match argument {
                [0, 0] => false,
                [0, 1] => true,
                _ => return Err(CodecError::CrossReference),
            },
        },
        ChannelMode::MemberLimit => ProjectedModeChange::Limit {
            direction,
            limit: u32::from_be_bytes(
                argument
                    .try_into()
                    .map_err(|_| CodecError::CrossReference)?,
            ),
        },
        ChannelMode::InviteOnly
        | ChannelMode::Moderated
        | ChannelMode::Private
        | ChannelMode::Secret
        | ChannelMode::TopicProtected => {
            if !argument.is_empty() {
                return Err(CodecError::CrossReference);
            }
            ProjectedModeChange::Simple { direction, mode }
        }
        ChannelMode::Owner
        | ChannelMode::Admin
        | ChannelMode::Operator
        | ChannelMode::Halfop
        | ChannelMode::Voice => ProjectedModeChange::Prefix {
            direction,
            mode,
            view: membership_view_of(&SchemaObject::decode_exact(
                "FederationMembershipView",
                argument,
                budget,
            )?)?,
        },
    };
    Ok(change)
}

pub(crate) fn client_tag_object(key: &str, value: &str) -> Result<SchemaObject, CodecError> {
    SchemaObject::new(
        "FederationClientTag",
        vec![opaque(key.as_bytes())?, opaque(value.as_bytes())?],
    )
}

pub(crate) fn client_tags_of(
    objects: &[SchemaObject],
) -> Result<Vec<(String, String)>, CodecError> {
    let mut tags = Vec::new();
    tags.try_reserve_exact(objects.len())
        .map_err(|_| CodecError::AllocationFailed)?;
    for object in objects {
        expect_schema(object, "FederationClientTag")?;
        tags.push((owned_text(object, "key")?, owned_text(object, "value")?));
    }
    Ok(tags)
}

pub(crate) fn delivered_message_object(
    record: &DeliveredMessageRecord,
) -> Result<SchemaObject, CodecError> {
    let (target_kind, target_id, target_nickname) = match &record.target {
        DeliveryTarget::Channel(channel) => (TargetKind::ChannelTarget, channel.as_bytes(), ""),
        DeliveryTarget::User(user, nickname) => (
            TargetKind::UserTarget,
            user.as_bytes(),
            nickname.presentation(),
        ),
    };
    let mut tags = Vec::new();
    tags.try_reserve_exact(record.tags.len())
        .map_err(|_| CodecError::AllocationFailed)?;
    for (key, value) in &record.tags {
        tags.push(client_tag_object(key, value)?);
    }
    SchemaObject::new(
        "FederationDeliveredMessage",
        vec![
            opaque(record.message_id.as_bytes())?,
            number(record.kind),
            number(target_kind),
            opaque(target_id)?,
            opaque(target_nickname.as_bytes())?,
            WireValue::Structure(source_view_object(&record.sender)?),
            unsigned_value(record.target_revision.get()),
            unsigned_value(record.received_unix_milliseconds),
            WireValue::Vector(tags),
            opaque(record.body.as_bytes())?,
        ],
    )
}

pub(crate) fn delivered_message_of(
    object: &SchemaObject,
) -> Result<DeliveredMessageRecord, CodecError> {
    expect_schema(object, "FederationDeliveredMessage")?;
    let target_id: [u8; 16] = fixed(object, "target_id")?;
    let target = match numbered(object, "target_kind")? {
        TargetKind::ChannelTarget => {
            DeliveryTarget::Channel(ChannelInstanceId::from_bytes(target_id))
        }
        TargetKind::UserTarget => DeliveryTarget::User(
            UserId::from_bytes(target_id),
            NicknameValue::parse(text(object, "target_nickname")?)
                .map_err(|_| CodecError::CrossReference)?,
        ),
    };
    Ok(DeliveredMessageRecord {
        message_id: MessageId::from_bytes(fixed(object, "message_id")?),
        kind: numbered(object, "message_kind")?,
        target,
        sender: source_view_of(structure(object, "sender")?)?,
        target_revision: revision_of(object, "target_revision")?,
        received_unix_milliseconds: unsigned(object, "received_unix_milliseconds")?,
        tags: client_tags_of(vector(object, "tags")?)?,
        body: owned_text(object, "body")?,
    })
}

#[cfg(test)]
mod tests {
    mod presence_change;
    mod results;
    mod round_trip;
    mod session_change;
}
