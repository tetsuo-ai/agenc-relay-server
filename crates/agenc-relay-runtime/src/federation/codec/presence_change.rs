//! The fields of the event that says who came online or went offline.

use agenc_relay_domain::PresenceChange;
use agenc_relay_federation_wire::access::{opaque_field, vector};
use agenc_relay_federation_wire::{CodecError, SchemaObject, WireValue};
use agenc_relay_types::{Nickname, UserId};

use super::{nickname_object, nickname_of};

const USER_ID_BYTES: usize = 16;

pub(super) fn presence_change_fields(
    change: &PresenceChange,
) -> Result<Vec<WireValue>, CodecError> {
    Ok(vec![
        user_ids(&change.watchers)?,
        nicknames(&change.offline)?,
        nicknames(&change.online)?,
    ])
}

pub(super) fn presence_change_of(object: &SchemaObject) -> Result<PresenceChange, CodecError> {
    Ok(PresenceChange {
        watchers: user_ids_of(object, "watcher_user_ids")?,
        offline: nicknames_of(object, "offline")?,
        online: nicknames_of(object, "online")?,
    })
}

fn user_ids(users: &[UserId]) -> Result<WireValue, CodecError> {
    let mut bytes = with_capacity(users.len().saturating_mul(USER_ID_BYTES))?;
    for user in users {
        bytes.extend_from_slice(user.as_bytes());
    }
    Ok(WireValue::Opaque(bytes))
}

/// The length of the field has been checked, so nothing is left over.
fn user_ids_of(object: &SchemaObject, name: &str) -> Result<Vec<UserId>, CodecError> {
    let (chunks, _) = opaque_field(object, name)?.as_chunks::<USER_ID_BYTES>();
    let mut users = with_capacity(chunks.len())?;
    users.extend(chunks.iter().copied().map(UserId::from_bytes));
    Ok(users)
}

fn nicknames(names: &[Nickname]) -> Result<WireValue, CodecError> {
    let mut objects = with_capacity(names.len())?;
    for name in names {
        objects.push(nickname_object(name)?);
    }
    Ok(WireValue::Vector(objects))
}

fn nicknames_of(object: &SchemaObject, name: &str) -> Result<Vec<Nickname>, CodecError> {
    let items = vector(object, name)?;
    let mut names = with_capacity(items.len())?;
    for item in items {
        names.push(nickname_of(item)?);
    }
    Ok(names)
}

fn with_capacity<T>(count: usize) -> Result<Vec<T>, CodecError> {
    let mut items = Vec::new();
    items
        .try_reserve_exact(count)
        .map_err(|_| CodecError::AllocationFailed)?;
    Ok(items)
}
