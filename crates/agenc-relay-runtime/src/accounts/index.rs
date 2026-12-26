//! The login index: which account a private login name belongs to.
//!
//! Storage names a login only by a keyed digest. The service holds the whole index in memory, so
//! finding a login takes the same work whether it exists or not. While the operator replaces the
//! key of the index, a row may still lie under the previous one. The first change that touches such
//! a row writes it under the current key.

use std::collections::BTreeMap;

use agenc_relay_crypto::{LoginIndexKey, derive_login_index};
use agenc_relay_storage::{
    LOGIN_INDEX_KEY_STATE_KEY, LoginIndexKeyState, LoginIndexStoredKey, LoginIndexValue,
    LoginIndexValueKind, StorageError, StoredKey, TableId,
};
use agenc_relay_types::{AccountId, NetworkId, NormalizedLogin, OpaqueCredentialId};

use super::rows::{Effect, RowEnd, Rows};
use crate::RuntimeError;
use crate::admission::LoginHashKey;
use crate::state_core::durable::DurableIndex;

/// The account that a login belongs to.
#[derive(Clone)]
pub(crate) struct LoginOwner {
    /// The account.
    pub(crate) account_id: AccountId,
    /// Names the account's password record in an exchange.
    pub(crate) credential_id: OpaqueCredentialId,
}

/// What a stored change does to the index in memory.
pub(super) enum IndexEffect {
    /// The login under this key belongs to an account now.
    Given(StoredKey, LoginOwner),
    /// No account is found under this key any more.
    Freed(StoredKey),
    /// The number of rows under the previous key changed.
    State(LoginIndexKeyState),
}

/// Every login of the network.
pub(super) struct LoginIndex {
    network: NetworkId,
    key: LoginIndexKey,
    previous_key: Option<LoginIndexKey>,
    state: LoginIndexKeyState,
    pub(super) owners: BTreeMap<StoredKey, LoginOwner>,
}

impl LoginIndex {
    /// Takes the index as storage holds it. The keys have to be those with which it was written.
    pub(super) fn new(
        network: NetworkId,
        key: LoginIndexKey,
        previous_key: Option<LoginIndexKey>,
        state: LoginIndexKeyState,
        owners: BTreeMap<StoredKey, LoginOwner>,
    ) -> Result<Self, RuntimeError> {
        state.validate_configured_keys(network, &key, previous_key.as_ref())?;
        Ok(Self {
            network,
            key,
            previous_key,
            state,
            owners,
        })
    }

    /// Names a login for the limit on its attempts.
    pub(super) fn attempts_of(
        &self,
        login: &NormalizedLogin,
    ) -> Result<LoginHashKey, RuntimeError> {
        let digest = derive_login_index(&self.key, self.network, login)
            .map_err(|_| RuntimeError::InvalidValue)?;
        Ok(LoginHashKey::from_digest_bytes(
            *digest.expose_for_storage_key(),
        ))
    }

    /// Finds the owner of a login.
    pub(super) fn owner(
        &self,
        login: &NormalizedLogin,
    ) -> Result<Option<&LoginOwner>, RuntimeError> {
        let (current, previous) = self.places(login)?;
        let current = self.owners.get(&current.encode()?);
        let previous = previous.and_then(|key| self.owners.get(&key));
        Ok(current.or(previous))
    }

    /// Whether a login has an owner, or had one that was deleted recently.
    pub(super) fn is_taken(
        &self,
        login: &NormalizedLogin,
        stored: &DurableIndex,
    ) -> Result<bool, RuntimeError> {
        let (current, previous) = self.places(login)?;
        let holds = |key: &StoredKey| stored.holds(TableId::LoginIndex, key);
        Ok(holds(&current.encode()?) || previous.as_ref().is_some_and(holds))
    }

    /// Gives a login to an account.
    pub(super) fn put_owner(
        &self,
        login: &NormalizedLogin,
        owner: LoginOwner,
        rows: &mut Rows,
    ) -> Result<(), RuntimeError> {
        let kind = LoginIndexValueKind::Live {
            account_id: owner.account_id,
            opaque_credential_id: owner.credential_id.clone(),
        };
        let key = self.put(login, kind, rows)?;
        rows.effects
            .push(Effect::Index(IndexEffect::Given(key, owner)));
        Ok(())
    }

    /// Keeps the login of a deleted account from being taken until the second `until`.
    pub(super) fn bury(
        &self,
        login: &NormalizedLogin,
        until: u64,
        rows: &mut Rows,
    ) -> Result<(), RuntimeError> {
        let kind = LoginIndexValueKind::Deleted { expires_at: until };
        let key = self.put(login, kind, rows)?;
        rows.effects
            .push(Effect::Index(IndexEffect::Freed(key.clone())));
        rows.effects.push(Effect::Kept(RowEnd {
            second: until,
            table: TableId::LoginIndex,
            key,
        }));
        Ok(())
    }

    /// Writes the row of a login under the current key, if it still lies under the previous one.
    pub(super) fn renew(
        &self,
        login: &NormalizedLogin,
        rows: &mut Rows,
    ) -> Result<(), RuntimeError> {
        let (_, previous) = self.places(login)?;
        match previous.and_then(|key| self.owners.get(&key)) {
            Some(owner) => self.put_owner(login, owner.clone(), rows),
            None => Ok(()),
        }
    }

    /// Deletes rows whose time is over.
    pub(super) fn expire<'a>(
        &self,
        keys: impl Iterator<Item = &'a StoredKey>,
        rows: &mut Rows,
    ) -> Result<(), RuntimeError> {
        let mut state = self.state;
        for key in keys {
            rows.delete(TableId::LoginIndex, key.clone())?;
            if LoginIndexStoredKey::decode(key.as_bytes())?.generation()
                != self.state.current_generation()
            {
                state = state.decrement_previous()?;
            }
        }
        if state != self.state {
            put_state(state, rows)?;
        }
        Ok(())
    }

    /// Takes over what has been stored.
    pub(super) fn apply(&mut self, effect: IndexEffect) {
        match effect {
            IndexEffect::Given(key, owner) => {
                self.owners.insert(key, owner);
            }
            IndexEffect::Freed(key) => {
                self.owners.remove(&key);
            }
            IndexEffect::State(state) => self.state = state,
        }
    }

    /// Returns under which key a login is stored, and under which one it may still lie while the
    /// key of the index is being replaced.
    fn places(
        &self,
        login: &NormalizedLogin,
    ) -> Result<(LoginIndexStoredKey, Option<StoredKey>), StorageError> {
        let place = |generation, key| {
            LoginIndexStoredKey::new(generation, derive_login_index(key, self.network, login)?)
        };
        let current = place(self.state.current_generation(), &self.key)?;
        let previous = match (self.state.previous(), &self.previous_key) {
            (Some((generation, _)), Some(key)) => Some(place(generation, key)?.encode()?),
            _ => None,
        };
        Ok((current, previous))
    }

    /// Writes the row of a login under the current key and returns the row's key.
    fn put(
        &self,
        login: &NormalizedLogin,
        kind: LoginIndexValueKind,
        rows: &mut Rows,
    ) -> Result<StoredKey, RuntimeError> {
        let (place, previous) = self.places(login)?;
        let key = place.encode()?;
        let value = LoginIndexValue::new(&place, kind)?;
        rows.put(TableId::LoginIndex, key.clone(), value.encode()?)?;
        if let Some(previous) = previous.filter(|key| self.owners.contains_key(key)) {
            rows.delete(TableId::LoginIndex, previous.clone())?;
            rows.effects
                .push(Effect::Index(IndexEffect::Freed(previous)));
            put_state(self.state.decrement_previous()?, rows)?;
        }
        Ok(key)
    }
}

fn put_state(state: LoginIndexKeyState, rows: &mut Rows) -> Result<(), RuntimeError> {
    let key = StoredKey::new(LOGIN_INDEX_KEY_STATE_KEY.to_vec())?;
    rows.put(TableId::LoginIndexKeyState, key, state.encode()?)?;
    rows.effects.push(Effect::Index(IndexEffect::State(state)));
    Ok(())
}
