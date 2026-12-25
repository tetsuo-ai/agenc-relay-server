//! A checked change of one origin. Its row is part of a batch; the receipt of the batch makes it
//! the state of the table.

use agenc_relay_domain::federation::{OriginEntry, OriginKey, OriginStatus};
use agenc_relay_storage::federation_records::{
    FederationOriginRecord, ORIGIN_RECORD_KIND, OriginRowStatus, origin_key,
};
use agenc_relay_storage::{PersistentRecordValue, TableId};

use super::{FederationCoordinator, Violation, close_sessions};
use crate::federation::coordinator::retention;
use crate::state_core::StateCoreContext;
use crate::state_core::durable::RecordWrite;

pub(in super::super) struct OriginChange {
    pub(in super::super) key: OriginKey,
    entry: OriginEntry,
    /// What an ADD or UPDATE declares. An origin that ends keeps its last declaration.
    declaration: Option<Vec<u8>>,
    /// The second at which the rows of an ended origin go.
    expires_at: Option<u64>,
}

impl OriginChange {
    /// An origin that its edge has declared.
    pub(super) const fn declared(key: OriginKey, entry: OriginEntry, declaration: Vec<u8>) -> Self {
        Self {
            key,
            entry,
            declaration: Some(declaration),
            expires_at: None,
        }
    }

    /// An origin that ends.
    pub(in super::super) fn ended(
        context: &StateCoreContext,
        key: OriginKey,
        entry: OriginEntry,
    ) -> Self {
        Self {
            key,
            entry,
            declaration: None,
            expires_at: retention::expiry(context),
        }
    }

    /// An origin that this coordinator ends, whatever its edge has said about it.
    pub(in super::super) fn fenced(
        coordinator: &FederationCoordinator,
        context: &StateCoreContext,
        key: OriginKey,
    ) -> Result<Self, Violation> {
        let entry = coordinator.origins.origin(&key).ok_or(Violation::Origin)?;
        let status = OriginStatus::Fenced;
        let mut change = Self::ended(context, key, OriginEntry { status, ..entry });
        let held = coordinator.held_origins.get(&key);
        if let Some(since_deletion) = held.and_then(|held| held.expires_at) {
            change.expires_at = Some(since_deletion);
        }
        Ok(change)
    }

    pub(in super::super) fn row(
        &self,
        coordinator: &FederationCoordinator,
        revision: u64,
    ) -> Result<RecordWrite, Violation> {
        let held = coordinator.held_origins.get(&self.key);
        let declaration = self
            .declaration
            .as_ref()
            .or_else(|| held.map(|held| &held.declaration))
            .ok_or(Violation::Origin)?;
        row(
            self.key,
            &self.entry,
            declaration,
            self.expires_at,
            revision,
        )
    }

    /// The change is stored.
    pub(in super::super) fn commit(
        self,
        coordinator: &mut FederationCoordinator,
        context: &StateCoreContext,
    ) {
        coordinator.origins.restore_origin(self.key, self.entry);
        let held = coordinator.held_origins.entry(self.key).or_default();
        if let Some(declaration) = self.declaration {
            held.declaration = declaration;
        }
        if self.entry.status == OriginStatus::Live {
            return;
        }
        held.expires_at = self.expires_at;
        coordinator.logins.forget(&self.key);
        coordinator.retention.ended(self.key, self.expires_at);
        if self.entry.status == OriginStatus::Deleted {
            close_sessions(coordinator, context, &self.key);
        }
    }
}

/// The row of an origin as it is, but for the sequence of its next operation. An origin that was
/// deleted still serves the operations before its deletion.
pub(in super::super) fn advanced_row(
    coordinator: &FederationCoordinator,
    key: OriginKey,
    next_sequence: u64,
    revision: u64,
) -> Result<RecordWrite, Violation> {
    let entry = coordinator.origins.origin(&key).ok_or(Violation::Origin)?;
    let held = coordinator
        .held_origins
        .get(&key)
        .ok_or(Violation::Origin)?;
    let entry = OriginEntry {
        next_sequence,
        ..entry
    };
    row(key, &entry, &held.declaration, held.expires_at, revision)
}

fn row(
    key: OriginKey,
    entry: &OriginEntry,
    declaration: &[u8],
    expires_at: Option<u64>,
    revision: u64,
) -> Result<RecordWrite, Violation> {
    let body = FederationOriginRecord {
        origin_object: declaration.to_vec(),
        origin_object_id: entry.object_id,
        // A deleted origin is recorded at the sequence its edge deleted it,
        // so a restart fences everything that would follow.
        next_sequence: entry.deleted_after.unwrap_or(entry.next_sequence),
        status: match entry.status {
            OriginStatus::Live => OriginRowStatus::Live,
            OriginStatus::Deleted => OriginRowStatus::Deleted,
            OriginStatus::Fenced => OriginRowStatus::Fenced,
        },
    };
    let table = TableId::FederationOrigin;
    let origin_id = *key.origin_id.as_bytes();
    let stored = origin_key(key.home_server_id, key.server_incarnation, origin_id)
        .map_err(|_| Violation::Codec)?;
    body.encode()
        .and_then(|body| {
            let kind = ORIGIN_RECORD_KIND;
            PersistentRecordValue::new(table, kind, revision, 0, expires_at, Vec::new(), body)
        })
        .and_then(|value| value.encode())
        .map_err(|_| Violation::Codec)
        .and_then(|value| RecordWrite::put(table, stored, value).map_err(|_| Violation::Codec))
}
