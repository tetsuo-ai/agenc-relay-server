//! Exact address of the signed reservation BIND consumed, retained with the binding.
use super::{
    CompanionFault,
    ops::{Exec, Fail},
    request::{Outcome, state_row},
};
use crate::budget::{BackingReservationPort, MemoryPermit};
use agenc_relay_e2ee::wire::reply::E2eeReplyCode;
use agenc_relay_storage::e2ee_records::bound_reservation::{BoundReservation, KIND};
use agenc_relay_storage::{StoredKey, TableId};
use std::collections::BTreeMap;

type Id = [u8; 32];
const ENTRY_BACKING: usize = 512;

/// The fixed receipt and its independent global backing. The referenced envelope is loaded on demand.
#[derive(Default)]
pub(super) struct Grants(BTreeMap<(Id, Id), (BoundReservation, Option<MemoryPermit>)>);
impl Grants {
    pub(super) fn get(&self, conversation: &Id, binding: &Id) -> Option<BoundReservation> {
        self.0.get(&(*conversation, *binding)).map(|entry| entry.0)
    }
    pub(super) fn admit(
        &mut self,
        key: &StoredKey,
        bytes: &[u8],
        backing: Option<&BackingReservationPort>,
    ) -> Result<(), CompanionFault> {
        let row =
            BoundReservation::decode_keyed(key, bytes).map_err(|_| CompanionFault::Storage)?;
        if self.get(&row.conversation, &row.binding).is_some() {
            return Err(CompanionFault::Storage);
        }
        let memory = backing
            .map(|port| port.reserve(ENTRY_BACKING))
            .transpose()
            .map_err(|_| CompanionFault::Ceiling)?;
        self.0
            .insert((row.conversation, row.binding), (row, memory));
        Ok(())
    }
}

/// Commit the physical BIND grant and its object ownership in the same batch as the bound route.
pub(super) fn record(
    exec: &Exec<'_>,
    outcome: &mut Outcome,
    conversation: Id,
    binding: Id,
    reservation: [u8; 16],
    object: Id,
) -> Result<(), Fail> {
    let row = BoundReservation {
        conversation,
        binding,
        reservation,
        object,
    };
    if exec
        .coordinator
        .state
        .bound_reservations
        .get(&conversation, &binding)
        .is_some()
    {
        return Err(Fail::with(E2eeReplyCode::BindingAuthInvalid, &conversation));
    }
    let memory = exec
        .backing
        .reserve(ENTRY_BACKING)
        .map_err(|_| Fail::from(E2eeReplyCode::RateLimited))?;
    let invalid = |_| Fail::from(E2eeReplyCode::InvalidFragment);
    outcome.writes.push(state_row(
        TableId::E2eeState,
        KIND,
        row.key().map_err(invalid)?,
        row.encode().map_err(invalid)?,
    )?);
    outcome.effects.push(Box::new(move |state| {
        state
            .bound_reservations
            .0
            .insert((conversation, binding), (row, Some(memory)));
    }));
    Ok(())
}
