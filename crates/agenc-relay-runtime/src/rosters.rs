//! Rosters as the relay stores them.
//!
//! A new roster comes with the login of a device or as a request of the service for encrypted
//! conversations. Both compare it with the installed one first.

use agenc_relay_conversations::identity::Roster;
use agenc_relay_domain::{DomainState, MutationPlan};
use agenc_relay_storage::TableId;
use agenc_relay_types::{AccountDevice, DeviceList};

use crate::RuntimeError;
use crate::state_core::durable::{KeyDeriver, RecordWrite};

/// Makes a roster the current one of its account: what changes for the account, and the row.
pub(crate) fn install(
    domain: &DomainState,
    roster: &Roster,
) -> Result<(MutationPlan, RecordWrite), RuntimeError> {
    let account = roster.principal().account;
    let devices = roster.devices().iter().map(|device| AccountDevice {
        leaf_hash: device.leaf_hash,
        login_hash: device.login_hash,
    });
    let devices = DeviceList::new(devices.collect()).map_err(|_| RuntimeError::InvalidValue)?;
    let plan = domain
        .plan_roster_installed(account, roster.number(), devices)
        .map_err(|_| RuntimeError::InvalidValue)?;
    let key = KeyDeriver::account_key(account)?;
    let row = RecordWrite::put(TableId::Roster, key, roster.as_bytes().to_vec())?;
    Ok((plan, row))
}
